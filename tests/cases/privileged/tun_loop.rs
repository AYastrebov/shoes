//! What shoes dials without a tunnel must not come back through its own TUN.
//!
//! Needs iptables, and root in a fresh network namespace, so the test creates two, runs
//! itself again inside one of them and leaves the host's routes alone.
//! Run with --features privileged-tests --test privileged tun_loop:: -- --test-threads=1.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CHILD: &str = "SHOES_TUN_LOOP_PEER";
const TUN: &str = "shoesloop0";
const SOCKS: &str = "127.0.0.1:1080";
/// Low enough that a loop ends quickly and harmlessly.
const DESCRIPTORS: u32 = 256;
pub(super) const PATIENCE: Duration = Duration::from_secs(5);

fn root(program: &str, args: &str) {
    let output = Command::new("sudo")
        .args(["-n", program])
        .args(args.split_whitespace())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{program} {args}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub(super) fn ip(args: &str) {
    root("ip", args);
}

pub(super) struct Namespaces {
    pub router: String,
    pub server: String,
}

impl Drop for Namespaces {
    fn drop(&mut self) {
        for name in [&self.router, &self.server] {
            let _ = Command::new("sudo")
                .args(["-n", "ip", "netns", "del", name])
                .output();
        }
    }
}

/// The router reaches `.10` by its default route and `.20` by a static route
/// over a second link.
pub(super) fn namespaces() -> Namespaces {
    let id = std::process::id();
    let names = Namespaces {
        router: format!("shoes-loop-r{id}"),
        server: format!("shoes-loop-s{id}"),
    };
    let (router, server) = (&names.router, &names.server);
    ip(&format!("netns add {router}"));
    ip(&format!("netns add {server}"));
    for name in [router, server] {
        ip(&format!("-n {name} link set lo up"));
    }
    for (near, far, net) in [("wan0", "wan1", 201), ("side0", "side1", 202)] {
        ip(&format!(
            "link add {near} netns {router} type veth peer name {far} netns {server}"
        ));
        for (name, link, host) in [(router, near, 1), (server, far, 2)] {
            ip(&format!(
                "-n {name} addr add 10.{net}.0.{host}/24 dev {link}"
            ));
            ip(&format!(
                "-n {name} addr add fd00:{net}::{host}/64 dev {link} nodad"
            ));
            ip(&format!("-n {name} link set {link} up"));
        }
    }
    for address in [
        "198.51.100.10/32",
        "198.51.100.20/32",
        "2001:db8:77::10/128",
    ] {
        ip(&format!("-n {server} addr add {address} dev lo nodad"));
    }
    ip(&format!("-n {router} route add default via 10.201.0.2"));
    ip(&format!("-n {router} -6 route add default via fd00:201::2"));
    ip(&format!(
        "-n {router} route add 198.51.100.20/32 via 10.202.0.2"
    ));
    names
}

#[test]
fn a_direct_dial_does_not_return_through_the_tun() {
    if let Ok(server) = std::env::var(CHILD) {
        return inside(&server);
    }
    let names = namespaces();
    let output = Command::new("sudo")
        .args(["-n", "ip", "netns", "exec", &names.router, "env"])
        .arg(format!("{CHILD}={}", names.server))
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tun_loop::a_direct_dial_does_not_return_through_the_tun",
            "--nocapture",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed;"),
        "{}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Who reached the server, by the address it was asked on.
type Seen = Arc<Mutex<Vec<(IpAddr, IpAddr)>>>;

/// Echoes TCP and UDP from the server's namespace.
fn serve(namespace: &str) -> Seen {
    let namespace = std::fs::File::open(format!("/var/run/netns/{namespace}")).unwrap();
    let (ready, started) = std::sync::mpsc::channel();
    let seen: Seen = Default::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        // Sockets stay in the namespace their thread was in when it made them.
        assert_eq!(
            unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) },
            0,
            "{}",
            io::Error::last_os_error()
        );
        for address in ["198.51.100.10", "198.51.100.20", "2001:db8:77::10"] {
            let address = SocketAddr::new(address.parse().unwrap(), 7000);
            let listener = TcpListener::bind(address).unwrap();
            let udp = UdpSocket::bind(address).unwrap();
            let seen = log.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let mut stream = stream.unwrap();
                    seen.lock()
                        .unwrap()
                        .push((address.ip(), stream.peer_addr().unwrap().ip()));
                    std::thread::spawn(move || {
                        let mut buffer = [0; 64];
                        while let Ok(length @ 1..) = stream.read(&mut buffer) {
                            if stream.write_all(&buffer[..length]).is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            let seen = log.clone();
            std::thread::spawn(move || {
                let mut buffer = [0; 64];
                while let Ok((length, peer)) = udp.recv_from(&mut buffer) {
                    seen.lock().unwrap().push((address.ip(), peer.ip()));
                    let _ = udp.send_to(&buffer[..length], peer);
                }
            });
        }
        ready.send(()).unwrap();
    });
    started.recv_timeout(PATIENCE).unwrap();
    seen
}

struct Shoes {
    child: Child,
    log: Arc<Mutex<String>>,
}

impl Drop for Shoes {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Shoes {
    fn start(config: &Path) -> Self {
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(format!("ulimit -n {DESCRIPTORS} && exec \"$0\" \"$@\""))
            .arg(env!("CARGO_BIN_EXE_shoes"))
            .args(["-t", "2", "--no-reload"])
            .arg(config)
            .env("RUST_LOG", "info")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let log = Arc::new(Mutex::new(String::new()));
        let streams: [Box<dyn Read + Send>; 2] = [
            Box::new(child.stdout.take().unwrap()),
            Box::new(child.stderr.take().unwrap()),
        ];
        for stream in streams {
            let log = log.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    let mut log = log.lock().unwrap();
                    log.push_str(&line);
                    log.push('\n');
                }
            });
        }
        let shoes = Self { child, log };
        shoes.wait_for("Servers ready");
        shoes
    }

    fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    /// A refusal has to show without `RUST_LOG`, where only errors are logged.
    fn assert_error(&self, text: &str) {
        self.wait_for(text);
        let log = self.log();
        let line = log.lines().find(|line| line.contains(text)).unwrap();
        assert!(line.contains("ERROR"), "{line}");
    }

    fn wait_for(&self, text: &str) {
        let deadline = Instant::now() + PATIENCE;
        while !self.log().contains(text) {
            assert!(Instant::now() < deadline, "no {text:?} in:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn descriptors(&self) -> usize {
        std::fs::read_dir(format!("/proc/{}/fd", self.child.id()))
            .unwrap()
            .count()
    }
}

fn echoed(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.write_all(b"ping")?;
    let mut answer = [0; 4];
    stream.read_exact(&mut answer)?;
    assert_eq!(&answer, b"ping");
    Ok(())
}

/// Through the TUN: the route to `address` leads there.
fn tcp(address: &str) -> io::Result<()> {
    let address = SocketAddr::new(address.parse().unwrap(), 7000);
    echoed(TcpStream::connect_timeout(&address, PATIENCE)?)
}

fn udp(address: &str) -> io::Result<()> {
    let address = SocketAddr::new(address.parse().unwrap(), 7000);
    let socket = UdpSocket::bind(if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.connect(address)?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.send(b"ping")?;
    let mut answer = [0; 4];
    socket.recv(&mut answer)?;
    assert_eq!(&answer, b"ping");
    Ok(())
}

/// The mark of the clients that [`marked_dials`] sends into the TUN.
const CLIENT: libc::c_int = 5;

/// A client of the TUN that the firewall below leaves alone.
fn marked_client(kind: socket2::Type, address: &str) -> io::Result<socket2::Socket> {
    let address = SocketAddr::new(address.parse().unwrap(), 7000);
    let socket = socket2::Socket::new(socket2::Domain::for_address(address), kind, None)?;
    socket.set_mark(CLIENT as u32)?;
    socket.connect_timeout(&address.into(), PATIENCE)?;
    Ok(socket)
}

fn marked_tcp(address: &str) -> io::Result<()> {
    echoed(marked_client(socket2::Type::STREAM, address)?.into())
}

fn marked_udp(address: &str) -> io::Result<()> {
    let socket: UdpSocket = marked_client(socket2::Type::DGRAM, address)?.into();
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.send(b"ping")?;
    let mut answer = [0; 4];
    socket.recv(&mut answer)?;
    Ok(())
}

/// A firewall that sends shoes' own dial into the TUN after the route lookup
/// has said otherwise, with and without translating its source there.
fn marked_dials(shoes: &Shoes, seen: &Seen) {
    ip(&format!("route add default dev {TUN} table 101"));
    ip(&format!("rule add fwmark {CLIENT} lookup 101 pref 100"));
    ip("rule add fwmark 9 lookup 101 pref 101");
    // Such a client passes through the TUN to the static route.
    marked_tcp("198.51.100.20").unwrap();
    marked_udp("198.51.100.20").unwrap();
    reached(seen, "198.51.100.20", "10.202.0.1");
    root(
        "iptables",
        "-t mangle -A OUTPUT -d 198.51.100.20 -m mark --mark 0 -j MARK --set-mark 9",
    );
    // Without a mark the lookup finds the static route, so the dial is unbound.
    for translated in [false, true] {
        if translated {
            root(
                "iptables",
                &format!("-t nat -A POSTROUTING -o {TUN} -j MASQUERADE"),
            );
        }
        let idle = shoes.descriptors();
        assert!(marked_tcp("198.51.100.20").is_err(), "{}", shoes.log());
        assert!(marked_udp("198.51.100.20").is_err(), "{}", shoes.log());
        assert!(seen.lock().unwrap().is_empty(), "{}", shoes.log());
        assert!(shoes.descriptors() < idle + 8, "{}", shoes.log());
        // Ordinary clients of a translating router share the TUN's address.
        tcp("198.51.100.10").unwrap();
        udp("198.51.100.10").unwrap();
        reached(seen, "198.51.100.10", "10.201.0.1");
    }
    shoes.assert_error("shoes' own dial came back into its TUN");
    root("iptables", "-t mangle -F OUTPUT");
    root("iptables", "-t nat -F POSTROUTING");
    ip("rule del pref 100");
    ip("rule del pref 101");
}

/// Around the TUN: shoes dials for a SOCKS client.
fn socks(address: &str) -> io::Result<()> {
    let address: std::net::Ipv4Addr = address.parse().unwrap();
    let mut stream = TcpStream::connect(SOCKS)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.write_all(&[5, 1, 0])?;
    stream.read_exact(&mut [0; 2])?;
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&address.octets());
    request.extend_from_slice(&7000u16.to_be_bytes());
    stream.write_all(&request)?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply)?;
    if reply[1] != 0 {
        return Err(io::Error::other("SOCKS request failed"));
    }
    echoed(stream)
}

fn reached(seen: &Seen, server: &str, from: &str) {
    let expected: (IpAddr, IpAddr) = (server.parse().unwrap(), from.parse().unwrap());
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    assert!(
        !seen.is_empty() && seen.iter().all(|got| *got == expected),
        "expected {expected:?}, saw {seen:?}"
    );
}

fn inside(server: &str) {
    let seen = serve(server);
    // A reply to the TUN must not be dropped by a strict filter; containers may refuse the write.
    for name in ["all", "default"] {
        let _ = std::fs::write(format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"), "0");
    }
    let config = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        config.path(),
        format!(
            "- device_name: {TUN}\n  address: 172.31.77.1\n  netmask: 255.255.255.252\n  \
             rules: [{{masks: '0.0.0.0/0', action: allow, client_chain: {{protocol: {{type: direct}}}}}}]\n\
             - address: '{SOCKS}'\n  protocol: {{type: socks}}\n"
        ),
    )
    .unwrap();
    let shoes = Shoes::start(config.path());
    ip(&format!("-6 addr add fd00:77::1/64 dev {TUN} nodad"));
    ip(&format!("route add 198.51.100.10/32 dev {TUN}"));
    ip(&format!("-6 route add 2001:db8:77::10/128 dev {TUN}"));

    // Routes into the TUN: the dial leaves by the default route instead.
    tcp("198.51.100.10").unwrap();
    reached(&seen, "198.51.100.10", "10.201.0.1");
    tcp("2001:db8:77::10").unwrap();
    reached(&seen, "2001:db8:77::10", "fd00:201::1");
    udp("198.51.100.10").unwrap();
    reached(&seen, "198.51.100.10", "10.201.0.1");
    udp("2001:db8:77::10").unwrap();
    reached(&seen, "2001:db8:77::10", "fd00:201::1");
    socks("198.51.100.10").unwrap();
    reached(&seen, "198.51.100.10", "10.201.0.1");
    assert!(shoes.log().contains("leads into shoes' own TUN shoesloop0"));

    // A static route elsewhere is followed as before.
    socks("198.51.100.20").unwrap();
    reached(&seen, "198.51.100.20", "10.202.0.1");

    marked_dials(&shoes, &seen);

    // Without a default route there is nothing to leave by.
    ip("route del default");
    ip("-6 route del default");
    // The default routes are remembered for a second.
    std::thread::sleep(Duration::from_millis(1100));
    let idle = shoes.descriptors();
    assert!(socks("198.51.100.10").is_err());
    assert!(tcp("198.51.100.10").is_err());
    assert!(tcp("2001:db8:77::10").is_err());
    assert!(udp("198.51.100.10").is_err());
    shoes.assert_error("Refused a direct TCP connection to 198.51.100.10:7000");
    assert!(
        seen.lock().unwrap().is_empty(),
        "{:?}",
        seen.lock().unwrap()
    );
    assert!(shoes.descriptors() < idle + 8, "{}", shoes.log());
    socks("198.51.100.20").unwrap();
    reached(&seen, "198.51.100.20", "10.202.0.1");
    // One line for all the refusals of a short time.
    assert_eq!(
        shoes.log().matches("no default route avoids it").count(),
        1,
        "{}",
        shoes.log()
    );
}
