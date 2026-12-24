//! A first start whose rule list lies behind a route that refuses until the
//! host, on seeing the TUN, leads it into the device.
//!
//! Needs root, like `tun_loop`, whose namespaces it uses.
//! Run with --features privileged-tests --test privileged tun_first_start:: -- --test-threads=1.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::tun_loop::{PATIENCE, ip, namespaces};

const CHILD: &str = "SHOES_TUN_FIRST_START_PEER";
const TUN: &str = "shoesfirst0";
const LIST: &str = "198.51.100.10";

#[test]
fn a_first_start_waits_for_the_route_into_its_tun() {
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
            "tun_first_start::a_first_start_waits_for_the_route_into_its_tun",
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

/// Serves the rule list from the server's namespace and keeps who asked.
fn serve(namespace: &str) -> Arc<Mutex<Vec<IpAddr>>> {
    let namespace = std::fs::File::open(format!("/var/run/netns/{namespace}")).unwrap();
    let (ready, started) = std::sync::mpsc::channel();
    let seen: Arc<Mutex<Vec<IpAddr>>> = Default::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        assert_eq!(
            unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) },
            0
        );
        let listener = TcpListener::bind((LIST, 8000)).unwrap();
        ready.send(()).unwrap();
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            log.lock().unwrap().push(stream.peer_addr().unwrap().ip());
            let mut request = [0; 1024];
            let _ = stream.read(&mut request);
            let list = r#"{"version":1,"rules":[{"domain":["listed.test"]}]}"#;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{list}",
                list.len()
            );
        }
    });
    started.recv_timeout(PATIENCE).unwrap();
    seen
}

struct Shoes {
    child: Child,
    log: Arc<Mutex<String>>,
    /// The read end of `--ready-fd`.
    ready: std::fs::File,
    started: Instant,
}

impl Drop for Shoes {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Shoes {
    fn start(config: &Path) -> Self {
        let mut ends = [0; 2];
        assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
        let [read, write] = ends.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
        assert_eq!(
            unsafe { libc::fcntl(read.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) },
            0
        );
        let started = Instant::now();
        let mut child = Command::new(env!("CARGO_BIN_EXE_shoes"))
            .args(["-t", "2", "--no-reload", "--ready-fd"])
            .arg(write.as_raw_fd().to_string())
            .arg(config)
            .env_remove("RUST_LOG")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(write);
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
        Self {
            child,
            log,
            ready: read.into(),
            started,
        }
    }

    fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    fn serves(&mut self) {
        let mut byte = [0];
        let read = self.ready.read(&mut byte).unwrap();
        assert_eq!((read, byte), (1, *b"1"), "{}", self.log());
    }

    /// Waits for the process to end and returns what it left on `--ready-fd`.
    fn ends(&mut self, within: Duration) -> (ExitStatus, Vec<u8>) {
        let deadline = Instant::now() + within;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "still running:\n{}", self.log());
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut left = Vec::new();
        self.ready.read_to_end(&mut left).unwrap();
        // The last lines may still be on their way through the reader threads.
        std::thread::sleep(Duration::from_millis(100));
        (status, left)
    }
}

fn exists() -> bool {
    let name = std::ffi::CString::new(TUN).unwrap();
    unsafe { libc::if_nametoindex(name.as_ptr()) != 0 }
}

/// What a host does when the device appears: brings it up and, `delay` later,
/// leads the refused address into it.
fn host(delay: Duration) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let deadline = Instant::now() + PATIENCE;
        while !exists() {
            assert!(Instant::now() < deadline, "no TUN");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(delay);
        ip(&format!("link set {TUN} up"));
        ip(&format!("route replace {LIST}/32 dev {TUN}"));
    })
}

fn config() -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        file.path(),
        format!(
            "- device_name: {TUN}\n  external_configuration: true\n  rules:\n    \
             - conditions: {{name: lab, url: 'http://{LIST}:8000/lab.json', format: singbox_json, \
             update_interval: 1d, download: {{client_chain: {{protocol: {{type: direct}}}}, \
             bootstrap_url: system}}}}\n      client_chain: {{protocol: {{type: direct}}}}\n    \
             - conditions: {{any_destination: true}}\n      \
             client_chain: {{protocol: {{type: direct}}}}\n"
        ),
    )
    .unwrap();
    file
}

fn inside(server: &str) {
    let seen = serve(server);
    let config = config();
    let from_wan: IpAddr = "10.201.0.1".parse().unwrap();
    let refuse = |kind: &str| ip(&format!("route replace {kind} {LIST}/32"));

    for (kind, delay) in [
        ("unreachable", 0),
        ("unreachable", 1000),
        ("prohibit", 300),
        ("blackhole", 300),
    ] {
        refuse(kind);
        let host = host(Duration::from_millis(delay));
        let mut shoes = Shoes::start(config.path());
        shoes.serves();
        host.join().unwrap();
        assert_eq!(
            std::mem::take(&mut *seen.lock().unwrap()),
            [from_wan],
            "{kind}: {}",
            shoes.log()
        );
    }
    assert!(!exists(), "the device outlived the process that made it");

    // A host that never leads the address into the device.
    refuse("unreachable");
    let mut shoes = Shoes::start(config.path());
    let (status, left) = shoes.ends(Duration::from_secs(25));
    assert!(!status.success());
    assert!(left.is_empty());
    assert!(shoes.started.elapsed() >= Duration::from_secs(15));
    // The number and the text differ by architecture and C library.
    let unreachable = std::io::Error::from_raw_os_error(libc::EHOSTUNREACH);
    let line = format!(
        "rule bootstrap lab: the route to {LIST}:8000 is refused: {unreachable}; no direct fallback"
    );
    assert!(shoes.log().contains(&line), "{}", shoes.log());
    assert!(!exists());

    // A termination signal does not wait for the deadline.
    let mut shoes = Shoes::start(config.path());
    std::thread::sleep(Duration::from_secs(1));
    assert!(shoes.child.try_wait().unwrap().is_none(), "{}", shoes.log());
    assert!(exists());
    assert_eq!(
        unsafe { libc::kill(shoes.child.id() as libc::pid_t, libc::SIGTERM) },
        0
    );
    let (status, left) = shoes.ends(Duration::from_secs(3));
    assert!(status.success(), "{status}: {}", shoes.log());
    assert!(left.is_empty());
    assert!(!exists());

    // A server that is down is not waited for.
    ip(&format!("route del unreachable {LIST}/32"));
    let down = SocketAddr::new(LIST.parse().unwrap(), 8000);
    let closed = std::fs::read_to_string(config.path())
        .unwrap()
        .replace(&down.to_string(), &format!("{LIST}:8001"));
    std::fs::write(config.path(), closed).unwrap();
    let mut shoes = Shoes::start(config.path());
    let (status, _) = shoes.ends(Duration::from_secs(10));
    assert!(!status.success());
    assert!(
        shoes
            .log()
            .contains("rule bootstrap lab: configured rule download chain failed"),
        "{}",
        shoes.log()
    );
}
