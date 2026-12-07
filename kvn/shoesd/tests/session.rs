//! A real session: needs to be root or an administrator and, on Windows, `wintun.dll` beside the
//! test. Of the host's routes, it only adds one to [`THROUGH_TUN`], which goes with the device.

use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    thread,
    time::Duration,
};

use shoes::{
    kvn::desktop::{self, Session},
    logging,
};

/// An address in the network of the TUN device.
const THROUGH_TUN: &str = "10.0.0.1";
const DEVICE: &str = "10.0.0.2";
const TIMEOUT: Duration = Duration::from_secs(20);

/// Echoes TCP and UDP on a port of this host, which it returns.
fn echo() -> u16 {
    let (tcp, udp) = loop {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()) {
            break (tcp, udp);
        }
    };
    let port = tcp.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in tcp.incoming() {
            let stream = stream.unwrap();
            thread::spawn(move || std::io::copy(&mut &stream, &mut &stream));
        }
    });
    thread::spawn(move || {
        let mut buffer = [0; 2048];
        loop {
            let (length, from) = udp.recv_from(&mut buffer).unwrap();
            udp.send_to(&buffer[..length], from).unwrap();
        }
    });
    port
}

/// On macOS, only the daemon adds routes, in this way. Elsewhere, the device has one to its network.
#[cfg(target_os = "macos")]
fn add_route(interface: &str) {
    let status = std::process::Command::new("/sbin/route")
        .args(["-q", "-n", "add", "-inet", THROUGH_TUN])
        .args(["-interface", interface])
        .status()
        .unwrap();
    assert!(status.success());
}

/// Whether the host would use the device, without which nothing else can work.
fn check_route() {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect((THROUGH_TUN, 80)).unwrap();
    assert_eq!(socket.local_addr().unwrap().ip().to_string(), DEVICE);
}

fn exchange_tcp() {
    let data: Vec<u8> = (0..4_000_000_u32).map(|n| (n % 251) as u8).collect();
    let mut stream = TcpStream::connect((THROUGH_TUN, 80))
        .unwrap_or_else(|error| panic!("{error}, with {:?} bytes", desktop::traffic()));
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let sent = data.clone();
    let sender = thread::spawn(move || {
        writer.write_all(&sent).unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
    });
    let mut received = Vec::new();
    stream.read_to_end(&mut received).unwrap();
    sender.join().unwrap();
    assert!(received == data, "{} bytes came back", received.len());
}

fn exchange_udp() {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let mut buffer = [0; 2048];
    for _ in 0..20 {
        socket.send_to(b"hello", (THROUGH_TUN, 80)).unwrap();
        if let Ok(length) = socket.recv(&mut buffer) {
            assert_eq!(&buffer[..length], b"hello");
            return;
        }
    }
    panic!("no datagram came back");
}

#[test]
#[ignore = "needs to be root or an administrator"]
fn carries_traffic() {
    let debug = logging::Directive {
        name: None,
        level: log::LevelFilter::Debug,
    };
    logging::init_multi_logger(vec![Box::new(logging::StderrWriter)], vec![debug]).unwrap();
    let config = format!(
        "
- device_fd: 0
  mtu: 1400
  rules:
    - masks: {THROUGH_TUN}/32
      action: allow
      override_address: 127.0.0.1:{}
      client_chain: {{protocol: {{type: direct}}}}
    - masks: [0.0.0.0/0, '::/0']
      action: block
",
        echo()
    );
    // Twice, as the second has to wait for nothing that the first left behind.
    for _ in 0..2 {
        let (ended, reason) = mpsc::channel();
        let session = Session::start(&config, move |reason| {
            ended.send(reason.to_owned()).unwrap()
        })
        .unwrap();
        assert!(!session.interface().is_empty());
        #[cfg(target_os = "macos")]
        add_route(session.interface());
        check_route();
        exchange_tcp();
        exchange_udp();
        let (sent, received) = desktop::traffic();
        assert!(sent > 4_000_000 && received > 4_000_000);
        // While idle, it waits.
        thread::sleep(Duration::from_secs(1));
        assert!(session.stop(), "the device is still in use");
        let ended = reason.recv();
        assert!(ended.is_err(), "ended by itself: {ended:?}");
    }
}
