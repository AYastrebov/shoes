use crate::Process;
use etherparse::PacketBuilder;
use hickory_resolver::proto::{
    op::{Message, Query},
    rr::{Name, RData, RecordType},
};
use serde_json::{Value, json};
use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket, UdpPacket};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket, UnixDatagram};

const CLIENT: [u8; 4] = [10, 23, 0, 2];
const TARGET: [u8; 4] = [198, 51, 100, 9];

/// Where a rule sends flows: one port for both networks.
struct Exit {
    tcp: TcpListener,
    udp: UdpSocket,
}

impl Exit {
    async fn bind() -> Self {
        loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                return Self { tcp, udp };
            }
        }
    }

    fn tun(&self, host: &str) -> Value {
        json!({
            "device_fd": 0,
            "dns_hijack": true,
            "dns": {"servers": "udp://127.0.0.1:9", "hosts": {"static.invalid": host}},
            "rules": [{"mask": "0.0.0.0/0", "override_address": self.udp.local_addr().unwrap().to_string()}],
        })
    }
}

/// The client side of the TUN device.
struct Wire(UnixDatagram);

impl Wire {
    async fn receive<T>(&self, mut matching: impl FnMut(Ipv4Packet<&[u8]>) -> Option<T>) -> T {
        let mut buffer = [0; 2048];
        loop {
            let length = self.0.recv(&mut buffer).await.unwrap();
            if let Some(found) = matching(Ipv4Packet::new_checked(&buffer[..length]).unwrap()) {
                return found;
            }
        }
    }

    async fn send_udp(&self, port: u16, target: u16, payload: &[u8]) {
        let mut packet = Vec::new();
        PacketBuilder::ipv4(CLIENT, TARGET, 64)
            .udp(port, target)
            .write(&mut packet, payload)
            .unwrap();
        self.0.send(&packet).await.unwrap();
    }

    async fn receive_udp(&self, port: u16) -> Vec<u8> {
        self.receive(|ip| {
            let udp = (ip.next_header() == IpProtocol::Udp)
                .then(|| UdpPacket::new_checked(ip.payload()).unwrap())?;
            (udp.dst_port() == port).then(|| udp.payload().to_vec())
        })
        .await
    }

    /// Exchanges one datagram each way and returns the address the exit saw.
    async fn udp_roundtrip(&self, port: u16, exit: &Exit) -> SocketAddr {
        self.send_udp(port, 443, b"ping").await;
        let mut buffer = [0; 64];
        let (length, peer) = exit.udp.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], b"ping");
        exit.udp.send_to(b"pong", peer).await.unwrap();
        assert_eq!(self.receive_udp(port).await, b"pong");
        peer
    }

    async fn resolve(&self, port: u16) -> String {
        let mut request = Message::query();
        request.add_query(Query::query(
            Name::from_ascii("static.invalid.").unwrap(),
            RecordType::A,
        ));
        self.send_udp(port, 53, &request.to_vec().unwrap()).await;
        let reply = Message::from_vec(&self.receive_udp(port).await).unwrap();
        match reply.answers[0].data {
            RData::A(address) => address.to_string(),
            ref other => panic!("unexpected answer: {other:?}"),
        }
    }
}

/// A TCP connection made through the device, and its far end.
struct Flow {
    port: u16,
    sequence: u32,
    acknowledged: u32,
    exit: TcpStream,
}

impl Flow {
    async fn open(wire: &Wire, port: u16, exit: &Exit) -> Self {
        let mut packet = Vec::new();
        PacketBuilder::ipv4(CLIENT, TARGET, 64)
            .tcp(port, 8080, 100, 8192)
            .syn()
            .write(&mut packet, &[])
            .unwrap();
        wire.0.send(&packet).await.unwrap();
        let acknowledged = wire
            .receive(|ip| {
                let tcp = segment(&ip, port)?;
                (tcp.syn() && tcp.ack()).then(|| tcp.seq_number().0 as u32 + 1)
            })
            .await;
        send_segment(wire, port, 101, acknowledged, &[]).await;
        let (exit, _) = exit.tcp.accept().await.unwrap();
        Self {
            port,
            sequence: 101,
            acknowledged,
            exit,
        }
    }

    async fn roundtrip(&mut self, wire: &Wire) {
        send_segment(wire, self.port, self.sequence, self.acknowledged, b"ping").await;
        self.sequence += 4;
        let mut received = [0; 4];
        self.exit.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"ping");
        self.exit.write_all(b"pong").await.unwrap();
        let (port, expected) = (self.port, self.acknowledged);
        wire.receive(|ip| {
            let tcp = segment(&ip, port)?;
            (tcp.seq_number().0 as u32 == expected && tcp.payload() == b"pong").then_some(())
        })
        .await;
        self.acknowledged += 4;
        send_segment(wire, port, self.sequence, self.acknowledged, &[]).await;
    }
}

fn segment<'a>(ip: &Ipv4Packet<&'a [u8]>, port: u16) -> Option<TcpPacket<&'a [u8]>> {
    let tcp = (ip.next_header() == IpProtocol::Tcp)
        .then(|| TcpPacket::new_checked(ip.payload()).unwrap())
        .filter(|tcp| tcp.dst_port() == port)?;
    assert!(!tcp.rst(), "connection from port {port} was reset");
    Some(tcp)
}

async fn send_segment(wire: &Wire, port: u16, sequence: u32, acknowledged: u32, data: &[u8]) {
    let mut packet = Vec::new();
    PacketBuilder::ipv4(CLIENT, TARGET, 64)
        .tcp(port, 8080, sequence, 8192)
        .ack(acknowledged)
        .write(&mut packet, data)
        .unwrap();
    wire.0.send(&packet).await.unwrap();
}

#[tokio::test]
async fn reload_reroutes_new_tun_flows_and_leaves_open_ones_running() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.yaml");
        let write = |configs: Value| std::fs::write(&path, configs.to_string()).unwrap();
        let (first, second, refused) = (Exit::bind().await, Exit::bind().await, Exit::bind().await);
        write(json!([first.tun("192.0.2.1")]));

        let (wire, device) = std::os::unix::net::UnixDatagram::pair().unwrap();
        wire.set_nonblocking(true).unwrap();
        let wire = Wire(UnixDatagram::from_std(wire).unwrap());
        let mut process = Process::from_child(
            Command::new(env!("CARGO_BIN_EXE_shoes"))
                .args(["-t", "1", "--no-reload"])
                .arg(&path)
                .stdin(Stdio::from(OwnedFd::from(device)))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        process.wait_for("Servers ready").await;
        let mut old = Flow::open(&wire, 12001, &first).await;
        old.roundtrip(&wire).await;
        let peer = wire.udp_roundtrip(13001, &first).await;
        assert_eq!(wire.resolve(14001).await, "192.0.2.1");

        write(json!([second.tun("192.0.2.2")]));
        process.reload_and_wait("Servers ready").await;
        old.roundtrip(&wire).await;
        assert_eq!(wire.udp_roundtrip(13001, &first).await, peer);
        let mut new = Flow::open(&wire, 12002, &second).await;
        new.roundtrip(&wire).await;
        wire.udp_roundtrip(13002, &second).await;
        // The port that asked before the reload gets the new answer too.
        assert_eq!(wire.resolve(14001).await, "192.0.2.2");

        // The first entry takes the candidate's rules before the second one fails.
        write(json!([refused.tun("192.0.2.3"), {"device_fd": -1, "rules": "allow-all-direct"}]));
        process
            .reload_and_wait("Reload rejected; previous servers restored")
            .await;
        old.roundtrip(&wire).await;
        new.roundtrip(&wire).await;
        let mut restored = Flow::open(&wire, 12003, &second).await;
        restored.roundtrip(&wire).await;
        assert_eq!(wire.resolve(14001).await, "192.0.2.2");

        // A stack built with other settings has to be replaced.
        let mut resized = second.tun("192.0.2.2");
        resized["mtu"] = 1400.into();
        write(json!([resized]));
        process.reload_and_wait("Servers ready").await;
        assert!(!matches!(new.exit.read(&mut [0]).await, Ok(1..)));
        Flow::open(&wire, 12004, &second)
            .await
            .roundtrip(&wire)
            .await;

        process.signal(libc::SIGTERM);
        assert!(process.exit().await.success());
    })
    .await
    .unwrap();
}
