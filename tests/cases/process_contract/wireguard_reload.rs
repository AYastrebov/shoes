use crate::clash_api::{SECRET, api};
use crate::{Process, reserve_address, roundtrip, wireguard_support};
use serde_json::{Value, json};
use shoes_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
use shoes_test_support::wireguard::{EchoTargets, connect};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Flows of one client, which a restart of its listener would interrupt for seconds.
struct Flows {
    echo: EchoTargets,
    tcp: TcpStream,
    udp: Socks5UdpAssociation,
}

impl Flows {
    async fn start(entry: u16) -> Self {
        let echo = EchoTargets::new(false).await.unwrap();
        let tcp = connect(entry, echo.tcp()).await.unwrap();
        let udp = Socks5UdpAssociation::connect("127.0.0.1", entry)
            .await
            .unwrap();
        let mut flows = Self { echo, tcp, udp };
        flows.check().await;
        flows
    }

    async fn check(&mut self) {
        tokio::time::timeout(Duration::from_secs(2), roundtrip(&mut self.tcp))
            .await
            .unwrap();
        let target = SocksDestination::Ip(self.echo.udp());
        let reply = self
            .udp
            .send_to_with_timeout(target, b"datagram", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(reply, b"datagram");
    }
}

#[tokio::test]
async fn wireguard_sessions_survive_reloads_and_rollbacks() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let directory = tempfile::tempdir().unwrap();
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let mut ports = shoes_test_support::port_helper::PortHelper::new();
        let entries = [0; 3].map(|_| ports.get_localhost_listener_port().1);
        let plain = entries[2];
        let write = |name: &str, config: Value| {
            let path = directory.path().join(name);
            std::fs::write(&path, serde_yaml::to_string(&config).unwrap()).unwrap();
            path
        };
        let client = |name: &str, secret: u8, host: u8, entry: u16| {
            let mut client = wireguard_support::client(port);
            let protocol = &mut client["client_chains"][0]["protocol"];
            protocol["private_key"] = json!(wireguard_support::key(secret));
            protocol["addresses"] =
                json!([format!("10.77.0.{host}/32"), format!("fd77::{host}/128")]);
            write(name, json!([client, wireguard_support::socks(entry)]))
        };
        let listener = wireguard_support::server(port);
        let mut both = listener.clone();
        both["protocol"]["peers"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "public_key": wireguard_support::public(44),
                "pre_shared_key": wireguard_support::key(43),
                "allowed_ips": ["10.77.0.3/32", "fd77::3/128"],
            }));
        let other = json!({"address": format!("127.0.0.1:{plain}"), "protocol": {"type": "socks"}});

        drop(socket);
        let path = write("server.yaml", json!([listener]));
        let mut server = Process::start(&path, &["--no-reload"]);
        server.wait_for("Servers ready").await;
        let first = client("first.yaml", 42, 2, entries[0]);
        let mut first = Process::start(&first, &["--no-reload"]);
        first.wait_for("Servers ready").await;
        let second = client("second.yaml", 44, 3, entries[1]);
        let mut second = Process::start(&second, &["--no-reload"]);
        second.wait_for("Servers ready").await;
        let mut first_flows = Flows::start(entries[0]).await;

        // A second client, with another listener.
        write("server.yaml", json!([both, other]));
        server.signal(libc::SIGHUP);
        server.wait_for("Servers ready").await;
        first_flows.check().await;
        TcpStream::connect(("127.0.0.1", plain)).await.unwrap();
        let second_flows = Flows::start(entries[1]).await;

        // A listener that can't start, in a configuration without the second client.
        let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["proxy.test".into()]).unwrap();
        let pem = directory.path().join("cert.pem");
        let key = directory.path().join("key.pem");
        std::fs::write(&pem, certificate.cert.pem()).unwrap();
        std::fs::write(&key, certificate.signing_key.serialize_pem()).unwrap();
        let broken = json!({
            "address": occupied.local_addr().unwrap().to_string(),
            "transport": "quic",
            "quic_settings": {"cert": pem, "key": key},
            "protocol": {"type": "hysteria2", "password": "test"},
        });
        write("server.yaml", json!([listener, other, broken]));
        server.signal(libc::SIGHUP);
        server.wait_for("previous servers restored").await;
        first_flows.check().await;
        // That client is back, with a new handshake once it finds its session gone.
        drop(second_flows);
        let target = EchoTargets::new(false).await.unwrap();
        while connect(entries[1], target.tcp()).await.is_err() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let second_flows = Flows::start(entries[1]).await;

        // The second client goes for good, and the other listener with it.
        write("server.yaml", json!([listener]));
        server.signal(libc::SIGHUP);
        server.wait_for("Servers ready").await;
        first_flows.check().await;
        let target = SocksDestination::Ip(second_flows.echo.udp());
        let cut_off = second_flows
            .udp
            .send_to_with_timeout(target, b"datagram", Duration::from_secs(2))
            .await;
        assert_eq!(cut_off.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        TcpStream::connect(("127.0.0.1", plain)).await.unwrap_err();

        server.signal(libc::SIGTERM);
        assert!(server.exit().await.success());
        std::net::UdpSocket::bind(("0.0.0.0", port)).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wireguard_peers_are_accounted_for_across_reloads() {
    const BYTES: usize = 300_000;
    tokio::time::timeout(Duration::from_secs(60), async {
        let directory = tempfile::tempdir().unwrap();
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let mut ports = shoes_test_support::port_helper::PortHelper::new();
        let (_, entry) = ports.get_localhost_listener_port();
        let (controller_socket, controller) = reserve_address();
        let mut listener = wireguard_support::server(port);
        listener["name"] = json!("wg");
        let mut config = json!([
            {"clash_api_address": controller.to_string(), "secret": SECRET},
            listener,
        ]);
        let path = directory.path().join("server.yaml");
        std::fs::write(&path, serde_yaml::to_string(&config).unwrap()).unwrap();
        drop((socket, controller_socket));
        let mut server = Process::start(&path, &["--no-reload"]);
        server.wait_for("Servers ready").await;
        let client = json!([
            wireguard_support::client(port),
            wireguard_support::socks(entry)
        ]);
        let client_path = directory.path().join("client.yaml");
        std::fs::write(&client_path, serde_yaml::to_string(&client).unwrap()).unwrap();
        let mut client = Process::start(&client_path, &["--no-reload"]);
        client.wait_for("Servers ready").await;

        let echo = EchoTargets::new(false).await.unwrap();
        let started = chrono::Utc::now();
        // A listener that goes on, then one that is started again.
        for (round, mtu) in [(1, None), (2, None), (3, Some(1300))] {
            let mut stream = connect(entry, echo.tcp()).await.unwrap();
            let (mut read, mut write) = stream.split();
            let (data, mut reply) = (vec![7; BYTES], vec![0; BYTES]);
            let (sent, received) =
                tokio::join!(write.write_all(&data), read.read_exact(&mut reply));
            sent.unwrap();
            received.unwrap();
            let check = async |open: usize| {
                let snapshot = api(controller, "GET", "/connections", Value::Null).await.1;
                if snapshot["connections"].as_array().unwrap().len() != open {
                    return false;
                }
                let totals = snapshot["shoesPeerTotals"].as_array().unwrap();
                let [peer] = totals.as_slice() else {
                    panic!("{totals:?}")
                };
                assert_eq!(peer["inbound"], "wg");
                assert_eq!(peer["publicKey"], wireguard_support::public(42));
                assert_eq!(peer["upload"], BYTES * round);
                assert_eq!(peer["download"], BYTES * round);
                let Some(handshake) = peer["lastHandshake"].as_str() else {
                    return false;
                };
                let handshake: chrono::DateTime<chrono::Utc> = handshake.parse().unwrap();
                assert!((handshake - started).num_seconds().abs() < 50, "{peer}");
                true
            };
            while !check(1).await {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            drop(stream);
            while !check(0).await {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if let Some(mtu) = mtu {
                config[1]["protocol"]["mtu"] = json!(mtu);
            }
            std::fs::write(&path, serde_yaml::to_string(&config).unwrap()).unwrap();
            server.signal(libc::SIGHUP);
            server.wait_for("Servers ready").await;
            assert!(check(0).await);
        }
    })
    .await
    .unwrap();
}
