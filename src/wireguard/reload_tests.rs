use super::test_support::{self as config, key, public};
use super::tests::{check_echo, echo_servers, validate};
use super::*;
use crate::async_stream::{AsyncReadMessage, AsyncWriteMessage};
use serde_json::{Value, json};
use std::pin::Pin;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};

const FIRST: u8 = 42;
const SECOND: u8 = 44;

fn peer(secret: u8, host: u8) -> Value {
    json!({
        "public_key": public(secret),
        "pre_shared_key": key(43),
        "allowed_ips": [format!("10.77.0.{host}/32"), format!("fd77::{host}/128")],
    })
}

fn server(port: u16, peers: &[Value]) -> Value {
    let mut server = config::server(port);
    server["protocol"]["peers"] = json!(peers);
    server["rules"] = json!([{"masks": ["0.0.0.0/0", "::/0"], "action": "allow"}]);
    server
}

async fn prepare(configs: &[Value]) -> Prepared {
    let mut configs = validate(&serde_yaml::to_string(configs).unwrap()).unwrap();
    Prepared::new(&mut configs).await.unwrap()
}

/// A listener that is reloaded, and two clients that are not.
struct Lab {
    port: u16,
    dns: DnsRegistry,
    server: Running,
    clients: Prepared,
    _clients: Running,
}

impl Lab {
    async fn start(configs: impl FnOnce(u16) -> Value) -> Self {
        let reservation = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let port = reservation.local_addr().unwrap().port();
        let mut first = config::client(port);
        first["client_group"] = json!("first");
        let mut second = config::client(port);
        second["client_group"] = json!("second");
        let protocol = &mut second["client_chains"][0]["protocol"];
        protocol["private_key"] = json!(key(SECOND));
        protocol["addresses"] = json!(["10.77.0.3/32", "fd77::3/128"]);
        let entries = ["first", "second"].map(|group| {
            let mut entry = config::socks(0);
            entry["rules"][0]["client_chain"] = json!(group);
            entry
        });
        let [entry, other] = entries;
        let clients = prepare(&[first, second, entry, other]).await;
        assert_eq!(clients.endpoints.len(), 2);
        drop(reservation);
        let mut lab = Self {
            port,
            dns: DnsRegistry::new(),
            server: Running::default(),
            clients,
            _clients: Running::default(),
        };
        lab.reload(configs(port)).await;
        lab.clients
            .start(&mut lab.dns, &mut lab._clients)
            .await
            .unwrap();
        lab
    }

    /// Applies a configuration, and says whether the listener went on running.
    async fn reload(&mut self, config: Value) -> bool {
        let before = self
            .server
            .endpoints
            .first()
            .map(|running| running.task.id());
        prepare(&[config])
            .await
            .start(&mut self.dns, &mut self.server)
            .await
            .unwrap();
        assert_eq!(self.server.endpoints.len(), 1);
        before == Some(self.server.endpoints[0].task.id())
    }

    fn client(&self, index: usize) -> &dyn SocketConnector {
        self.clients.endpoints[index].connector.as_ref()
    }

    async fn tcp(&self, index: usize, target: SocketAddr) -> stdio::Result<Box<dyn AsyncStream>> {
        self.client(index)
            .connect(&resolver(), &location(target))
            .await
    }

    async fn udp(&self, index: usize, target: SocketAddr) -> Box<dyn AsyncMessageStream> {
        self.client(index)
            .connect_udp_bidirectional(&resolver(), location(target))
            .await
            .unwrap()
    }
}

fn resolver() -> Arc<dyn Resolver> {
    Arc::new(NativeResolver::new())
}

fn location(address: SocketAddr) -> ResolvedLocation {
    NetLocation::from_ip_addr(address.ip(), address.port()).into()
}

async fn echo_tcp(stream: &mut Box<dyn AsyncStream>) -> stdio::Result<()> {
    tokio::time::timeout(Duration::from_secs(2), async {
        stream.write_all(b"stream").await?;
        stream.flush().await?;
        let mut data = [0; 6];
        stream.read_exact(&mut data).await?;
        assert_eq!(&data, b"stream");
        Ok(())
    })
    .await?
}

async fn echo_udp(stream: &mut Box<dyn AsyncMessageStream>) -> stdio::Result<()> {
    tokio::time::timeout(Duration::from_secs(2), async {
        futures::future::poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, b"datagram"))
            .await?;
        let mut data = [0; 64];
        let mut data = ReadBuf::new(&mut data);
        futures::future::poll_fn(|cx| Pin::new(&mut *stream).poll_read_message(cx, &mut data))
            .await?;
        assert_eq!(data.filled(), b"datagram");
        Ok(())
    })
    .await?
}

async fn within_a_minute(test: impl Future<Output = ()>) {
    tokio::time::timeout(Duration::from_secs(60), test)
        .await
        .unwrap();
}

#[tokio::test]
async fn peers_come_and_go_without_disturbing_the_others() {
    within_a_minute(async {
        let (first, second) = (peer(FIRST, 2), peer(SECOND, 3));
        let mut lab = Lab::start(|port| server(port, std::slice::from_ref(&first))).await;
        let port = lab.port;
        let (tcp, udp, _echoes) = echo_servers(false).await;
        let mut first_tcp = lab.tcp(0, tcp).await.unwrap();
        let mut first_udp = lab.udp(0, udp).await;
        echo_tcp(&mut first_tcp).await.unwrap();
        echo_udp(&mut first_udp).await.unwrap();

        assert!(
            lab.reload(server(port, &[first.clone(), second.clone()]))
                .await
        );
        echo_tcp(&mut first_tcp).await.unwrap();
        echo_udp(&mut first_udp).await.unwrap();
        check_echo(lab.client(1), tcp, udp).await;
        let mut second_tcp = lab.tcp(1, tcp).await.unwrap();
        echo_tcp(&mut second_tcp).await.unwrap();

        // What the first client has is gone with it, though its tunnel still thinks it is up.
        let watched = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _cut = lab.tcp(0, watched.local_addr().unwrap()).await.unwrap();
        let (mut target, _) = watched.accept().await.unwrap();
        assert!(
            lab.reload(server(port, std::slice::from_ref(&second)))
                .await
        );
        let closed = tokio::time::timeout(Duration::from_secs(2), target.read(&mut [0; 1])).await;
        assert!(matches!(closed.unwrap(), Ok(0) | Err(_)));
        echo_tcp(&mut first_tcp).await.unwrap_err();
        echo_udp(&mut first_udp).await.unwrap_err();
        echo_tcp(&mut second_tcp).await.unwrap();
        check_echo(lab.client(1), tcp, udp).await;

        lab.server.stop().await;
    })
    .await;
}

#[tokio::test]
async fn an_address_that_changes_hands_takes_no_flows_along() {
    within_a_minute(async {
        let mut lab = Lab::start(|port| server(port, &[peer(FIRST, 2)])).await;
        let port = lab.port;
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _stream = lab.tcp(0, target.local_addr().unwrap()).await.unwrap();
        let (mut accepted, _) = target.accept().await.unwrap();
        assert!(lab.reload(server(port, &[peer(SECOND, 2)])).await);
        let closed = tokio::time::timeout(Duration::from_secs(2), accepted.read(&mut [0; 1])).await;
        assert!(matches!(closed.unwrap(), Ok(0) | Err(_)));
        lab.server.stop().await;
    })
    .await;
}

#[tokio::test]
async fn a_new_secret_ends_the_session_of_the_old_one() {
    within_a_minute(async {
        let mut lab = Lab::start(|port| server(port, &[peer(FIRST, 2)])).await;
        let port = lab.port;
        let (_, udp, _echoes) = echo_servers(false).await;
        let mut stream = lab.udp(0, udp).await;
        echo_udp(&mut stream).await.unwrap();
        let mut changed = peer(FIRST, 2);
        changed["pre_shared_key"] = json!(key(99));
        assert!(lab.reload(server(port, &[changed])).await);
        echo_udp(&mut stream).await.unwrap_err();
        lab.server.stop().await;
    })
    .await;
}

#[tokio::test]
async fn new_rules_apply_to_new_flows() {
    within_a_minute(async {
        let mut lab = Lab::start(|port| server(port, &[peer(FIRST, 2)])).await;
        let port = lab.port;
        let (tcp, udp, _echoes) = echo_servers(false).await;
        let (other_tcp, other_udp, _others) = echo_servers(false).await;
        let mut old_tcp = lab.tcp(0, tcp).await.unwrap();
        let mut old_udp = lab.udp(0, udp).await;
        echo_tcp(&mut old_tcp).await.unwrap();
        echo_udp(&mut old_udp).await.unwrap();

        for blocked in [true, false] {
            let mut config = server(port, &[peer(FIRST, 2)]);
            if blocked {
                config["rules"] = json!([{"masks": ["0.0.0.0/0", "::/0"], "action": "block"}]);
            }
            assert!(lab.reload(config).await);
            echo_tcp(&mut old_tcp).await.unwrap();
            echo_udp(&mut old_udp).await.unwrap();
            let mut new_tcp = lab.tcp(0, other_tcp).await.unwrap();
            let mut new_udp = lab.udp(0, other_udp).await;
            assert_eq!(echo_tcp(&mut new_tcp).await.is_err(), blocked);
            assert_eq!(echo_udp(&mut new_udp).await.is_err(), blocked);
        }
        lab.server.stop().await;
    })
    .await;
}

#[tokio::test]
async fn another_device_is_another_endpoint() {
    within_a_minute(async {
        let mut lab = Lab::start(|port| server(port, &[peer(FIRST, 2)])).await;
        let config = server(lab.port, &[peer(FIRST, 2)]);
        assert!(lab.reload(config.clone()).await);
        for (field, value) in [
            ("mtu", json!(1300)),
            ("private_key", json!(key(40))),
            ("addresses", json!(["10.77.0.9/32", "fd77::9/128"])),
            ("amnezia", config::amnezia_profile("2.0")),
            ("wireguard_name", json!("renamed")),
            ("resource_limits", json!({"max_udp_sessions": 7})),
        ] {
            let mut changed = config.clone();
            changed["protocol"][field] = value;
            assert!(!lab.reload(changed.clone()).await, "{field}");
            assert!(lab.reload(changed).await, "{field} again");
            assert!(!lab.reload(config.clone()).await, "{field} back");
        }
        // Clients are private to a configuration.
        let tasks: Vec<_> = lab
            ._clients
            .endpoints
            .iter()
            .map(|it| it.task.id())
            .collect();
        lab.clients
            .start(&mut lab.dns, &mut lab._clients)
            .await
            .unwrap();
        for running in &lab._clients.endpoints {
            assert!(!tasks.contains(&running.task.id()));
        }
        lab.server.stop().await;
    })
    .await;
}

#[tokio::test]
async fn an_endpoint_that_died_is_started_again() {
    within_a_minute(async {
        let mut lab = Lab::start(|port| server(port, &[peer(FIRST, 2)])).await;
        let running = &mut lab.server.endpoints[0];
        running.cancel.cancel();
        while !running.task.is_finished() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!lab.reload(server(lab.port, &[peer(FIRST, 2)])).await);
        let (tcp, udp, _echoes) = echo_servers(false).await;
        check_echo(lab.client(0), tcp, udp).await;
        lab.server.stop().await;
    })
    .await;
}
