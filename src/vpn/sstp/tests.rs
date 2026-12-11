//! End to end: the SSTP connector against the server double in
//! `testing.rs`, TCP and UDP echoed through the whole path.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::testing::{self, ECHO_PORT, Options, SERVER_IP, ServerAuth, TestServer};
use crate::address::{NetLocation, ResolvedLocation};
use crate::config::ResolvedClientProxyConfig;
use crate::option_util::{NoneOrOne, NoneOrSome};
use crate::resolver::{ResolveFuture, Resolver};
use crate::vpn::config::{SstpAuthMethod, SstpClientConfig, VpnTlsConfig};
use crate::vpn::testing::{
    Client, DNS_ANSWER, DNS_PORT, echo_through, location, lookup, payload, selector, socks_proxy,
    udp_echo, wait_for,
};

/// The server's certificate is self-signed and pinned, the way a user with
/// an RRAS box and no public CA would configure it.
fn connector(server: &TestServer, auth: Vec<SstpAuthMethod>, password: &str) -> Client {
    connector_with(server, config_for(server, auth, password))
}

fn connector_with(server: &TestServer, config: SstpClientConfig) -> Client {
    let protocol = ResolvedClientProxyConfig::Sstp(Box::new(config));
    Client::new(server.address, protocol)
}

fn config_for(server: &TestServer, auth: Vec<SstpAuthMethod>, password: &str) -> SstpClientConfig {
    SstpClientConfig {
        username: "alice".into(),
        password: password.to_string().into(),
        auth,
        mtu: 1500,
        tls: VpnTlsConfig {
            verify: false,
            server_fingerprints: NoneOrSome::One(server.fingerprint.clone()),
            sni_hostname: NoneOrOne::Unspecified,
        },
        camouflage_secret: None,
        session_dns_alias: None,
    }
}

fn echo() -> ResolvedLocation {
    location(SERVER_IP, ECHO_PORT)
}

async fn tcp_echo(connector: &Client, payload: &[u8]) -> std::io::Result<()> {
    connector.echo(echo(), payload).await
}

const PASSWORD: &str = "correct horse";

#[tokio::test]
async fn tcp_crosses_the_tunnel_with_ms_chap_v2_and_sha256_binding() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    tcp_echo(&connector, &payload(256 * 1024)).await.unwrap();
    assert_eq!(server.stats.bindings_verified.load(Ordering::SeqCst), 1);
    assert_eq!(server.stats.early_packets.load(Ordering::SeqCst), 0);
}

/// A server offering SHA-1 only gets a SHA-1 binding it can verify.
#[tokio::test]
async fn a_sha1_server_gets_a_sha1_binding() {
    let server = testing::start(Options {
        hash_bitmask: 0x01,
        ..Options::default()
    })
    .await;
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    tcp_echo(&connector, b"sha-1").await.unwrap();
    assert_eq!(server.stats.bindings_verified.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn udp_crosses_the_tunnel() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    let mut stream = connector.connect_udp(echo()).await.unwrap();
    udp_echo(&mut stream, b"a datagram").await;
}

#[tokio::test]
async fn pap_works_when_listed() {
    let server = testing::start(Options {
        auth: ServerAuth::Pap,
        ..Options::default()
    })
    .await;
    let connector = connector(&server, vec![SstpAuthMethod::Pap], PASSWORD);
    tcp_echo(&connector, b"pap").await.unwrap();
    assert_eq!(
        server.stats.bindings_verified.load(Ordering::SeqCst),
        1,
        "PAP binds with a zero HLAK"
    );
}

#[tokio::test]
async fn a_server_that_insists_on_pap_is_refused_unless_pap_is_listed() {
    let server = testing::start(Options {
        auth: ServerAuth::Pap,
        ..Options::default()
    })
    .await;
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    let err = tcp_echo(&connector, b"x").await.unwrap_err();
    assert!(err.to_string().contains("requires PAP"), "{err}");
}

/// SoftEther's order: EAP first, MS-CHAPv2 once the client refuses it.
#[tokio::test]
async fn an_eap_proposal_is_refused_and_ms_chap_v2_follows() {
    let server = testing::start(Options {
        auth: ServerAuth::EapThenMsChapV2,
        ..Options::default()
    })
    .await;
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    tcp_echo(&connector, b"eap").await.unwrap();
}

#[tokio::test]
async fn a_server_that_insists_on_eap_is_refused_by_name() {
    let server = testing::start(Options {
        auth: ServerAuth::EapOnly,
        ..Options::default()
    })
    .await;
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    let err = tcp_echo(&connector, b"x").await.unwrap_err();
    assert!(err.to_string().contains("requires EAP"), "{err}");
}

#[tokio::test]
async fn a_wrong_password_fails_with_the_servers_code_and_not_the_password() {
    let server = testing::start(Options::default()).await;
    let wrong = "not the password";
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], wrong);
    let err = tcp_echo(&connector, b"x").await.unwrap_err();
    let text = err.to_string();
    assert!(text.contains("691"), "{text}");
    assert!(!text.contains(wrong) && !text.contains("alice"), "{text}");
    // The cooldown answers the next connection without redialling.
    let again = tcp_echo(&connector, b"x").await.unwrap_err();
    assert!(again.to_string().contains("cooldown"), "{again}");
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 1);
}

/// A certificate that does not match the pin is refused before any
/// credential is sent.
#[tokio::test]
async fn a_certificate_that_does_not_match_the_pin_is_refused() {
    let pinned = testing::start(Options::default()).await;
    let other = testing::start(Options::default()).await;
    let config = config_for(&pinned, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    let connector = connector_with(&other, config);
    let err = tcp_echo(&connector, b"x").await.unwrap_err();
    assert!(err.to_string().contains("fingerprint"), "{err}");
    assert_eq!(other.stats.sessions.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn connections_share_one_session() {
    let server = testing::start(Options::default()).await;
    let connector = Arc::new(connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD));
    let tasks: Vec<_> = (0..8)
        .map(|i| {
            let connector = connector.clone();
            tokio::spawn(async move { tcp_echo(&connector, &payload(32 * 1024 + i)).await })
        })
        .collect();
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 1);
}

/// The server's Call Disconnect ends the session; the next connection
/// builds a new one.
#[tokio::test]
async fn a_server_disconnect_is_followed_by_a_new_session() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    tcp_echo(&connector, b"first").await.unwrap();
    server.stats.disconnect.notify_waiters();
    connector.wait_until_dead().await;
    // The Ack is queued by the reader as it ends; the writer flushes it
    // before the connection closes ([MS-SSTP] §3.1.2.2).
    wait_for(
        || server.stats.disconnect_acks.load(Ordering::SeqCst) > 0,
        "the server never got its Disconnect Ack",
    )
    .await;
    tcp_echo(&connector, b"second").await.unwrap();
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_network_change_ends_the_session() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    tcp_echo(&connector, b"first").await.unwrap();
    connector.network_changed();
    connector.wait_until_dead().await;
    tcp_echo(&connector, b"second").await.unwrap();
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 2);
}

/// Three malformed PPP frames from the server are discarded, as RFC 1661
/// §5 says, and the session and the connection through it carry on.
#[tokio::test]
async fn malformed_ppp_frames_are_discarded_not_fatal() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    let mut stream = connector.connect_tcp(echo()).await.unwrap();
    stream.write_all(b"before").await.unwrap();
    let mut back = [0u8; 6];
    stream.read_exact(&mut back).await.unwrap();

    server.stats.garbage.notify_waiters();
    // The frames go out ahead of the next echo on the same connection.
    tokio::time::sleep(Duration::from_millis(100)).await;
    stream.write_all(b"after").await.unwrap();
    let mut back = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .expect("the session died on garbage")
        .unwrap();
    assert_eq!(&back, b"after");
    assert!(connector.alive());
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 1);
}

/// A stream open when its session dies ends, rather than waiting on a
/// netstack that is gone: the netstack closes every control it drops.
#[tokio::test]
async fn a_stream_open_across_the_sessions_death_ends() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    let mut stream = connector.connect_tcp(echo()).await.unwrap();
    stream.write_all(b"alive").await.unwrap();
    let mut back = [0u8; 5];
    stream.read_exact(&mut back).await.unwrap();

    connector.network_changed();
    connector.wait_until_dead().await;

    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("the read parked on a dead session");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    let write = tokio::time::timeout(Duration::from_secs(5), async {
        stream.write_all(&[0u8; 65536]).await?;
        stream.flush().await
    })
    .await
    .expect("the write parked on a dead session");
    assert!(write.is_err(), "a write on a dead session fails");
}

/// A burst shares TLS records: the writer drains what is queued into one
/// write. One record per packet is what sstp-client does.
#[tokio::test]
async fn a_burst_of_packets_shares_tls_records() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    tcp_echo(&connector, b"warm up").await.unwrap();
    let records = server.stats.client_records.load(Ordering::SeqCst);
    let packets = server.stats.client_packets.load(Ordering::SeqCst);
    tcp_echo(&connector, &payload(1024 * 1024)).await.unwrap();
    let records = server.stats.client_records.load(Ordering::SeqCst) - records;
    let packets = server.stats.client_packets.load(Ordering::SeqCst) - packets;
    // Usually four packets to a record, but how many are queued at once depends on scheduling.
    // One record per packet would fail this.
    assert!(
        records * 4 < packets * 3,
        "{packets} packets took {records} records"
    );
}

/// Answers every name with an IPv6 address first, as a dual-stack host's
/// resolver often does.
#[derive(Debug)]
struct SixFirst;

impl Resolver for SixFirst {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        let port = location.port();
        let v4 = location.address().hostname() == Some("dual.test");
        Box::pin(async move {
            let mut out = vec![SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1], port))];
            if v4 {
                out.push(SocketAddr::new(SERVER_IP.into(), port));
            }
            Ok(out)
        })
    }
}

/// The tunnel is IPv4 only, so a name is reached at its IPv4 address even
/// when the resolver lists an IPv6 one first, and a name with none is
/// refused by saying so. The first live run failed on exactly the first.
#[tokio::test]
async fn a_name_is_reached_at_its_ipv4_address() {
    let server = testing::start(Options::default()).await;
    let config = config_for(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    let connector = Client::with_resolver(
        server.address,
        ResolvedClientProxyConfig::Sstp(Box::new(config)),
        Arc::new(SixFirst),
    );
    let dual = ResolvedLocation::new(NetLocation::from_str("dual.test", Some(ECHO_PORT)).unwrap());
    let mut stream = connector.connect_tcp(dual).await.unwrap();
    stream.write_all(b"v4").await.unwrap();
    let mut back = [0u8; 2];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"v4");

    // The rule engine resolves a name to match it against an IP mask and
    // keeps the first address: an IPv6 one here, as on a dual-stack host.
    // The name still has an IPv4 address, and that is the one to use.
    let mut pre_resolved =
        ResolvedLocation::new(NetLocation::from_str("dual.test", Some(ECHO_PORT)).unwrap());
    pre_resolved.set_resolved(SocketAddr::from((
        [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1],
        ECHO_PORT,
    )));
    let mut stream = connector.connect_tcp(pre_resolved).await.unwrap();
    stream.write_all(b"pre").await.unwrap();
    let mut back = [0u8; 3];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"pre");

    let six_only =
        ResolvedLocation::new(NetLocation::from_str("six.test", Some(ECHO_PORT)).unwrap());
    let err = connector
        .connect_tcp(six_only)
        .await
        .err()
        .expect("an IPv6-only name cannot be reached");
    assert!(err.to_string().contains("IPv4 only"), "{err}");
}

fn chain_hop(server: &TestServer) -> serde_json::Value {
    serde_json::json!({
        "address": server.address.to_string(),
        "protocol": {
            "type": "sstp", "username": "alice", "password": PASSWORD,
            "tls": {"verify": false, "server_fingerprints": [server.fingerprint]},
        },
    })
}

/// The production path: configuration text, validation, the selector, the chain. Rules that
/// name the same server share its session, which a server may allow only one of.
#[tokio::test]
async fn configured_chains_to_one_server_share_a_session() {
    let server = testing::start(Options::default()).await;
    let first = selector(serde_json::json!([chain_hop(&server)]));
    let second = selector(serde_json::json!([chain_hop(&server)]));
    echo_through(&first, echo()).await;
    echo_through(&second, echo()).await;
    drop(first);
    echo_through(&second, echo()).await;
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_vpn_is_reached_through_another_hop() {
    let server = testing::start(Options::default()).await;
    let (proxy, connections) = socks_proxy().await;
    let socks = serde_json::json!({"address": proxy.to_string(), "protocol": {"type": "socks"}});
    let selector = selector(serde_json::json!([socks, chain_hop(&server)]));
    echo_through(&selector, echo()).await;
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 1);
}

/// Stands for the server's DNS. Nothing in the tests is at this address.
const ALIAS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

/// The alias reaches the DNS server the server gave, over TCP and UDP; other addresses stay
/// what they are.
#[tokio::test]
async fn the_alias_reaches_the_servers_dns() {
    let server = testing::start(Options::default()).await;
    let mut config = config_for(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    config.session_dns_alias = Some(ALIAS.into());
    let connector = connector_with(&server, config);
    let answers = lookup(&connector, location(ALIAS, DNS_PORT)).await.unwrap();
    assert_eq!(answers, [DNS_ANSWER; 2]);
    let answers = lookup(&connector, location(SERVER_IP, DNS_PORT))
        .await
        .unwrap();
    assert_eq!(answers, [DNS_ANSWER; 2]);
    tcp_echo(&connector, b"elsewhere").await.unwrap();
}

/// As KVN configures it: a DNS server at the alias, through the client group the rule uses,
/// resolves through the server's DNS and shares the rule's session.
#[tokio::test]
async fn a_dns_server_at_the_alias_shares_the_rules_session() {
    let server = testing::start(Options::default()).await;
    let mut hop = chain_hop(&server);
    hop["protocol"]["session_dns_alias"] = ALIAS.to_string().into();
    let configs = serde_json::from_value(serde_json::json!([
        {"client_group": "vpn", "client_chains": [hop]},
        {
            "dns_group": "server",
            "dns_servers": [{"url": format!("tcp://{ALIAS}:{DNS_PORT}"), "client_chain": "vpn"}],
        },
        {
            "address": "127.0.0.1:0",
            "protocol": {"type": "socks"},
            "rules": [{"mask": "0.0.0.0/0", "action": "allow", "client_chain": "vpn"}],
        },
    ]))
    .unwrap();
    let validated = crate::config::create_server_configs(configs).unwrap();
    let registry = crate::dns::build_dns_registry(validated.dns_groups)
        .await
        .unwrap();
    let resolver = registry.get_by_name("server").unwrap();
    let name = NetLocation::from_str("a.test", Some(80)).unwrap();
    let addresses = resolver.resolve_location(&name).await.unwrap();
    assert_eq!(addresses, [SocketAddr::from((DNS_ANSWER, 80))]);

    let rules = validated
        .configs
        .into_iter()
        .find_map(|config| match config {
            crate::config::ResolvedConfig::Server(server) => Some(server.rules),
            _ => None,
        })
        .unwrap();
    let selector = crate::tcp::tcp_client_handler_factory::create_tcp_client_proxy_selector(
        rules.into_vec(),
        crate::vpn::testing::resolver(),
    )
    .unwrap();
    echo_through(&selector, echo()).await;
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 1);
}

/// Keenetic's camouflage mode: the request must carry the secret as the
/// URI's query string. Without it, or with the wrong one, the server is a
/// web server answering 404, and the error says what that means without
/// repeating the secret.
#[tokio::test]
async fn a_camouflaged_server_needs_its_secret_on_the_request() {
    const SECRET: &str = "0123abcd";
    let server = testing::start(Options {
        camouflage_secret: Some(SECRET),
        ..Options::default()
    })
    .await;

    let plain = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    let err = tcp_echo(&plain, b"x").await.unwrap_err();
    assert!(
        err.to_string().contains("404") && err.to_string().contains("set camouflage_secret"),
        "{err}"
    );

    let mut wrong = config_for(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    wrong.camouflage_secret = Some("not-it".to_string().into());
    let wrong = connector_with(&server, wrong);
    let err = tcp_echo(&wrong, b"x").await.unwrap_err();
    let text = err.to_string();
    assert!(text.contains("secret may be wrong"), "{text}");
    assert!(!text.contains("not-it"), "{text}");

    let mut right = config_for(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    right.camouflage_secret = Some(SECRET.to_string().into());
    let right = connector_with(&server, right);
    tcp_echo(&right, b"camouflaged").await.unwrap();
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 1);
}

/// The server's LCP Terminate-Request is answered with a Terminate-Ack
/// before the session ends, and the next connection opens a new one.
#[tokio::test]
async fn a_terminate_request_is_acked_before_the_session_ends() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    tcp_echo(&connector, b"first").await.unwrap();
    server.stats.terminate.notify_waiters();
    connector.wait_until_dead().await;
    wait_for(
        || server.stats.terminate_acks.load(Ordering::SeqCst) > 0,
        "the server never got its Terminate-Ack",
    )
    .await;
    tcp_echo(&connector, b"second").await.unwrap();
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn dropping_the_outbound_sends_a_goodbye() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server, vec![SstpAuthMethod::Mschapv2], PASSWORD);
    tcp_echo(&connector, b"x").await.unwrap();
    let _network = connector.close();
    wait_for(
        || server.stats.disconnects.load(Ordering::SeqCst) > 0,
        "no goodbye",
    )
    .await;
}
