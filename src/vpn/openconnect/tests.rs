//! End to end: the OpenConnect connector against the server double in
//! `testing.rs`, TCP and UDP echoed through the whole path.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::testing::{self, ECHO_PORT, Options, SERVER_IP, SERVER_IP6, TestServer};
use crate::address::ResolvedLocation;
use crate::config::ResolvedClientProxyConfig;
use crate::option_util::{NoneOrOne, NoneOrSome};
use crate::vpn::config::{OpenConnectClientConfig, VpnTlsConfig};
use crate::vpn::testing::{
    Client, DNS_ANSWER, DNS_PORT, echo_through, location, lookup, payload, selector, socks_proxy,
    udp_echo, wait_for,
};

const PASSWORD: &str = "correct horse";

fn config_for(server: &TestServer, password: &str) -> OpenConnectClientConfig {
    OpenConnectClientConfig {
        username: "alice".into(),
        password: password.to_string().into(),
        group: None,
        path: "/".into(),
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

fn connector_with(server: &TestServer, config: OpenConnectClientConfig) -> Client {
    let protocol = ResolvedClientProxyConfig::Openconnect(Box::new(config));
    Client::new(server.address, protocol)
}

fn connector(server: &TestServer) -> Client {
    connector_with(server, config_for(server, PASSWORD))
}

fn echo() -> ResolvedLocation {
    location(SERVER_IP, ECHO_PORT)
}

fn echo6() -> ResolvedLocation {
    location(SERVER_IP6, ECHO_PORT)
}

async fn tcp_echo(connector: &Client, payload: &[u8]) -> std::io::Result<()> {
    connector.echo(echo(), payload).await
}

async fn wait_for_count(counter: &AtomicUsize, what: &str) {
    wait_for(|| counter.load(Ordering::SeqCst) > 0, what).await;
}

#[tokio::test]
async fn tcp_crosses_the_tunnel() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server);
    tcp_echo(&connector, &payload(256 * 1024)).await.unwrap();
    assert_eq!(server.stats.logins.load(Ordering::SeqCst), 1);
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn udp_crosses_the_tunnel() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server);
    let mut stream = connector.connect_udp(echo()).await.unwrap();
    udp_echo(&mut stream, b"a datagram").await;
}

/// ocserv assigns an IPv6 address beside the IPv4 one when configured to;
/// a destination of either family is then carried. Without one, an IPv6
/// destination is refused by saying what the session carries.
#[tokio::test]
async fn ipv6_destinations_cross_when_the_server_assigns_an_address() {
    let server = testing::start(Options {
        ipv6: true,
        ..Options::default()
    })
    .await;
    let dual = connector(&server);
    dual.echo(echo6(), b"six").await.unwrap();
    tcp_echo(&dual, b"four").await.unwrap();
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 1);

    let four_only = testing::start(Options::default()).await;
    let four = connector(&four_only);
    let err = four.echo(echo6(), b"six").await.unwrap_err();
    assert!(err.to_string().contains("IPv4 only"), "{err}");
}

/// Even when the server echoes what was sent, as a careless gateway
/// might, the error does not.
#[tokio::test]
async fn a_wrong_password_fails_without_the_password_in_the_error() {
    let server = testing::start(Options {
        echo_credentials: true,
        ..Options::default()
    })
    .await;
    let wrong = "not the password";
    let connector = connector_with(&server, config_for(&server, wrong));
    let err = tcp_echo(&connector, b"x").await.unwrap_err();
    let text = err.to_string();
    assert!(text.contains("authentication failed"), "{text}");
    assert!(!text.contains(wrong) && !text.contains("alice"), "{text}");
    let again = tcp_echo(&connector, b"x").await.unwrap_err();
    assert!(again.to_string().contains("cooldown"), "{again}");
    assert_eq!(server.stats.logins.load(Ordering::SeqCst), 0);
}

/// A server that asks for a second password gets a refusal naming the
/// field, not a guess.
#[tokio::test]
async fn a_second_factor_is_named_and_refused() {
    let server = testing::start(Options {
        second_password: true,
        echo_credentials: true,
        ..Options::default()
    })
    .await;
    let connector = connector(&server);
    let err = tcp_echo(&connector, b"x").await.unwrap_err();
    let text = err.to_string();
    assert!(text.contains("secondary_password"), "{text}");
    assert!(text.contains("Password2"), "{text}");
    // The form's label echoed the password; the error does not.
    assert!(!text.contains(PASSWORD), "{text}");
}

/// A server that asks for the password again after taking one wants a
/// challenge answer or a one-time code, not the same password: refused by
/// saying so, with the server's own prompt, and the password is not sent
/// twice.
#[tokio::test]
async fn a_repeated_password_prompt_is_refused() {
    let server = testing::start(Options {
        ask_password_again: true,
        ..Options::default()
    })
    .await;
    let err = tcp_echo(&connector(&server), b"x").await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("password again"), "{err}");
    assert!(err.to_string().contains("Enter the next token"), "{err}");
    assert_eq!(server.stats.logins.load(Ordering::SeqCst), 0);
}

/// The server's message is redacted before its line breaks are flattened:
/// a password that spans a line, echoed back, must not survive as two
/// words with a space between.
#[tokio::test]
async fn a_password_with_a_line_break_echoed_in_the_retry_form_is_redacted() {
    const TWO_LINES: &str = "first\nsecond";
    let server = testing::start(Options {
        password: TWO_LINES,
        ask_password_again: true,
        password_again_message: "Login failed for first\nsecond. Please enter your password.",
        ..Options::default()
    })
    .await;
    let config = config_for(&server, TWO_LINES);
    let err = tcp_echo(&connector_with(&server, config), b"x")
        .await
        .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("[redacted]"), "{text}");
    assert!(
        !text.contains("first second") && !text.contains(TWO_LINES),
        "{text}"
    );
}

/// The parser trims the message, so a password ending in a line break,
/// echoed at the message's edge, comes back without it: the trimmed form
/// is redacted too. The double trims what it reads as well, so it is
/// given the trimmed password and accepts the client's longer one.
#[tokio::test]
async fn a_password_ending_in_a_line_break_echoed_at_the_message_edge_is_redacted() {
    const TRAILING: &str = "first\nsecond\n";
    let server = testing::start(Options {
        password: TRAILING.trim(),
        ask_password_again: true,
        password_again_message: "Login failed for first\nsecond\n",
        ..Options::default()
    })
    .await;
    let err = tcp_echo(
        &connector_with(&server, config_for(&server, TRAILING)),
        b"x",
    )
    .await
    .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("[redacted]"), "{text}");
    // "second password" is the error's own wording; the secret's words are
    // "first" and "second" together.
    assert!(!text.contains("first"), "{text}");
}

/// ocserv answers a wrong password with the same password-only form, no
/// `<error>`, and "Login failed." in the message (seen live, 2026-11-02):
/// the error carries that text, so the user reads a refused login rather
/// than an unsupported second factor, and never the password.
#[tokio::test]
async fn ocservs_login_failed_form_is_reported_as_the_refusal_it_is() {
    let server = testing::start(Options {
        ask_password_again: true,
        password_again_message: "Login failed.\nPlease enter your password.",
        ..Options::default()
    })
    .await;
    let err = tcp_echo(&connector(&server), b"x").await.unwrap_err();
    let text = err.to_string();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(text.contains("did not accept the login"), "{text}");
    assert!(text.contains("Login failed."), "{text}");
    assert!(!text.contains(PASSWORD), "{text}");
    assert_eq!(server.stats.logins.load(Ordering::SeqCst), 0);
}

/// A DPD request whose echo would not fit one TLS record gets a bare
/// response: still an answer, still one record.
#[tokio::test]
async fn a_big_dpd_request_gets_a_bare_answer() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server);
    tcp_echo(&connector, b"x").await.unwrap();
    let records = server.stats.client_records.load(Ordering::SeqCst);
    let frames = server.stats.client_frames.load(Ordering::SeqCst);
    server.stats.big_dpd.notify_waiters();
    wait_for_count(&server.stats.client_dpd_responses, "no DPD response").await;
    assert!(connector.alive());
    let records = server.stats.client_records.load(Ordering::SeqCst) - records;
    let frames = server.stats.client_frames.load(Ordering::SeqCst) - frames;
    // The first connection's close may be among them.
    assert_eq!(frames, records, "one bare response in one record");
}

#[tokio::test]
async fn the_group_is_selected_or_the_first_offered() {
    let server = testing::start(Options {
        groups: vec!["Route", "All"],
        ..Options::default()
    })
    .await;
    let mut config = config_for(&server, PASSWORD);
    config.group = Some("All".into());
    tcp_echo(&connector_with(&server, config), b"all")
        .await
        .unwrap();
    tcp_echo(&connector(&server), b"first").await.unwrap();
    assert_eq!(
        *server.stats.groups_selected.lock().unwrap(),
        ["All", "Route"]
    );

    let mut config = config_for(&server, PASSWORD);
    config.group = Some("Nope".into());
    let err = tcp_echo(&connector_with(&server, config), b"x")
        .await
        .unwrap_err();
    assert!(err.to_string().contains("\"Route\", \"All\""), "{err}");
}

/// The cookie survives the session: a tunnel that dropped comes back with
/// `CONNECT` alone, as `cstp_reconnect` does (`cstp.c:785-800`).
#[tokio::test]
async fn the_cookie_is_reused_after_a_server_disconnect() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server);
    tcp_echo(&connector, b"first").await.unwrap();
    server.stats.disconnect.notify_waiters();
    connector.wait_until_dead().await;
    tcp_echo(&connector, b"second").await.unwrap();
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 2);
    assert_eq!(
        server.stats.logins.load(Ordering::SeqCst),
        1,
        "no second login"
    );
}

/// A cookie the server no longer accepts gets a 401 to `CONNECT`
/// (`cstp.c:379-380`); the client authenticates again, once.
#[tokio::test]
async fn a_refused_cookie_is_followed_by_a_fresh_login() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server);
    tcp_echo(&connector, b"first").await.unwrap();
    connector.network_changed();
    connector.wait_until_dead().await;
    server
        .stats
        .refuse_next_cookie
        .store(true, Ordering::SeqCst);
    tcp_echo(&connector, b"second").await.unwrap();
    assert_eq!(server.stats.logins.load(Ordering::SeqCst), 2);
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_terminate_ends_the_session_and_the_next_connection_reconnects() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server);
    tcp_echo(&connector, b"first").await.unwrap();
    server.stats.terminate.notify_waiters();
    connector.wait_until_dead().await;
    tcp_echo(&connector, b"second").await.unwrap();
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 2);
}

/// Camouflage: the request must carry the secret as the URI's query.
/// Without it, or with the wrong one, the server is a web server
/// answering 404, and the error says what that means without repeating
/// the secret.
#[tokio::test]
async fn a_camouflaged_server_needs_its_secret_on_the_first_request() {
    const SECRET: &str = "0123abcd";
    let server = testing::start(Options {
        camouflage_secret: Some(SECRET),
        ..Options::default()
    })
    .await;

    let err = tcp_echo(&connector(&server), b"x").await.unwrap_err();
    assert!(
        err.to_string().contains("404") && err.to_string().contains("set camouflage_secret"),
        "{err}"
    );

    let mut wrong = config_for(&server, PASSWORD);
    wrong.camouflage_secret = Some("not-it".to_string().into());
    let err = tcp_echo(&connector_with(&server, wrong), b"x")
        .await
        .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("secret may be wrong"), "{text}");
    assert!(!text.contains("not-it"), "{text}");

    let mut right = config_for(&server, PASSWORD);
    right.camouflage_secret = Some(SECRET.to_string().into());
    let connector = connector_with(&server, right);
    tcp_echo(&connector, b"camouflaged").await.unwrap();
    // ocserv under camouflage answers a refused cookie on CONNECT with 405
    // (`worker-auth.c:1300-1304`); that is a refused cookie, not a wrong
    // secret, and the client logs in again.
    server.stats.disconnect.notify_waiters();
    connector.wait_until_dead().await;
    server
        .stats
        .refuse_next_cookie
        .store(true, Ordering::SeqCst);
    tcp_echo(&connector, b"relogin").await.unwrap();
    assert_eq!(server.stats.logins.load(Ordering::SeqCst), 2);
    // The reconnect with the cookie makes no POST, so it carries no secret:
    // ocserv gates CONNECT on the cookie and would 404 a query on it.
    server.stats.disconnect.notify_waiters();
    connector.wait_until_dead().await;
    tcp_echo(&connector, b"again").await.unwrap();
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 3);
    assert_eq!(server.stats.logins.load(Ordering::SeqCst), 2);

    // With `camouflage_realm` set, ocserv's refusal is a 401 with a realm
    // before any credential went out: the hint, not "wrong password".
    let realm = testing::start(Options {
        camouflage_secret: Some(SECRET),
        camouflage_realm: true,
        ..Options::default()
    })
    .await;
    let unaware = connector_with(&realm, config_for(&realm, PASSWORD));
    let err = tcp_echo(&unaware, b"x").await.unwrap_err();
    assert!(
        err.to_string().contains("401") && err.to_string().contains("set camouflage_secret"),
        "{err}"
    );
}

#[tokio::test]
async fn a_certificate_that_does_not_match_the_pin_is_refused() {
    let pinned = testing::start(Options::default()).await;
    let other = testing::start(Options::default()).await;
    let connector = connector_with(&other, config_for(&pinned, PASSWORD));
    let err = tcp_echo(&connector, b"x").await.unwrap_err();
    assert!(err.to_string().contains("fingerprint"), "{err}");
    assert_eq!(other.stats.logins.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn connections_share_one_session() {
    let server = testing::start(Options::default()).await;
    let connector = Arc::new(connector(&server));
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

/// The server's DPD request is answered with its contents.
#[tokio::test]
async fn a_dpd_request_is_answered() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server);
    tcp_echo(&connector, b"x").await.unwrap();
    server.stats.dpd.notify_waiters();
    wait_for_count(&server.stats.client_dpd_responses, "no DPD response").await;
    assert!(connector.alive());
}

/// With nothing received for the DPD interval the client probes, and with
/// nothing for twice it the session is dead (`mainloop.c:454-492`).
#[tokio::test]
async fn a_silent_server_is_probed_and_then_given_up() {
    let server = testing::start(Options {
        dpd: 1,
        ..Options::default()
    })
    .await;
    let connector = connector(&server);
    tcp_echo(&connector, b"x").await.unwrap();
    server.stats.mute.store(true, Ordering::SeqCst);
    let started = tokio::time::Instant::now();
    connector.wait_until_dead().await;
    assert!(
        server.stats.client_dpd_requests.load(Ordering::SeqCst) >= 1,
        "the client probed before giving up"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
}

/// With nothing sent for the keepalive interval the client sends one.
#[tokio::test]
async fn an_idle_client_sends_keepalives() {
    let server = testing::start(Options {
        keepalive: 1,
        dpd: 0,
        ..Options::default()
    })
    .await;
    let connector = connector(&server);
    tcp_echo(&connector, b"x").await.unwrap();
    wait_for_count(&server.stats.client_keepalives, "no keepalive").await;
    assert!(connector.alive());
}

/// ocserv ends a session whose TLS record holds other than one frame, so
/// every frame is its own record: as many records as frames.
#[tokio::test]
async fn every_frame_is_its_own_tls_record() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server);
    tcp_echo(&connector, b"warm up").await.unwrap();
    let records = server.stats.client_records.load(Ordering::SeqCst);
    let frames = server.stats.client_frames.load(Ordering::SeqCst);
    tcp_echo(&connector, &payload(1024 * 1024)).await.unwrap();
    // Everything the client wrote is in: one more frame, one more record.
    tcp_echo(&connector, b"flush").await.unwrap();
    let records = server.stats.client_records.load(Ordering::SeqCst) - records;
    let frames = server.stats.client_frames.load(Ordering::SeqCst) - frames;
    assert!(frames > 100, "{frames} frames");
    assert_eq!(records, frames, "{frames} frames in {records} records");
}

/// The same rule under backpressure: the server stops reading, the
/// client's socket fills, and a frame must still go out whole. (The TLS
/// stream drains each record before the next write, so rustls's buffer
/// limit never truncates a frame here; this guards the rule, not that
/// mechanism, and fails on the batching defect as the test above does.)
#[tokio::test]
async fn every_frame_is_its_own_tls_record_under_backpressure() {
    let server = testing::start(Options {
        receive_buffer: Some(64 * 1024),
        ..Options::default()
    })
    .await;
    let connector = connector(&server);
    tcp_echo(&connector, b"warm up").await.unwrap();
    let records = server.stats.client_records.load(Ordering::SeqCst);
    let frames = server.stats.client_frames.load(Ordering::SeqCst);
    server.stats.stall_ms.store(1500, Ordering::SeqCst);
    tcp_echo(&connector, &payload(4 * 1024 * 1024))
        .await
        .unwrap();
    tcp_echo(&connector, b"flush").await.unwrap();
    let records = server.stats.client_records.load(Ordering::SeqCst) - records;
    let frames = server.stats.client_frames.load(Ordering::SeqCst) - frames;
    assert!(frames > 100, "{frames} frames");
    assert_eq!(records, frames, "{frames} frames in {records} records");
}

/// A frame of a type neither side knows is ignored, as ocserv ignores it.
#[tokio::test]
async fn an_unknown_frame_type_is_ignored() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server);
    let mut stream = connector.connect_tcp(echo()).await.unwrap();
    stream.write_all(b"before").await.unwrap();
    let mut back = [0u8; 6];
    stream.read_exact(&mut back).await.unwrap();
    server.stats.unknown_frame.notify_waiters();
    tokio::time::sleep(Duration::from_millis(100)).await;
    stream.write_all(b"after").await.unwrap();
    let mut back = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
        .await
        .expect("the session died on an unknown frame")
        .unwrap();
    assert_eq!(&back, b"after");
    assert!(connector.alive());
}

#[tokio::test]
async fn a_network_change_ends_the_session() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server);
    tcp_echo(&connector, b"first").await.unwrap();
    connector.network_changed();
    connector.wait_until_dead().await;
    tcp_echo(&connector, b"second").await.unwrap();
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 2);
}

/// The same, as the app reports it. In a process of its own, as it reaches every session there.
#[tokio::test]
async fn a_reported_network_change_ends_the_session() {
    const CHILD: &str = "SHOES_OPENCONNECT_NETWORK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        shoes_test_support::isolated::run_isolated(
            "vpn::openconnect::tests::a_reported_network_change_ends_the_session",
            CHILD,
            "1",
        );
        return;
    }
    let server = testing::start(Options::default()).await;
    let connector = connector(&server);
    tcp_echo(&connector, b"first").await.unwrap();
    assert_eq!(crate::kvn::hooks::network_changed(), 1);
    connector.wait_until_dead().await;
    assert_eq!(crate::kvn::hooks::network_changed(), 0);
    tcp_echo(&connector, b"second").await.unwrap();
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 2);
}

/// The outbound going away says goodbye: a DISCONNECT with the user
/// reason, so the server frees the session.
#[tokio::test]
async fn dropping_the_outbound_sends_a_goodbye() {
    let server = testing::start(Options::default()).await;
    let connector = connector(&server);
    tcp_echo(&connector, b"x").await.unwrap();
    let _network = connector.close();
    wait_for_count(&server.stats.byes, "no goodbye").await;
}

fn chain_hop(server: &TestServer) -> serde_json::Value {
    serde_json::json!({
        "address": server.address.to_string(),
        "protocol": {
            "type": "openconnect", "username": "alice", "password": PASSWORD,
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
const ALIAS: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 53);

fn with_alias(server: &TestServer) -> Client {
    let mut config = config_for(server, PASSWORD);
    config.session_dns_alias = Some(ALIAS.into());
    connector_with(server, config)
}

/// The alias reaches the DNS server the server gave, over TCP and UDP; on another port it is
/// an address like any other.
#[tokio::test]
async fn the_alias_reaches_the_servers_dns() {
    let server = testing::start(Options::default()).await;
    let connector = with_alias(&server);
    let answers = lookup(&connector, location(ALIAS, DNS_PORT)).await.unwrap();
    assert_eq!(answers, [DNS_ANSWER; 2]);
    tcp_echo(&connector, b"elsewhere").await.unwrap();
}

/// A server that gave no DNS server: the alias fails at once and says why, so that a DNS
/// client can try its next server, and the session goes on.
#[tokio::test]
async fn the_alias_without_a_dns_server_fails_and_says_so() {
    let server = testing::start(Options {
        dns: false,
        ..Options::default()
    })
    .await;
    let connector = with_alias(&server);
    let err = lookup(&connector, location(ALIAS, DNS_PORT))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrNotAvailable, "{err}");
    assert!(err.to_string().contains("gave none"), "{err}");
    tcp_echo(&connector, b"still up").await.unwrap();
    assert_eq!(server.stats.sessions.load(Ordering::SeqCst), 1);
}
