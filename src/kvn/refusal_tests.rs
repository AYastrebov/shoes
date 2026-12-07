use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::time::Duration;

use etherparse::{NetHeaders, PacketBuilder, PacketHeaders, TransportHeader};
use tokio::sync::oneshot;
use tokio::time::timeout;

use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::{NativeResolver, Resolver};
use crate::tcp::tcp_client_handler_factory::create_test_selector;
use crate::tun::{TunServerConfig, run_tun_server};

/// KVN's rules for a server that has no IPv6. The order is KVN's too.
const IPV4_ONLY: [&str; 3] = [
    r#"{masks: ["10.0.0.0/8", "192.168.0.0/16", "::1/128", "fc00::/7"], action: block}"#,
    r#"{masks: ["0.0.0.0/1", "128.0.0.0/1"], action: allow}"#,
    r#"{masks: "::/0", action: block}"#,
];

/// And for one that has it.
const IPV6_TOO: [&str; 2] = [
    r#"{masks: ["10.0.0.0/8", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"], action: block}"#,
    r#"{masks: ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"], action: allow}"#,
];

fn resolver() -> Arc<dyn Resolver> {
    Arc::new(NativeResolver::new())
}

fn selector(rules: &[&str]) -> ClientProxySelector {
    let rules = rules
        .iter()
        .map(|rule| crate::config::test_support::from_yaml(rule).unwrap())
        .collect();
    create_test_selector(rules, resolver()).unwrap()
}

#[track_caller]
fn assert_refuses(selector: &ClientProxySelector, address: &str, expected: bool) {
    let refuses = selector.refuses(address.parse().unwrap());
    assert_eq!(refuses, expected, "{address}");
}

#[test]
fn the_rules_decide() {
    let ipv4_only = selector(&IPV4_ONLY);
    assert_refuses(&ipv4_only, "198.51.100.9:443", false);
    assert_refuses(&ipv4_only, "10.1.2.3:443", true);
    assert_refuses(&ipv4_only, "[fd00::1]:443", true);
    assert_refuses(&ipv4_only, "[2001:db8::1]:443", true);
    // An IPv4 address in the form of IPv6 is the IPv4 address.
    assert_refuses(&ipv4_only, "[::ffff:198.51.100.9]:443", false);

    let ipv6_too = selector(&IPV6_TOO);
    assert_refuses(&ipv6_too, "198.51.100.9:443", false);
    assert_refuses(&ipv6_too, "[2001:db8::1]:443", false);
    assert_refuses(&ipv6_too, "192.168.1.1:443", true);
    assert_refuses(&ipv6_too, "[fe80::1]:443", true);

    let one_port = selector(&[r#"{masks: "0.0.0.0/0:443", action: allow}"#]);
    assert_refuses(&one_port, "198.51.100.9:443", false);
    assert_refuses(&one_port, "198.51.100.9:80", true);
}

#[test]
fn a_name_that_may_be_found_decides_later() {
    let rules = [
        r#"{masks: "example.com", action: allow}"#,
        r#"{masks: "0.0.0.0/0", action: block}"#,
    ];
    assert_refuses(
        &selector(&rules).with_sniff(true),
        "198.51.100.9:443",
        false,
    );
    assert_refuses(
        &selector(&rules).with_sniff(false),
        "198.51.100.9:443",
        true,
    );
}

#[test]
fn dns_that_is_answered_here_is_not_refused() {
    let hijack = selector(&IPV4_ONLY).with_dns_interception(resolver(), true);
    assert_refuses(&hijack, "192.168.1.1:53", false);
    assert_refuses(&hijack, "192.168.1.1:443", true);
    assert_refuses(&selector(&IPV4_ONLY), "192.168.1.1:53", true);
}

fn syn(source: SocketAddr, target: SocketAddr) -> Vec<u8> {
    let builder = match (source, target) {
        (SocketAddr::V4(source), SocketAddr::V4(target)) => {
            PacketBuilder::ipv4(source.ip().octets(), target.ip().octets(), 64)
        }
        (SocketAddr::V6(source), SocketAddr::V6(target)) => {
            PacketBuilder::ipv6(source.ip().octets(), target.ip().octets(), 64)
        }
        _ => unreachable!(),
    };
    let mut packet = Vec::new();
    builder
        .tcp(source.port(), target.port(), 100, 8192)
        .syn()
        .write(&mut packet, &[])
        .unwrap();
    packet
}

/// What the TUN server answers a connection attempt with.
async fn answer(wire: &tokio::net::UnixDatagram, source: &str, target: &str) -> &'static str {
    let (source, target) = (source.parse().unwrap(), target.parse().unwrap());
    wire.send(&syn(source, target)).await.unwrap();
    let mut buffer = [0; 2048];
    loop {
        let length = timeout(Duration::from_secs(10), wire.recv(&mut buffer))
            .await
            .unwrap_or_else(|_| panic!("no answer from {target}"))
            .unwrap();
        let packet = PacketHeaders::from_ip_slice(&buffer[..length]).unwrap();
        let from = match packet.net.unwrap() {
            NetHeaders::Ipv4(ip, _) => std::net::IpAddr::from(ip.source),
            NetHeaders::Ipv6(ip, _) => std::net::IpAddr::from(ip.source),
            _ => unreachable!(),
        };
        let Some(TransportHeader::Tcp(tcp)) = packet.transport else {
            continue;
        };
        // An earlier connection may be sending again.
        if (from, tcp.source_port, tcp.destination_port)
            != (target.ip(), target.port(), source.port())
        {
            continue;
        }
        assert_eq!(tcp.acknowledgment_number, 101);
        return match (tcp.syn, tcp.rst) {
            (true, false) => "accepted",
            (false, true) => "refused",
            _ => "neither",
        };
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blocked_connection_is_refused_before_it_opens() {
    let (wire, tun) = UnixDatagram::pair().unwrap();
    wire.set_nonblocking(true).unwrap();
    let wire = tokio::net::UnixDatagram::from_std(wire).unwrap();
    let config = TunServerConfig::new()
        .raw_fd(tun.as_raw_fd())
        .close_fd_on_drop(false)
        .packet_information(false);
    let (shutdown, shutdown_rx) = oneshot::channel();
    let server = tokio::spawn(run_tun_server(
        config,
        Arc::new(selector(&IPV4_ONLY)),
        resolver(),
        shutdown_rx,
    ));

    for (source, target, expected) in [
        ("10.0.0.2:12001", "198.51.100.9:443", "accepted"),
        ("10.0.0.2:12002", "192.168.1.1:443", "refused"),
        ("[fd00::2]:12003", "[2001:db8::1]:443", "refused"),
        // Refusing one takes nothing from the next.
        ("10.0.0.2:12004", "198.51.100.9:443", "accepted"),
        ("[fd00::2]:12003", "[2001:db8::1]:443", "refused"),
    ] {
        assert_eq!(answer(&wire, source, target).await, expected, "{target}");
    }

    shutdown.send(()).unwrap();
    timeout(Duration::from_secs(10), server)
        .await
        .expect("the TUN server did not stop")
        .unwrap()
        .unwrap();
}
