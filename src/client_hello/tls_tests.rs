//! Shaped hellos on ordinary TLS.

use std::io::{Read, Write};
use std::sync::Arc;

use rustls::{HandshakeKind, ProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::ClientHello;
use super::profile::Hello;
use super::tests::{BROWSERS, Shape, ja4, key_shares};
use crate::address::NetLocation;
use crate::config::{ResolvedClientProxyConfig, TlsKeyExchangeGroups};
use crate::resolver::NativeResolver;

const BOTH: &[&str] = &["h2", "http/1.1"];
const ALPNS: [&[&str]; 4] = [BOTH, &["http/1.1"], &["h2"], &[]];

fn client_config(browser: ClientHello, alpn: &[&str], verify: bool) -> rustls::ClientConfig {
    crate::rustls_config_util::try_create_client_config_with_hello(
        verify,
        Vec::new(),
        alpn.iter().map(|name| name.to_string()).collect(),
        true,
        None,
        false,
        &TlsKeyExchangeGroups::default(),
        browser,
    )
    .unwrap()
}

/// The ClientHello message at the start of `wire`.
fn message(wire: &[u8]) -> &[u8] {
    assert_eq!(wire[..3], [22, 3, 1]);
    &wire[5..5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]))]
}

fn tls_hello(config: &Arc<rustls::ClientConfig>, server_name: &str) -> Vec<u8> {
    let mut client =
        rustls::ClientConnection::new(config.clone(), server_name.to_string().try_into().unwrap())
            .unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    message(&wire).to_vec()
}

/// The shape of a capture as the browser would send it for `alpn`.
fn expected_shape(browser: ClientHello, capture: &Hello<'_>, alpn: &[&str]) -> Shape {
    let mut shape = Shape::of(browser, capture);
    if alpn.is_empty() {
        shape.extensions.remove(&16);
        shape.order.retain(|typ| *typ != 16);
    } else if alpn != BOTH {
        let mut list = Vec::new();
        for name in alpn {
            list.push(name.len() as u8);
            list.extend(name.as_bytes());
        }
        let mut body = (list.len() as u16).to_be_bytes().to_vec();
        body.extend(list);
        shape.extensions.insert(16, body);
    }
    if !alpn.contains(&"h2") {
        shape.extensions.remove(&17613);
    }
    shape
}

#[test]
fn ordinary_tls_hellos_match_the_captured_browsers() {
    for (browser, capture, expected_ja4, server_name) in BROWSERS {
        let captured = Hello::parse(capture).unwrap();
        for alpn in ALPNS {
            let config = Arc::new(client_config(browser, alpn, false));
            for _ in 0..20 {
                let bytes = tls_hello(&config, server_name);
                let hello = Hello::parse(&bytes).unwrap();
                assert_eq!(
                    Shape::of(browser, &hello),
                    expected_shape(browser, &captured, alpn),
                    "{browser:?} {alpn:?}"
                );
                assert_eq!(hello.extension(0), captured.extension(0));
                if alpn == BOTH {
                    assert_eq!(ja4(&hello), expected_ja4);
                    assert_eq!(hello.prefix.len(), captured.prefix.len());
                }
            }
        }
    }
}

#[test]
fn ordinary_tls_key_shares_follow_the_browser() {
    for (browser, ..) in BROWSERS {
        let bytes = tls_hello(&Arc::new(client_config(browser, BOTH, false)), "a.example");
        let shares = key_shares(&Hello::parse(&bytes).unwrap());
        // The hybrid share ends with its X25519 key.
        match browser {
            ClientHello::Chrome => {
                assert_eq!(shares.len(), 3);
                assert_ne!(shares[1].1[1184..], shares[2].1);
            }
            _ => {
                assert_eq!(shares.len(), 3);
                assert_eq!(shares[0].1[1184..], shares[1].1);
                assert_eq!((shares[2].1.len(), shares[2].1[0]), (65, 4));
            }
        }
    }
}

#[test]
fn rustls_keeps_the_library_hello() {
    let plain = crate::rustls_config_util::try_create_client_config(
        false,
        Vec::new(),
        vec!["h2".into()],
        true,
        None,
        false,
        &TlsKeyExchangeGroups::default(),
    )
    .unwrap();
    let chosen = client_config(ClientHello::Rustls, &["h2"], false);
    for config in [plain, chosen] {
        assert!(config.client_hello_shaper.is_none());
        let bytes = tls_hello(&Arc::new(config), "a.example");
        let hello = Hello::parse(&bytes).unwrap();
        assert_eq!(hello.extension(17613), None);
        assert_eq!(key_shares(&hello).len(), 2);
    }
}

#[derive(Debug, Clone, Copy)]
enum Server {
    Tls13,
    Tls12,
    /// Offers no group a browser has a share for.
    Retry,
    /// Retries Chrome, which has no P-256 share.
    P256,
    ClientAuth,
}

struct Certificate {
    cert: rustls::pki_types::CertificateDer<'static>,
    key: Vec<u8>,
    pem: (Vec<u8>, Vec<u8>),
}

fn certificate() -> Certificate {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    Certificate {
        cert: generated.cert.der().clone(),
        key: generated.signing_key.serialize_der(),
        pem: (
            generated.signing_key.serialize_pem().into_bytes(),
            generated.cert.pem().into_bytes(),
        ),
    }
}

impl Certificate {
    fn roots(&self) -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.clone()).unwrap();
        roots
    }
}

fn server_config(server: Server, certificate: &Certificate) -> rustls::ServerConfig {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    let mut provider = default_provider();
    match server {
        Server::Retry => provider.kx_groups = vec![kx_group::SECP384R1],
        Server::P256 => provider.kx_groups = vec![kx_group::SECP256R1],
        _ => {}
    }
    let versions: &[_] = match server {
        Server::Tls12 => &[&rustls::version::TLS12],
        _ => &[&rustls::version::TLS13],
    };
    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(provider.clone()))
        .with_protocol_versions(versions)
        .unwrap();
    let builder = match server {
        Server::ClientAuth => builder.with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(certificate.roots()),
                Arc::new(provider),
            )
            .build()
            .unwrap(),
        ),
        _ => builder.with_no_client_auth(),
    };
    let mut config = builder
        .with_single_cert(
            vec![certificate.cert.clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(certificate.key.clone().into()),
        )
        .unwrap();
    config.alpn_protocols = BOTH.iter().map(|name| name.as_bytes().to_vec()).collect();
    config
}

/// Handshakes over a TCP loopback connection and echoes one message.
fn handshake(
    client_config: &Arc<rustls::ClientConfig>,
    server_config: &Arc<rustls::ServerConfig>,
) -> (rustls::ClientConnection, Vec<u8>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server_config = server_config.clone();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut connection = rustls::ServerConnection::new(server_config).unwrap();
        let mut stream = rustls::Stream::new(&mut connection, &mut socket);
        let mut ping = [0; 4];
        stream.read_exact(&mut ping).unwrap();
        stream.write_all(&ping).unwrap();
        stream.flush().unwrap();
    });
    let mut client =
        rustls::ClientConnection::new(client_config.clone(), "localhost".try_into().unwrap())
            .unwrap();
    let mut socket = std::net::TcpStream::connect(address).unwrap();
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    socket.write_all(&hello).unwrap();
    let mut stream = rustls::Stream::new(&mut client, &mut socket);
    stream.write_all(b"ping").unwrap();
    let mut pong = [0; 4];
    stream.read_exact(&mut pong).unwrap();
    assert_eq!(&pong, b"ping");
    server.join().unwrap();
    (client, message(&hello).to_vec())
}

#[test]
fn browsers_complete_handshakes_over_loopback() {
    let certificate = certificate();
    for server in [
        Server::Tls13,
        Server::Tls12,
        Server::Retry,
        Server::P256,
        Server::ClientAuth,
    ] {
        let server_config = Arc::new(server_config(server, &certificate));
        for (browser, ..) in BROWSERS {
            for alpn in ALPNS {
                let case = format!("{server:?} {browser:?} {alpn:?}");
                let config =
                    crate::rustls_config_util::with_test_roots(certificate.roots(), || {
                        let (key, cert) = certificate.pem.clone();
                        crate::rustls_config_util::try_create_client_config_with_hello(
                            true,
                            Vec::new(),
                            alpn.iter().map(|name| name.to_string()).collect(),
                            true,
                            matches!(server, Server::ClientAuth).then_some((key, cert)),
                            false,
                            &TlsKeyExchangeGroups::default(),
                            browser,
                        )
                        .unwrap()
                    });
                let config = Arc::new(config);
                // The second connection must look like the first one did, whatever
                // group the server chose.
                for _ in 0..2 {
                    let (client, hello) = handshake(&config, &server_config);
                    let hello = Hello::parse(&hello).unwrap();
                    assert_eq!(key_shares(&hello).len(), 3, "{case}");
                    assert_eq!(
                        client.alpn_protocol(),
                        alpn.first().map(|name| name.as_bytes()),
                        "{case}"
                    );
                    let version = match server {
                        Server::Tls12 => ProtocolVersion::TLSv1_2,
                        _ => ProtocolVersion::TLSv1_3,
                    };
                    assert_eq!(client.protocol_version(), Some(version), "{case}");
                    let retried = matches!(server, Server::Retry)
                        || (matches!(server, Server::P256) && browser == ClientHello::Chrome);
                    let kind = match retried {
                        true => HandshakeKind::FullWithHelloRetryRequest,
                        false => HandshakeKind::Full,
                    };
                    assert_eq!(client.handshake_kind(), Some(kind), "{case}");
                }
            }
        }
    }
}

#[test]
fn ed25519_certificates_need_the_library_hello() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let server_config = Arc::new(
        shoes_test_support::tls::server_builder(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap(),
    );
    for (browser, accepted) in [
        (ClientHello::Chrome, false),
        (ClientHello::Firefox, false),
        (ClientHello::Rustls, true),
    ] {
        let config = Arc::new(client_config(browser, &[], false));
        let mut client =
            rustls::ClientConnection::new(config, "localhost".try_into().unwrap()).unwrap();
        let mut server = rustls::ServerConnection::new(server_config.clone()).unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        server.read_tls(&mut &wire[..]).unwrap();
        assert_eq!(
            server.process_new_packets().is_ok(),
            accepted,
            "{browser:?}"
        );
    }
}

/// Marks a ServerHello as a HelloRetryRequest.
const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

#[test]
fn a_cookie_only_retry_changes_nothing_else() {
    let cookie = [0, 3, 1, 2, 3];
    for (browser, ..) in BROWSERS {
        let config = Arc::new(client_config(browser, BOTH, false));
        let mut client =
            rustls::ClientConnection::new(config, "a.example".try_into().unwrap()).unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        let first = message(&wire).to_vec();

        // Supported versions, then the cookie.
        let extensions = [&[0, 43, 0, 2, 3, 4, 0, 44, 0, 5], &cookie[..]].concat();
        let retry = server_hello(&RETRY_RANDOM, &first[38..71], 0x1301, &extensions);
        client.read_tls(&mut &retry[..]).unwrap();
        client.process_new_packets().unwrap();
        wire.clear();
        client.write_tls(&mut wire).unwrap();

        // Both browsers send a compatibility ChangeCipherSpec first.
        assert_eq!(wire[..6], [20, 3, 3, 0, 1, 1]);
        let second = Hello::parse(&wire[11..]).unwrap();
        let first = Hello::parse(&first).unwrap();
        assert_eq!(second.prefix[4..], first.prefix[4..]);
        assert_eq!(second.cipher_suites, first.cipher_suites);
        assert_eq!(second.extension(44), Some(&cookie[..]));
        let mut extensions = second.extensions.clone();
        extensions.retain(|(typ, _)| *typ != 44);
        assert_eq!(extensions, first.extensions, "{browser:?}");
    }
}

/// Gives the ClientHello of the factory's handler for `protocol` to `answer`, and
/// returns it with the error the answer leads to.
async fn handler_result(
    protocol: serde_json::Value,
    answer: impl FnOnce(&Hello<'_>) -> Vec<u8>,
) -> (Vec<u8>, String) {
    let protocol: ResolvedClientProxyConfig =
        crate::config::test_support::from_json(protocol).unwrap();
    let location = NetLocation::from_str("a.example:443", None).unwrap();
    let handler = crate::tcp::tcp_client_handler_factory::create_tcp_client_handler(
        protocol,
        &location,
        Arc::new(NativeResolver::new()),
    )
    .unwrap();
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    let target = NetLocation::from_str("b.example:80", None).unwrap();
    let serve = async {
        let mut header = [0; 5];
        server.read_exact(&mut header).await.unwrap();
        let mut hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        server.read_exact(&mut hello).await.unwrap();
        let answer = answer(&Hello::parse(&hello).unwrap());
        server.write_all(&answer).await.unwrap();
        server.shutdown().await.unwrap();
        // Take the alert, if any.
        let _ = server.read_to_end(&mut Vec::new()).await;
        hello
    };
    let connect = async {
        handler
            .setup_client_tcp_stream(Box::new(client), target.into())
            .await
            .err()
            .unwrap()
            .to_string()
    };
    tokio::join!(serve, connect)
}

/// The first ClientHello the factory's handler sends for `protocol`.
async fn handler_hello(protocol: serde_json::Value) -> Vec<u8> {
    handler_result(protocol, |_| Vec::new()).await.0
}

/// A ServerHello in one record.
fn server_hello(random: &[u8], session_id: &[u8], suite: u16, extensions: &[u8]) -> Vec<u8> {
    let mut hello = vec![2, 0, 0, 0, 3, 3];
    hello.extend(random);
    hello.extend(session_id);
    hello.extend(suite.to_be_bytes());
    hello.extend([0, 0, extensions.len() as u8]);
    hello.extend(extensions);
    hello[3] = hello.len() as u8 - 4;
    [&[22, 3, 3, 0, hello.len() as u8], &hello[..]].concat()
}

#[tokio::test]
async fn choosing_what_only_the_browser_supports_is_explained() {
    let tls = |browser| client_protocol("tls", Some(browser), false);
    // TLS_RSA_WITH_AES_128_CBC_SHA over TLS 1.2, and a retry for P-521.
    let old_suite = |_: &Hello<'_>| server_hello(&[7; 32], &[0], 0x002f, &[]);
    let p521 = |hello: &Hello<'_>| {
        let extensions = [0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, 25];
        server_hello(&RETRY_RANDOM, &hello.prefix[38..], 0x1301, &extensions)
    };
    for error in [
        handler_result(tls(ClientHello::Chrome), old_suite).await.1,
        handler_result(tls(ClientHello::Firefox), old_suite).await.1,
        handler_result(tls(ClientHello::Firefox), p521).await.1,
    ] {
        assert!(error.contains("client_hello: rustls"), "{error}");
    }
    // Nothing offered these.
    for error in [
        handler_result(tls(ClientHello::Rustls), old_suite).await.1,
        handler_result(tls(ClientHello::Rustls), p521).await.1,
    ] {
        assert!(error.contains("Unoffered"), "{error}");
        assert!(!error.contains("client_hello"), "{error}");
    }
}

#[tokio::test]
async fn configured_clients_send_the_browser_hello() {
    for (browser, _, expected_ja4, _) in BROWSERS {
        for vision in [false, true] {
            for layer in ["tls", "reality"] {
                let wire = handler_hello(client_protocol(layer, Some(browser), vision)).await;
                assert_eq!(
                    ja4(&Hello::parse(&wire).unwrap()),
                    expected_ja4,
                    "{layer} {vision}"
                );
            }
        }
    }
}

#[tokio::test]
async fn only_reality_imitates_a_browser_unasked() {
    let chrome_ja4 = BROWSERS[0].2;
    for vision in [false, true] {
        for (layer, configured, chrome) in [
            ("reality", None, true),
            ("reality", Some(ClientHello::Rustls), false),
            ("tls", None, false),
        ] {
            let wire = handler_hello(client_protocol(layer, configured, vision)).await;
            assert_eq!(
                ja4(&Hello::parse(&wire).unwrap()) == chrome_ja4,
                chrome,
                "{layer} {configured:?} {vision}"
            );
        }
    }
}

fn client_protocol(
    layer: &str,
    client_hello: Option<ClientHello>,
    vision: bool,
) -> serde_json::Value {
    let mut protocol = serde_json::json!({
        "type": layer, "vision": vision,
        "protocol": {"type": "vless", "user_id": "b85798ef-e9dc-46a4-9a87-8da4499d36d0"},
    });
    if let Some(client_hello) = client_hello {
        protocol["client_hello"] = serde_json::to_value(client_hello).unwrap();
    }
    if layer == "reality" {
        protocol["public_key"] = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
    } else {
        protocol["alpn_protocols"] = BOTH.into();
    }
    protocol
}
