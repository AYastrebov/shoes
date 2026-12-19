//! Browser-shaped hellos through complete REALITY handshakes.

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustls::CertificateCompressionAlgorithm;
use rustls::compress::{CertCompressor, CompressionFailed, CompressionLevel};

use super::reality_fixtures::{configs, separate_target_records, target_records};
use crate::client_hello::ClientHello;
use crate::crypto::TlsConnection;
use crate::reality::reality_hello::{RealityGroup, extract_client_key_shares};
use crate::reality::{
    CipherSuite, DEFAULT_CIPHER_SUITES, RealityClientConfig, RealityServerConfig,
    decode_mldsa65_verify, generate_mldsa65_keypair, mldsa65_signing_key,
};

const BROWSERS: [ClientHello; 2] = [ClientHello::Chrome, ClientHello::Firefox];

fn browser_configs(browser: ClientHello) -> (RealityClientConfig, RealityServerConfig) {
    let (mut client, mut server) = configs(CipherSuite::AES_128_GCM_SHA256);
    client.cipher_suites.clear();
    client.client_hello = browser;
    server.cipher_suites = DEFAULT_CIPHER_SUITES.to_vec();
    (client, server)
}

fn hello_of(client: &mut TlsConnection) -> Vec<u8> {
    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    hello
}

#[test]
fn browsers_complete_for_every_target_selection_and_mldsa() {
    for browser in BROWSERS {
        completes_for_every_target_selection_and_mldsa(browser);
    }
}

fn completes_for_every_target_selection_and_mldsa(browser: ClientHello) {
    let (seed, verify) = generate_mldsa65_keypair().unwrap();
    for &cipher in DEFAULT_CIPHER_SUITES {
        for group in [RealityGroup::X25519MlKem768, RealityGroup::X25519] {
            for (signed, make_records) in [
                (false, target_records as fn(_, _, &[u8]) -> _),
                (true, target_records),
                (true, separate_target_records),
            ] {
                let (mut cc, mut sc) = browser_configs(browser);
                if signed {
                    sc.mldsa65_key = Some(mldsa65_signing_key(&seed).unwrap());
                    cc.mldsa65_verify = Some(decode_mldsa65_verify(&verify).unwrap());
                }
                let mut client = cc.create_connection().unwrap();
                let hello = hello_of(&mut client);
                let mut server = sc
                    .authenticate_client_hello(&hello)
                    .unwrap()
                    .into_connection(&make_records(group, cipher, &hello[44..76]))
                    .unwrap();
                let mut wire = Vec::new();
                server.write_tls(&mut wire).unwrap();
                client.feed(&wire).unwrap();
                client.writer().write_all(b"request").unwrap();
                wire.clear();
                while client.wants_write() {
                    client.write_tls(&mut wire).unwrap();
                }
                server.feed(&wire).unwrap();
                assert!(!client.is_handshaking() && !server.is_handshaking());
                assert_eq!(
                    client.negotiated_group(),
                    Some(rustls::NamedGroup::from(group as u16))
                );
                let mut request = [0; 7];
                server.reader().read_exact(&mut request).unwrap();
                assert_eq!(&request, b"request");
            }
        }
    }
}

#[test]
fn authentication_uses_the_standalone_x25519_share() {
    let (cc, sc) = browser_configs(ClientHello::Chrome);
    let hello = hello_of(&mut cc.create_connection().unwrap());
    let shares = extract_client_key_shares(&hello).unwrap();
    let standalone = shares.x25519.unwrap();
    let hybrid = shares.hybrid.unwrap();
    assert_ne!(standalone[..], hybrid[hybrid.len() - 32..]);
    // The server derives its key from the standalone share, so this fails if the
    // client used the other one.
    sc.authenticate_client_hello(&hello).unwrap();

    // The library's own hello keeps repeating one key.
    let (cc, _) = configs(CipherSuite::AES_128_GCM_SHA256);
    let hello = hello_of(&mut cc.create_connection().unwrap());
    let shares = extract_client_key_shares(&hello).unwrap();
    let hybrid = shares.hybrid.unwrap();
    assert_eq!(shares.x25519.unwrap()[..], hybrid[hybrid.len() - 32..]);
}

/// Wraps its input in one uncompressed Brotli meta-block.
#[derive(Debug, Default)]
struct StoredBrotli(AtomicUsize);

impl CertCompressor for StoredBrotli {
    fn compress(&self, input: Vec<u8>, _: CompressionLevel) -> Result<Vec<u8>, CompressionFailed> {
        self.0.fetch_add(1, Ordering::Relaxed);
        assert!((1..=65536).contains(&input.len()));
        let header = ((input.len() - 1) as u32) << 4 | 1 << 20;
        let mut out = header.to_le_bytes()[..3].to_vec();
        out.extend(input);
        out.push(3);
        Ok(out)
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Brotli
    }
}

fn cover_server(
    kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    compressor: Option<&'static StoredBrotli>,
) -> rustls::ServerConnection {
    let cert = rcgen::generate_simple_self_signed(vec!["cover.test".into()]).unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = kx_groups;
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    config.cert_compressors = compressor
        .into_iter()
        .map(|compressor| compressor as &'static dyn CertCompressor)
        .collect();
    rustls::ServerConnection::new(Arc::new(config)).unwrap()
}

/// What an unauthenticated client gets from the real cover site.
fn cover_answer(mut server: rustls::ServerConnection, hello: &[u8]) -> Vec<u8> {
    let mut input = hello;
    while !input.is_empty() {
        server.read_tls(&mut input).unwrap();
        server.process_new_packets().unwrap();
    }
    let mut answer = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut answer).unwrap();
    }
    answer
}

#[test]
fn genuine_cover_certificate_never_authenticates_browsers() {
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, X25519MLKEM768};
    for (browser, group, compressed) in [
        (ClientHello::Chrome, X25519MLKEM768, false),
        (ClientHello::Chrome, X25519MLKEM768, true),
        (ClientHello::Firefox, X25519MLKEM768, false),
        (ClientHello::Firefox, X25519MLKEM768, true),
        // Only Firefox sends this share, and only the cover site can use it.
        (ClientHello::Firefox, SECP256R1, false),
    ] {
        let compressor: &'static StoredBrotli = Box::leak(Box::default());
        let server = cover_server(vec![group], compressed.then_some(compressor));
        let mut client = browser_configs(browser).0.create_connection().unwrap();
        let answer = cover_answer(server, &hello_of(&mut client));
        assert_eq!(
            compressor.0.load(Ordering::Relaxed),
            usize::from(compressed)
        );
        // A decompression failure would be InvalidData instead.
        assert_eq!(
            client.feed(&answer).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(client.is_handshaking() && !client.wants_write());
    }
}

#[test]
fn hello_retry_is_unsupported() {
    for browser in BROWSERS {
        let server = cover_server(vec![rustls::crypto::aws_lc_rs::kx_group::SECP384R1], None);
        let mut client = browser_configs(browser).0.create_connection().unwrap();
        let answer = cover_answer(server, &hello_of(&mut client));
        assert_eq!(
            client.feed(&answer).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        assert!(client.is_handshaking() && !client.wants_write());
    }
}
