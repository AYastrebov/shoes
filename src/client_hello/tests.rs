use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest;
use rustls::client::ClientHelloShaper;
use rustls::compress::CertDecompressor;

use super::profile::Hello;
use super::{ClientHello, chrome, decompress};

/// Sent by Chromium 159.0.8154.58 (Fedora) to www.example.com.
const CAPTURE: &[u8] = include_bytes!("testdata/chromium-159.0.8154.58-linux.bin");
const JA4: &str = "t13d1517h2_8daaf6152771_cb7bf5808d99";

fn grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

fn u16s(bytes: &[u8]) -> Vec<u16> {
    assert_eq!(bytes.len() % 2, 0);
    bytes
        .chunks(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect()
}

/// `(group, share)` including GREASE.
fn key_shares(hello: &Hello<'_>) -> Vec<(u16, Vec<u8>)> {
    let mut list = &hello.extension(51).unwrap()[2..];
    let mut shares = Vec::new();
    while !list.is_empty() {
        let len = usize::from(u16::from_be_bytes([list[2], list[3]]));
        shares.push((
            u16::from_be_bytes([list[0], list[1]]),
            list[4..4 + len].to_vec(),
        ));
        list = &list[4 + len..];
    }
    shares
}

fn hash12(text: &str) -> String {
    digest::digest(&digest::SHA256, text.as_bytes()).as_ref()[..6]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// JA4 for TLS over TCP with SNI (FoxIO's specification).
fn ja4(hello: &Hello<'_>) -> String {
    let hex = |values: &[u16]| {
        values
            .iter()
            .map(|value| format!("{value:04x}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    let no_grease = |mut values: Vec<u16>| {
        values.retain(|value| !grease(*value));
        values
    };
    let mut ciphers = no_grease(u16s(hello.cipher_suites));
    let mut extensions = no_grease(hello.extensions.iter().map(|(typ, _)| *typ).collect());
    let schemes = no_grease(u16s(&hello.extension(13).unwrap()[2..]));
    let version = no_grease(u16s(&hello.extension(43).unwrap()[1..]))
        .into_iter()
        .max();
    assert_eq!(version, Some(0x0304));
    let alpn = hello.extension(16).unwrap();
    let alpn = &alpn[3..3 + usize::from(alpn[2])];
    let head = format!(
        "t13d{:02}{:02}{}{}",
        ciphers.len(),
        extensions.len(),
        char::from(alpn[0]),
        char::from(alpn[alpn.len() - 1])
    );
    ciphers.sort_unstable();
    extensions.retain(|typ| !matches!(typ, 0 | 16));
    extensions.sort_unstable();
    format!(
        "{head}_{}_{}",
        hash12(&hex(&ciphers)),
        hash12(&format!("{}_{}", hex(&extensions), hex(&schemes)))
    )
}

/// A hello with everything that varies per connection normalised.
#[derive(Debug, PartialEq)]
struct Shape {
    cipher_suites: Vec<u16>,
    compression_methods: Vec<u8>,
    extensions: BTreeMap<u16, Vec<u8>>,
}

impl Shape {
    fn of(hello: &Hello<'_>) -> Self {
        let mask = |values: Vec<u16>| -> Vec<u8> {
            values
                .into_iter()
                .map(|value| if grease(value) { 0x0a0a } else { value })
                .flat_map(u16::to_be_bytes)
                .collect()
        };
        let (first, last) = (
            hello.extensions.first().unwrap(),
            hello.extensions.last().unwrap(),
        );
        assert!(grease(first.0) && first.1.is_empty());
        assert!(grease(last.0) && last.1 == [0]);
        assert_ne!(first.0, last.0);
        let inner = &hello.extensions[1..hello.extensions.len() - 1];
        let extensions: BTreeMap<_, _> = inner
            .iter()
            .map(|&(typ, body)| {
                let body = match typ {
                    0 => Vec::new(),
                    10 | 13 => mask(u16s(body)),
                    43 => [&body[..1], &mask(u16s(&body[1..]))].concat(),
                    51 => key_shares(hello)
                        .into_iter()
                        .flat_map(|(group, share)| mask(vec![group, share.len() as u16]))
                        .collect(),
                    65037 => {
                        assert_eq!(&body[..5], [0, 0, 1, 0, 1]);
                        assert_eq!(&body[6..8], [0, 32]);
                        assert_eq!(body[39] & 0x80, 0, "not an X25519 public key");
                        let payload = u16::from_be_bytes([body[40], body[41]]);
                        assert!([144, 176, 208, 240].contains(&payload));
                        assert_eq!(body.len(), 42 + usize::from(payload));
                        Vec::new()
                    }
                    _ => body.to_vec(),
                };
                (typ, body)
            })
            .collect();
        assert_eq!(extensions.len(), inner.len(), "duplicate extension");
        let ciphers = u16s(hello.cipher_suites);
        assert!(grease(ciphers[0]));
        Self {
            cipher_suites: ciphers[1..].to_vec(),
            compression_methods: hello.compression_methods.to_vec(),
            extensions,
        }
    }
}

fn reality_hello() -> Vec<u8> {
    let mut client = crate::reality::RealityClientConfig {
        mldsa65_verify: None,
        public_key: {
            let mut base_point = [0; 32];
            base_point[0] = 9;
            base_point
        },
        short_id: [1; 8],
        server_name: "www.example.com".try_into().unwrap(),
        cipher_suites: Vec::new(),
        client_hello: ClientHello::Chrome,
    }
    .create_connection()
    .unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    // Chrome sends the first record as TLS 1.0.
    assert_eq!(wire[..3], [22, 3, 1]);
    assert_eq!(
        usize::from(u16::from_be_bytes([wire[3], wire[4]])),
        wire.len() - 5
    );
    wire.split_off(5)
}

#[test]
fn chrome_matches_the_captured_browser() {
    let captured = Hello::parse(CAPTURE).unwrap();
    assert_eq!(ja4(&captured), JA4);
    for _ in 0..50 {
        let bytes = reality_hello();
        let hello = Hello::parse(&bytes).unwrap();
        assert_eq!(ja4(&hello), JA4);
        assert_eq!(Shape::of(&hello), Shape::of(&captured));
        assert_eq!(hello.prefix.len(), captured.prefix.len());
        assert_eq!(hello.extension(0), captured.extension(0));
    }
}

#[test]
fn chrome_varies_what_the_browser_varies() {
    let mut orders = BTreeSet::new();
    let mut first_types = BTreeSet::new();
    let mut ech_lengths = BTreeSet::new();
    let mut grease_values = vec![BTreeSet::new(); 6];
    let mut public_keys = BTreeSet::new();
    const HELLOS: usize = 200;
    for _ in 0..HELLOS {
        let bytes = reality_hello();
        let hello = Hello::parse(&bytes).unwrap();
        let order: Vec<u16> = hello.extensions.iter().map(|(typ, _)| *typ).collect();
        first_types.insert(order[1]);
        let shares = key_shares(&hello);
        let groups = u16s(&hello.extension(10).unwrap()[2..]);
        assert_eq!(groups[0], shares[0].0, "group and share GREASE differ");
        for (seen, value) in grease_values.iter_mut().zip([
            u16s(hello.cipher_suites)[0],
            groups[0],
            u16s(&hello.extension(43).unwrap()[1..])[0],
            u16s(&hello.extension(13).unwrap()[2..])[0],
            order[0],
            order[order.len() - 1],
        ]) {
            assert!(grease(value));
            seen.insert(value);
        }
        // The hybrid share ends with its own X25519 key.
        public_keys.insert(shares[1].1[1184..].to_vec());
        public_keys.insert(shares[2].1.clone());
        ech_lengths.insert(hello.extension(65037).unwrap().len());
        orders.insert(order[1..order.len() - 1].to_vec());
    }
    assert_eq!(orders.len(), HELLOS);
    assert_eq!(public_keys.len(), 2 * HELLOS);
    assert_eq!(ech_lengths.len(), 4);
    // Each misses a given value with probability below 1e-5.
    assert!(grease_values.iter().all(|seen| seen.len() >= 14));
    assert!(first_types.len() >= 14);
}

#[test]
fn chrome_refuses_a_second_hello() {
    let profile = &chrome::PROFILE;
    assert!(profile.shape(CAPTURE, None).is_ok());
    assert!(profile.shape(CAPTURE, Some(CAPTURE)).is_err());
    for len in [0, 38, 70, 100, CAPTURE.len() - 1] {
        assert!(profile.shape(&CAPTURE[..len], None).is_err());
    }
}

#[test]
fn brotli_output_must_have_the_declared_length() {
    // An uncompressed meta-block holding "hello", then the empty last one.
    let compressed = b"\x0b\x02\x80hello\x03";
    let mut exact = [0; 5];
    decompress::Brotli
        .decompress(compressed, &mut exact)
        .unwrap();
    assert_eq!(&exact, b"hello");
    for len in [0, 4, 6] {
        assert!(
            decompress::Brotli
                .decompress(compressed, &mut vec![0; len])
                .is_err()
        );
    }
    assert!(
        decompress::Brotli
            .decompress(&compressed[..4], &mut exact)
            .is_err()
    );
}

#[test]
fn every_offered_decompressor_matches_the_profile() {
    let offered: Vec<u16> = ClientHello::Chrome
        .cert_decompressors()
        .iter()
        .map(|decompressor| u16::from(decompressor.algorithm()))
        .collect();
    let captured = Hello::parse(CAPTURE).unwrap();
    assert_eq!(offered, u16s(&captured.extension(27).unwrap()[1..]));
}

#[test]
fn reality_defaults_to_chrome_unless_ciphers_are_set() {
    use ClientHello::{Chrome, Rustls};
    for (configured, ciphers, expected) in [
        (None, false, Some(Chrome)),
        (None, true, Some(Rustls)),
        (Some(Chrome), false, Some(Chrome)),
        (Some(Chrome), true, None),
        (Some(Rustls), false, Some(Rustls)),
        (Some(Rustls), true, Some(Rustls)),
    ] {
        assert_eq!(
            ClientHello::for_reality(configured, ciphers).ok(),
            expected,
            "{configured:?} {ciphers}"
        );
    }
}
