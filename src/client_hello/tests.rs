use std::collections::{BTreeMap, BTreeSet};

use aws_lc_rs::digest;
use rustls::client::ClientHelloShaper;
use rustls::compress::CertDecompressor;

use super::profile::Hello;
use super::{ClientHello, chrome, decompress, firefox};

/// Sent by Chromium 159.0.8154.58 (Fedora) to www.example.com.
pub(super) const CHROME: &[u8] = include_bytes!("testdata/chromium-159.0.8154.58-linux.bin");
/// Sent by Firefox 162.0 (Fedora) to www.mozilla.org.
pub(super) const FIREFOX: &[u8] = include_bytes!("testdata/firefox-162.0-linux.bin");
/// Profile, capture, its JA4 and its server name.
pub(super) const BROWSERS: [(ClientHello, &[u8], &str, &str); 2] = [
    (
        ClientHello::Chrome,
        CHROME,
        "t13d1517h2_8daaf6152771_cb7bf5808d99",
        "www.example.com",
    ),
    (
        ClientHello::Firefox,
        FIREFOX,
        "t13d1517h2_8daaf6152771_3e9721a6796e",
        "www.mozilla.org",
    ),
];

pub(super) fn grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

pub(super) fn u16s(bytes: &[u8]) -> Vec<u16> {
    assert_eq!(bytes.len() % 2, 0);
    bytes
        .chunks(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect()
}

/// `(group, share)` including GREASE.
pub(super) fn key_shares(hello: &Hello<'_>) -> Vec<(u16, Vec<u8>)> {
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
pub(super) fn ja4(hello: &Hello<'_>) -> String {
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
pub(super) struct Shape {
    pub(super) cipher_suites: Vec<u16>,
    pub(super) compression_methods: Vec<u8>,
    /// Empty if the browser shuffles them.
    pub(super) order: Vec<u16>,
    pub(super) extensions: BTreeMap<u16, Vec<u8>>,
}

impl Shape {
    pub(super) fn of(browser: ClientHello, hello: &Hello<'_>) -> Self {
        let chrome = browser == ClientHello::Chrome;
        let mask = |values: Vec<u16>| -> Vec<u8> {
            values
                .into_iter()
                .map(|value| if grease(value) { 0x0a0a } else { value })
                .flat_map(u16::to_be_bytes)
                .collect()
        };
        let mut inner = hello.extensions.as_slice();
        if let ([first, rest @ .., last], true) = (inner, chrome) {
            assert!(grease(first.0) && first.1.is_empty());
            assert!(grease(last.0) && last.1 == [0]);
            assert_ne!(first.0, last.0);
            inner = rest;
        }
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
                        assert_eq!(&body[..4], [0, 0, 1, 0]);
                        assert_eq!(&body[6..8], [0, 32]);
                        let payload = u16::from_be_bytes([body[40], body[41]]);
                        if chrome {
                            assert_eq!(body[4], 1);
                            assert_eq!(body[39] & 0x80, 0, "not an X25519 public key");
                            assert!([144, 176, 208, 240].contains(&payload));
                        } else {
                            assert!([1, 3].contains(&body[4]));
                            assert_eq!(payload, 240);
                        }
                        assert_eq!(body.len(), 42 + usize::from(payload));
                        Vec::new()
                    }
                    _ => body.to_vec(),
                };
                (typ, body)
            })
            .collect();
        assert_eq!(extensions.len(), inner.len(), "duplicate extension");
        let mut ciphers = u16s(hello.cipher_suites);
        if chrome {
            assert!(grease(ciphers.remove(0)));
        }
        assert!(!ciphers.iter().copied().any(grease));
        Self {
            cipher_suites: ciphers,
            order: match chrome {
                true => Vec::new(),
                false => inner.iter().map(|(typ, _)| *typ).collect(),
            },
            compression_methods: hello.compression_methods.to_vec(),
            extensions,
        }
    }
}

fn reality_hello(browser: ClientHello, server_name: &'static str) -> Vec<u8> {
    let mut client = crate::reality::RealityClientConfig {
        mldsa65_verify: None,
        public_key: {
            let mut base_point = [0; 32];
            base_point[0] = 9;
            base_point
        },
        short_id: [1; 8],
        server_name: server_name.try_into().unwrap(),
        cipher_suites: Vec::new(),
        client_hello: browser,
    }
    .create_connection()
    .unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    // Browsers send the first record as TLS 1.0.
    assert_eq!(wire[..3], [22, 3, 1]);
    assert_eq!(
        usize::from(u16::from_be_bytes([wire[3], wire[4]])),
        wire.len() - 5
    );
    wire.split_off(5)
}

#[test]
fn profiles_match_the_captured_browsers() {
    for (browser, capture, expected, server_name) in BROWSERS {
        let captured = Hello::parse(capture).unwrap();
        assert_eq!(ja4(&captured), expected);
        for _ in 0..50 {
            let bytes = reality_hello(browser, server_name);
            let hello = Hello::parse(&bytes).unwrap();
            assert_eq!(ja4(&hello), expected);
            assert_eq!(Shape::of(browser, &hello), Shape::of(browser, &captured));
            assert_eq!(hello.prefix.len(), captured.prefix.len());
            assert_eq!(hello.extension(0), captured.extension(0));
        }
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
        let bytes = reality_hello(ClientHello::Chrome, "www.example.com");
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
fn firefox_varies_what_the_browser_varies() {
    let mut aeads = [0; 2];
    let mut top_bits = [0; 2];
    const HELLOS: usize = 200;
    for _ in 0..HELLOS {
        let bytes = reality_hello(ClientHello::Firefox, "www.mozilla.org");
        let hello = Hello::parse(&bytes).unwrap();
        assert!(!hello.extensions.iter().any(|(typ, _)| grease(*typ)));
        let shares = key_shares(&hello);
        let groups: Vec<u16> = shares.iter().map(|(group, _)| *group).collect();
        assert_eq!(groups, [0x11ec, 0x001d, 0x0017]);
        // Firefox repeats the hybrid's X25519 key; its P-256 point is uncompressed.
        assert_eq!(shares[0].1[1184..], shares[1].1);
        assert_eq!((shares[2].1.len(), shares[2].1[0]), (65, 4));
        let ech = hello.extension(65037).unwrap();
        aeads[usize::from(ech[4] == 3)] += 1;
        top_bits[usize::from(ech[39] >> 7)] += 1;
    }
    // Even chances: 50 of 200 is seven standard deviations away.
    for counts in [aeads, top_bits] {
        assert!(counts.iter().all(|count| *count > 50), "{counts:?}");
    }
}

/// Replaces or adds an extension in an encoded hello.
pub(super) fn with_extension(hello: &[u8], typ: u16, body: &[u8]) -> Vec<u8> {
    let parsed = Hello::parse(hello).unwrap();
    let mut extensions = parsed.extensions.clone();
    match extensions.iter_mut().find(|(t, _)| *t == typ) {
        Some(extension) => extension.1 = body,
        None => extensions.push((typ, body)),
    }
    let mut out = parsed.prefix.to_vec();
    out.extend((parsed.cipher_suites.len() as u16).to_be_bytes());
    out.extend(parsed.cipher_suites);
    out.extend(parsed.compression_methods);
    let mut list = Vec::new();
    for (typ, body) in extensions {
        list.extend(typ.to_be_bytes());
        list.extend((body.len() as u16).to_be_bytes());
        list.extend(body);
    }
    out.extend((list.len() as u16).to_be_bytes());
    out.extend(list);
    let len = (out.len() - 4) as u32;
    out[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    out
}

#[test]
fn a_second_hello_changes_only_the_key_shares_and_cookie() {
    // One P-384 share, as rustls sends after a HelloRetryRequest.
    let mut share = vec![0, 101, 0, 24, 0, 97];
    share.extend([4; 97]);
    let cookie = [0, 3, 1, 2, 3];
    for (profile, capture) in [(&chrome::PROFILE, CHROME), (&firefox::PROFILE, FIREFOX)] {
        let mut positions = BTreeSet::new();
        for _ in 0..20 {
            let first = profile.shape(capture, None).unwrap();
            let own = with_extension(&with_extension(capture, 51, &share), 44, &cookie);
            let second = profile.shape(&own, Some(&first)).unwrap();
            let first = Hello::parse(&first).unwrap();
            let second = Hello::parse(&second).unwrap();
            assert_eq!(second.cipher_suites, first.cipher_suites);
            assert_eq!(second.extension(51), Some(&share[..]));
            assert_eq!(second.extension(44), Some(&cookie[..]));
            positions.insert(second.extensions.iter().position(|(t, _)| *t == 44));
            let unchanged: Vec<_> = second
                .extensions
                .iter()
                .filter(|(typ, _)| *typ != 44)
                .map(|&(typ, body)| (typ, if typ == 51 { &[] } else { body }))
                .collect();
            let expected: Vec<_> = first
                .extensions
                .iter()
                .map(|&(typ, body)| (typ, if typ == 51 { &[] } else { body }))
                .collect();
            assert_eq!(unchanged, expected);
        }
        // Chrome permutes the cookie with the rest; Firefox has a fixed place for it.
        assert_eq!(positions.len() > 1, profile.grease_and_shuffle);
    }
}

#[test]
fn a_retry_for_only_a_cookie_keeps_the_key_shares() {
    let cookie = [0, 3, 1, 2, 3];
    for (profile, capture) in [(&chrome::PROFILE, CHROME), (&firefox::PROFILE, FIREFOX)] {
        let first = profile.shape(capture, None).unwrap();
        let own = with_extension(capture, 44, &cookie);
        let second = profile.shape(&own, Some(&first)).unwrap();
        let mut second = Hello::parse(&second).unwrap();
        assert_eq!(second.extension(44), Some(&cookie[..]));
        second.extensions.retain(|(typ, _)| *typ != 44);
        assert_eq!(second.extensions, Hello::parse(&first).unwrap().extensions);
    }
}

/// A server's EncryptedExtensions message.
pub(super) fn encrypted_extensions(extensions: &[(u16, &[u8])]) -> Vec<u8> {
    let mut list = Vec::new();
    for (typ, body) in extensions {
        list.extend(typ.to_be_bytes());
        list.extend((body.len() as u16).to_be_bytes());
        list.extend(*body);
    }
    let mut message = vec![8, 0, 0, list.len() as u8 + 2, 0, list.len() as u8];
    message.extend(list);
    message
}

#[test]
fn only_chrome_answers_an_accepted_alps() {
    let alpn = (16, &b"\0\x03\x02h2"[..]);
    let alps = (17613, &b"settings"[..]);
    for (profile, server, answer) in [
        (
            &chrome::PROFILE,
            &[alpn, alps][..],
            Some(vec![0x44, 0xcd, 0, 0]),
        ),
        (&chrome::PROFILE, &[alpn][..], None),
        (&chrome::PROFILE, &[][..], None),
        (&firefox::PROFILE, &[alpn, alps][..], None),
    ] {
        let message = encrypted_extensions(server);
        assert_eq!(profile.client_encrypted_extensions(&message), Ok(answer));
    }
    let message = encrypted_extensions(&[alps]);
    let profile = &chrome::PROFILE;
    for len in [0, 4, 5, message.len() - 1] {
        assert!(
            profile
                .client_encrypted_extensions(&message[..len])
                .is_err()
        );
    }
}

#[test]
fn a_truncated_hello_is_refused() {
    for profile in [&chrome::PROFILE, &firefox::PROFILE] {
        let first = profile.shape(CHROME, None).unwrap();
        for len in [0, 38, 70, 100] {
            assert!(profile.shape(&CHROME[..len], None).is_err());
            assert!(profile.shape(CHROME, Some(&first[..len])).is_err());
        }
        assert!(profile.shape(&CHROME[..CHROME.len() - 1], None).is_err());
        assert!(
            profile
                .shape(CHROME, Some(&first[..first.len() - 1]))
                .is_err()
        );
    }
}

#[test]
fn decompressed_output_must_have_the_declared_length() {
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut zlib, b"hello").unwrap();
    let zlib = zlib.finish().unwrap();
    let cases: [(&dyn CertDecompressor, &[u8]); 3] = [
        (&decompress::Zlib, &zlib),
        // An uncompressed meta-block, then the empty last one.
        (&decompress::Brotli, b"\x0b\x02\x80hello\x03"),
        // A single-segment frame of five bytes with one raw, last block.
        (
            &decompress::Zstd,
            b"\x28\xb5\x2f\xfd\x20\x05\x29\x00\x00hello",
        ),
    ];
    for (decompressor, compressed) in cases {
        let mut exact = [0; 5];
        decompressor.decompress(compressed, &mut exact).unwrap();
        assert_eq!(&exact, b"hello");
        for len in [0, 4, 6] {
            let mut wrong = vec![0; len];
            assert!(decompressor.decompress(compressed, &mut wrong).is_err());
        }
        assert!(
            decompressor
                .decompress(&compressed[..4], &mut exact)
                .is_err()
        );
        assert!(decompressor.decompress(b"", &mut exact).is_err());
    }
}

#[test]
fn every_offered_decompressor_matches_the_profile() {
    for (browser, capture, ..) in BROWSERS {
        let offered: Vec<u16> = browser
            .cert_decompressors()
            .iter()
            .map(|decompressor| u16::from(decompressor.algorithm()))
            .collect();
        let captured = Hello::parse(capture).unwrap();
        assert_eq!(offered, u16s(&captured.extension(27).unwrap()[1..]));
    }
}

#[test]
fn reality_defaults_to_chrome_unless_ciphers_are_set() {
    use ClientHello::{Chrome, Firefox, Rustls};
    for (configured, ciphers, expected) in [
        (None, false, Some(Chrome)),
        (None, true, Some(Rustls)),
        (Some(Chrome), false, Some(Chrome)),
        (Some(Chrome), true, None),
        (Some(Firefox), false, Some(Firefox)),
        (Some(Firefox), true, None),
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
