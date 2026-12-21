//! A TLS 1.3 server that accepts ALPS, which rustls's own server cannot.

use std::io::{Read, Write};
use std::sync::Arc;

use aws_lc_rs::{aead, agreement, digest, hmac};
use rustls::SignatureScheme;
use rustls::crypto::aws_lc_rs::sign::any_supported_type;
use rustls::pki_types::PrivatePkcs8KeyDer;

use super::ClientHello;
use super::profile::Hello;
use super::tests::{encrypted_extensions, key_shares};

const ALPS: u16 = 17613;

fn sha256(data: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, data).as_ref().to_vec()
}

fn mac(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
        .as_ref()
        .to_vec()
}

/// HKDF-Expand-Label (RFC 8446 section 7.1) for up to one hash of output.
fn expand(secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let mut info = vec![0, len as u8, 6 + label.len() as u8];
    info.extend(b"tls13 ");
    info.extend(label.as_bytes());
    info.push(context.len() as u8);
    info.extend(context);
    info.push(1);
    let mut output = mac(secret, &info);
    output.truncate(len);
    output
}

/// One direction's record protection with TLS_AES_128_GCM_SHA256.
struct Protection {
    key: aead::LessSafeKey,
    iv: Vec<u8>,
    sequence: u64,
}

impl Protection {
    fn new(secret: &[u8]) -> Self {
        let key = expand(secret, "key", &[], 16);
        Self {
            key: aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &key).unwrap()),
            iv: expand(secret, "iv", &[], 12),
            sequence: 0,
        }
    }

    fn nonce(&mut self) -> aead::Nonce {
        let mut nonce: [u8; 12] = self.iv.clone().try_into().unwrap();
        for (byte, sequence) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
            *byte ^= sequence;
        }
        self.sequence += 1;
        aead::Nonce::assume_unique_for_key(nonce)
    }

    fn seal(&mut self, content_type: u8, content: &[u8]) -> Vec<u8> {
        let mut inner = [content, &[content_type]].concat();
        let mut record = vec![23, 3, 3];
        record.extend((inner.len() as u16 + 16).to_be_bytes());
        let nonce = self.nonce();
        self.key
            .seal_in_place_append_tag(nonce, aead::Aad::from(&record), &mut inner)
            .unwrap();
        record.extend(inner);
        record
    }

    /// Takes one record off `wire` and returns its content and type.
    fn open(&mut self, wire: &mut &[u8]) -> (u8, Vec<u8>) {
        let (header, rest) = wire.split_at(5);
        assert_eq!(header[0], 23);
        let (body, rest) = rest.split_at(usize::from(u16::from_be_bytes([header[3], header[4]])));
        *wire = rest;
        let mut body = body.to_vec();
        let nonce = self.nonce();
        let mut content = self
            .key
            .open_in_place(nonce, aead::Aad::from(header), &mut body)
            .unwrap()
            .to_vec();
        (content.pop().unwrap(), content)
    }
}

fn message(typ: u8, body: &[u8]) -> Vec<u8> {
    let len = (body.len() as u32).to_be_bytes();
    [&[typ], &len[1..], body].concat()
}

fn server_hello(hello: &Hello<'_>, share: &[u8]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([7; 32]);
    // Session ID, with its length.
    body.extend(&hello.prefix[38..]);
    // TLS_AES_128_GCM_SHA256, no compression, then supported_versions and key_share.
    body.extend([0x13, 0x01, 0, 0, 46, 0, 43, 0, 2, 3, 4]);
    body.extend([0, 51, 0, 36, 0, 0x1d, 0, 32]);
    body.extend(share);
    message(2, &body)
}

/// The server's certificate and its signature over the transcript so far.
fn certificate(transcript: &[u8]) -> Vec<u8> {
    let generated = rcgen::generate_simple_self_signed(vec!["a.example".into()]).unwrap();
    let der = generated.cert.der();
    let mut entry = (der.len() as u32).to_be_bytes()[1..].to_vec();
    entry.extend(der.as_ref());
    entry.extend([0, 0]);
    let mut body = vec![0];
    body.extend(&(entry.len() as u32).to_be_bytes()[1..]);
    body.extend(entry);
    let certificate = message(11, &body);

    let mut signed = vec![0x20; 64];
    signed.extend(b"TLS 1.3, server CertificateVerify\0");
    signed.extend(sha256(&[transcript, &certificate].concat()));
    let key = PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into();
    let signature = any_supported_type(&key)
        .unwrap()
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
        .unwrap()
        .sign(&signed)
        .unwrap();
    let mut body = vec![0x05, 0x03, 0, signature.len() as u8];
    body.extend(signature);
    [certificate, message(15, &body)].concat()
}

/// Accepts `h2`, and ALPS if asked to. Returns the client's messages between the
/// server's flight and its own Finished, having checked that Finished covers them.
fn handshake(browser: ClientHello, accept_alps: bool) -> Vec<u8> {
    let config = crate::rustls_config_util::try_create_client_config_with_hello(
        false,
        Vec::new(),
        vec!["h2".into(), "http/1.1".into()],
        true,
        None,
        false,
        &crate::config::TlsKeyExchangeGroups::default(),
        browser,
    )
    .unwrap();
    let mut client =
        rustls::ClientConnection::new(Arc::new(config), "a.example".try_into().unwrap()).unwrap();
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    let mut transcript = wire.split_off(5);
    let hello = Hello::parse(&transcript).unwrap();
    let (_, peer) = key_shares(&hello)
        .into_iter()
        .find(|(group, _)| *group == 0x001d)
        .unwrap();

    let private = agreement::PrivateKey::generate(&agreement::X25519).unwrap();
    let public = private.compute_public_key().unwrap();
    let shared = agreement::agree(
        &private,
        agreement::UnparsedPublicKey::new(&agreement::X25519, peer),
        aws_lc_rs::error::Unspecified,
        |secret| Ok(secret.to_vec()),
    )
    .unwrap();
    let server_hello = server_hello(&hello, public.as_ref());
    transcript.extend(&server_hello);

    let empty = sha256(&[]);
    let early = mac(&[0; 32], &[0; 32]);
    let handshake = mac(&expand(&early, "derived", &empty, 32), &shared);
    let hash = sha256(&transcript);
    let server_secret = expand(&handshake, "s hs traffic", &hash, 32);
    let client_secret = expand(&handshake, "c hs traffic", &hash, 32);

    let alpn = (16, &b"\0\x03\x02h2"[..]);
    let alps = (ALPS, &b"settings"[..]);
    let accepted = if accept_alps {
        &[alpn, alps][..]
    } else {
        &[alpn]
    };
    let mut flight = encrypted_extensions(accepted);
    let signed = [&transcript[..], &flight].concat();
    flight.extend(certificate(&signed));
    let hash = sha256(&[&transcript[..], &flight].concat());
    let finished =
        |secret: &[u8], hash: &[u8]| message(20, &mac(&expand(secret, "finished", &[], 32), hash));
    flight.extend(finished(&server_secret, &hash));
    transcript.extend(&flight);

    let mut answer = vec![22, 3, 3, 0, server_hello.len() as u8];
    answer.extend(server_hello);
    answer.extend(Protection::new(&server_secret).seal(22, &flight));
    client.read_tls(&mut &answer[..]).unwrap();
    client.process_new_packets().unwrap();
    assert!(!client.is_handshaking());
    assert_eq!(client.alpn_protocol(), Some(&b"h2"[..]));

    // Application secrets do not cover the client's messages.
    let master = mac(&expand(&handshake, "derived", &empty, 32), &[0; 32]);
    let hash = sha256(&transcript);
    client.writer().write_all(b"ping").unwrap();
    let mut wire = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut wire).unwrap();
    }
    let mut wire = wire.strip_prefix(&[20, 3, 3, 0, 1, 1]).unwrap();

    // The client may use one record or several for its messages.
    let mut protection = Protection::new(&client_secret);
    let mut messages = Vec::new();
    let finished_len = 4 + 32;
    let mut application = Protection::new(&expand(&master, "c ap traffic", &hash, 32));
    let before_finished = loop {
        let (typ, content) = protection.open(&mut wire);
        assert_eq!(typ, 22);
        messages.extend(content);
        let Some(at) = messages.len().checked_sub(finished_len) else {
            continue;
        };
        if messages[at..at + 4] == [20, 0, 0, 32] {
            let hash = sha256(&[&transcript[..], &messages[..at]].concat());
            assert_eq!(messages[at..], finished(&client_secret, &hash));
            break messages[..at].to_vec();
        }
    };
    assert_eq!(application.open(&mut wire), (23, b"ping".to_vec()));
    assert!(wire.is_empty());

    let mut protection = Protection::new(&expand(&master, "s ap traffic", &hash, 32));
    client
        .read_tls(&mut &protection.seal(23, b"pong")[..])
        .unwrap();
    client.process_new_packets().unwrap();
    let mut pong = [0; 4];
    client.reader().read_exact(&mut pong).unwrap();
    assert_eq!(&pong, b"pong");
    before_finished
}

#[test]
fn chrome_completes_a_handshake_with_a_server_that_accepts_alps() {
    let empty_settings = [8, 0, 0, 6, 0, 4, 0x44, 0xcd, 0, 0];
    assert_eq!(handshake(ClientHello::Chrome, true), empty_settings);
    for browser in [ClientHello::Chrome, ClientHello::Firefox] {
        assert!(handshake(browser, false).is_empty());
    }
}
