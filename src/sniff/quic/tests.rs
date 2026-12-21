use std::sync::Arc;

use super::*;

const V1: u32 = 1;
const V2: u32 = 0x6b33_43cf;
const DRAFT_29: u32 = 0xff00_001d;
const DESTINATION: &[u8] = &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

fn hex(value: &str) -> Vec<u8> {
    let value: Vec<u8> = value.bytes().filter(u8::is_ascii_hexdigit).collect();
    value
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn varint(value: usize) -> Vec<u8> {
    assert!(value < 1 << 14);
    ((value as u16) | 0x4000).to_be_bytes().to_vec()
}

fn crypto_frame(offset: usize, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x06];
    frame.extend(varint(offset));
    frame.extend(varint(data.len()));
    frame.extend_from_slice(data);
    frame
}

/// A QUIC ClientHello handshake message, as rustls writes it.
pub(crate) fn client_hello(sni: bool, transport_parameters: usize) -> Vec<u8> {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    config.enable_sni = sni;
    config.alpn_protocols = vec![b"h3".to_vec()];
    let mut client = rustls::quic::ClientConnection::new(
        Arc::new(config),
        rustls::quic::Version::V1,
        "sniff.example".try_into().unwrap(),
        vec![0x40; transport_parameters],
    )
    .unwrap();
    let mut hello = Vec::new();
    client.write_hs(&mut hello);
    hello
}

/// Protects one client Initial packet carrying `frames`.
pub(crate) fn initial(version: u32, destination: &[u8], number: u32, frames: &[u8]) -> Vec<u8> {
    let keys = {
        let rustls::SupportedCipherSuite::Tls13(suite) =
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        else {
            unreachable!()
        };
        let version = match version {
            V1 => Version::V1,
            V2 => Version::V2,
            _ => Version::V1Draft,
        };
        suite
            .quic_suite()
            .unwrap()
            .keys(destination, Side::Client, version)
    };
    let mut payload = frames.to_vec();
    // The header protection sample needs four payload bytes plus the tag.
    payload.resize(payload.len().max(4), 0);
    let mut first = if version == V2 { 0xd3 } else { 0xc3 };
    let mut header = vec![first];
    header.extend_from_slice(&version.to_be_bytes());
    header.push(destination.len() as u8);
    header.extend_from_slice(destination);
    header.extend_from_slice(&[0, 0]);
    header.extend(varint(4 + payload.len() + TAG_LEN));
    let mut number = number.to_be_bytes();
    header.extend_from_slice(&number);
    let tag = keys
        .local
        .packet
        .encrypt_in_place(u64::from(u32::from_be_bytes(number)), &header, &mut payload)
        .unwrap();
    payload.extend_from_slice(tag.as_ref());
    keys.local
        .header
        .encrypt_in_place(&payload[..SAMPLE_LEN], &mut first, &mut number)
        .unwrap();
    let number_at = header.len() - 4;
    header[0] = first;
    header[number_at..].copy_from_slice(&number);
    header.extend_from_slice(&payload);
    header
}

/// A ClientHello sent in two datagrams the way browsers do: neither datagram
/// alone reaches the end of the server name.
pub(crate) fn split_hello() -> (Vec<u8>, Vec<u8>) {
    let hello = client_hello(true, 600);
    // rustls shuffles extensions, so cut inside the name wherever it landed.
    let cut = hello
        .windows(13)
        .position(|window| window == b"sniff.example")
        .unwrap()
        + 5;
    let (head, tail) = hello.split_at(cut);
    // The first packet carries its frames in reverse stream order.
    let middle = head.len() / 2;
    let mut first = crypto_frame(middle, &head[middle..]);
    first.extend(crypto_frame(0, &head[..middle]));
    (
        initial(V1, DESTINATION, 0, &first),
        initial(V1, DESTINATION, 1, &crypto_frame(cut, tail)),
    )
}

pub(crate) fn single_hello() -> Vec<u8> {
    initial(V1, DESTINATION, 0, &crypto_frame(0, &client_hello(true, 8)))
}

fn feed_all(datagrams: &[&[u8]]) -> Vec<Status> {
    let mut probe = QuicProbe::new();
    datagrams
        .iter()
        .map(|datagram| probe.feed(datagram))
        .collect()
}

#[test]
fn rfc_9001_client_initial_exposes_its_server_name() {
    let packet = hex(include_str!("rfc9001_client_initial.hex"));
    assert_eq!(packet.len(), 1200);
    assert_eq!(
        feed_all(&[&packet]),
        [Status::Done(Some("example.com".into()))]
    );
}

#[test]
fn every_supported_version_decrypts() {
    for version in [V1, V2, DRAFT_29, 0xff00_0020] {
        let packet = initial(
            version,
            DESTINATION,
            0,
            &crypto_frame(0, &client_hello(true, 8)),
        );
        assert_eq!(
            feed_all(&[&packet]),
            [Status::Done(Some("sniff.example".into()))],
            "{version:#x}"
        );
    }
    // A version without known Initial salts is not inspected.
    let mut unknown = single_hello();
    unknown[1..5].copy_from_slice(&0x0a0a_0a0au32.to_be_bytes());
    assert_eq!(feed_all(&[&unknown]), [Status::NotQuic]);
}

#[test]
fn reordered_hello_completes_across_datagrams_in_either_order() {
    let (first, second) = split_hello();
    assert_eq!(
        feed_all(&[&first, &second]),
        [
            Status::Incomplete,
            Status::Done(Some("sniff.example".into()))
        ]
    );
    assert_eq!(
        feed_all(&[&second, &first]),
        [
            Status::Incomplete,
            Status::Done(Some("sniff.example".into()))
        ]
    );
    // A retransmission adds nothing; the answer still arrives later.
    assert_eq!(
        feed_all(&[&first, &first, &second]),
        [
            Status::Incomplete,
            Status::Incomplete,
            Status::Done(Some("sniff.example".into()))
        ]
    );
}

#[test]
fn coalesced_initial_packets_are_read_from_one_datagram() {
    let (mut first, second) = split_hello();
    first.extend_from_slice(&second);
    // Trailing bytes of another packet type are left alone.
    first.extend_from_slice(&[0x40, 1, 2, 3]);
    assert_eq!(
        feed_all(&[&first]),
        [Status::Done(Some("sniff.example".into()))]
    );
}

#[test]
fn inspection_stops_after_the_datagram_budget() {
    let (first, _) = split_hello();
    let mut probe = QuicProbe::new();
    for _ in 1..MAX_DATAGRAMS {
        assert_eq!(probe.feed(&first), Status::Incomplete);
        assert!(probe.needs_more());
    }
    assert_eq!(probe.feed(&first), Status::Done(None));
    assert!(probe.is_quic() && !probe.needs_more());
    assert_eq!(probe.into_hostname(), None);
}

#[test]
fn later_datagrams_of_another_connection_are_ignored() {
    let (first, second) = split_hello();
    let hello = client_hello(true, 8);
    let foreign = initial(V1, &[9; 8], 0, &crypto_frame(0, &hello));
    let other_version = initial(V2, DESTINATION, 0, &crypto_frame(0, &hello));
    let mut corrupt = second.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert_eq!(
        feed_all(&[&first, &foreign, &other_version, &corrupt]),
        [
            Status::Incomplete,
            Status::Incomplete,
            Status::Incomplete,
            Status::Done(None)
        ]
    );
    assert_eq!(
        feed_all(&[&first, &foreign, &second]),
        [
            Status::Incomplete,
            Status::Incomplete,
            Status::Done(Some("sniff.example".into()))
        ]
    );
}

#[test]
fn hello_without_a_usable_name_settles_without_one() {
    let without = initial(
        V1,
        DESTINATION,
        0,
        &crypto_frame(0, &client_hello(false, 8)),
    );
    assert_eq!(feed_all(&[&without]), [Status::Done(None)]);

    for name in ["192.0.2.1", "bad name.example", ""] {
        let mut hello = vec![1, 0, 0, 0];
        hello.extend_from_slice(&[3, 3]);
        hello.extend_from_slice(&[7; 32]);
        hello.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        let mut extension = vec![0, 0];
        extension.extend(((name.len() + 5) as u16).to_be_bytes());
        extension.extend(((name.len() + 3) as u16).to_be_bytes());
        extension.push(0);
        extension.extend((name.len() as u16).to_be_bytes());
        extension.extend_from_slice(name.as_bytes());
        hello.extend((extension.len() as u16).to_be_bytes());
        hello.extend_from_slice(&extension);
        let len = hello.len() - 4;
        hello[1..4].copy_from_slice(&(len as u32).to_be_bytes()[1..]);
        let packet = initial(V1, DESTINATION, 0, &crypto_frame(0, &hello));
        assert_eq!(feed_all(&[&packet]), [Status::Done(None)], "{name:?}");
    }
}

#[test]
fn names_are_lowercased_and_other_frames_are_skipped() {
    let mut hello = client_hello(true, 8);
    let at = hello
        .windows(13)
        .position(|window| window == b"sniff.example")
        .unwrap();
    hello[at..at + 5].copy_from_slice(b"SNIFF");
    // PING, an ACK with one extra range and ECN counts, then padding around CRYPTO.
    let mut frames = vec![0x01, 0x03, 5, 0, 1, 0, 0, 0, 1, 2, 3, 0x00, 0x00];
    frames.extend(crypto_frame(0, &hello));
    frames.extend_from_slice(&[0; 32]);
    let packet = initial(V1, DESTINATION, 7, &frames);
    assert_eq!(
        feed_all(&[&packet]),
        [Status::Done(Some("sniff.example".into()))]
    );
}

#[test]
fn unexpected_frames_and_messages_end_the_inspection() {
    let (first, second) = split_hello();
    // CONNECTION_CLOSE in a later packet.
    let close = initial(V1, DESTINATION, 2, &[0x1c, 0, 0, 0]);
    assert_eq!(
        feed_all(&[&first, &close, &second]),
        [Status::Incomplete, Status::Done(None), Status::Done(None)]
    );
    // A CRYPTO stream that does not start with a ClientHello.
    let server_hello = initial(
        V1,
        DESTINATION,
        0,
        &crypto_frame(0, &[2, 0, 0, 4, 1, 2, 3, 4]),
    );
    assert_eq!(feed_all(&[&server_hello]), [Status::Done(None)]);
    // A frame whose length runs past the packet.
    let overrun = initial(V1, DESTINATION, 0, &[0x06, 0, 0x40, 0xff, 1, 2, 3]);
    assert_eq!(feed_all(&[&overrun]), [Status::Done(None)]);
}

#[test]
fn oversized_hello_is_bounded() {
    // The message claims more than the probe retains and never shows a name.
    let mut hello = vec![1, 0, 0x80, 0];
    hello.extend_from_slice(&[3, 3]);
    hello.extend_from_slice(&[7; 32]);
    hello.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0, 0x7f, 0xff]);
    // One unknown extension longer than the retained prefix.
    hello.extend_from_slice(&[0xff, 0xff, 0x7f, 0x00]);
    let mut probe = QuicProbe::new();
    let mut offset = 0;
    let mut status = Status::NotQuic;
    let mut number = 0;
    while offset < MAX_CRYPTO_BYTES + 1000 {
        let chunk = if offset == 0 {
            hello.clone()
        } else {
            vec![0x55; 1000]
        };
        let packet = initial(
            V1,
            DESTINATION,
            number,
            &crypto_frame(offset.min(16000), &chunk),
        );
        // Each datagram gets its own probe budget by using a fresh probe once exhausted.
        status = probe.feed(&packet);
        if status != Status::Incomplete {
            break;
        }
        offset += chunk.len();
        number += 1;
    }
    assert_eq!(status, Status::Done(None));
    assert!(probe.crypto.data.is_empty());
}

#[test]
fn truncated_and_foreign_datagrams_are_not_quic() {
    let packet = single_hello();
    for len in 0..packet.len() {
        assert_eq!(feed_all(&[&packet[..len]]), [Status::NotQuic], "{len}");
    }
    let mut short_header = packet.clone();
    short_header[0] &= 0x7f;
    let mut no_fixed_bit = packet.clone();
    no_fixed_bit[0] &= 0xbf;
    let mut handshake = packet.clone();
    handshake[0] |= 0x20;
    let mut long_destination = packet.clone();
    long_destination[5] = 21;
    let mut tampered = packet.clone();
    tampered[40] ^= 1;
    for datagram in [
        short_header,
        no_fixed_bit,
        handshake,
        long_destination,
        tampered,
        crate::sniff::udp::tests::stun_packet(),
        crate::sniff::udp::tests::dtls_packet(),
        vec![0xc0; 1200],
        vec![0xff; 1200],
    ] {
        assert_eq!(feed_all(&[&datagram]), [Status::NotQuic]);
    }
}

#[test]
fn variable_length_integers_follow_rfc_9000() {
    // RFC 9000 appendix A.1 samples.
    for (bytes, value) in [
        (hex("c2197c5eff14e88c"), 151_288_809_941_952_652u64),
        (hex("9d7f3e7d"), 494_878_333),
        (hex("7bbd"), 15_293),
        (hex("25"), 37),
        (hex("4025"), 37),
    ] {
        let mut reader = Reader(&bytes);
        assert_eq!(reader.varint(), Some(value));
        assert!(reader.0.is_empty());
        assert_eq!(Reader(&bytes[..bytes.len() - 1]).varint(), None);
    }
}
