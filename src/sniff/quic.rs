//! Passive QUIC Initial inspection.
//!
//! Client Initial packets are protected with keys derived from the public
//! destination connection ID, so an observer can read the TLS ClientHello they
//! carry. Browsers spread that ClientHello over several datagrams and reorder
//! its CRYPTO frames, so the probe reassembles the stream across datagrams.

use std::net::IpAddr;

use rustls::Side;
use rustls::quic::{Keys, Version};

/// Largest ClientHello prefix retained while looking for the server name.
const MAX_CRYPTO_BYTES: usize = 16 * 1024;
/// Client Initial datagrams inspected for one flow, including the first.
pub(crate) const MAX_DATAGRAMS: usize = 4;
const MAX_CONNECTION_ID: usize = 20;
const SAMPLE_LEN: usize = 16;
const TAG_LEN: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Status {
    /// The first datagram is not a readable QUIC client Initial.
    NotQuic,
    /// QUIC, but the ClientHello continues in a later datagram.
    Incomplete,
    /// QUIC with a settled server name result.
    Done(Option<String>),
}

pub(crate) struct QuicProbe {
    keys: Option<Initial>,
    crypto: Crypto,
    datagrams: usize,
    done: bool,
    hostname: Option<String>,
}

struct Initial {
    version: u32,
    destination: Box<[u8]>,
    keys: Keys,
}

impl QuicProbe {
    pub(crate) fn new() -> Self {
        Self {
            keys: None,
            crypto: Crypto::default(),
            datagrams: 0,
            done: false,
            hostname: None,
        }
    }

    /// True once at least one client Initial was decrypted.
    pub(crate) fn is_quic(&self) -> bool {
        self.keys.is_some()
    }

    pub(crate) fn needs_more(&self) -> bool {
        self.is_quic() && !self.done
    }

    pub(crate) fn into_hostname(self) -> Option<String> {
        self.hostname
    }

    /// Inspects the next client datagram of the flow.
    pub(crate) fn feed(&mut self, datagram: &[u8]) -> Status {
        if self.done {
            return Status::Done(self.hostname.clone());
        }
        self.datagrams += 1;
        let mut rest = datagram;
        // Initial packets can be coalesced with each other and with 0-RTT data.
        while let Some((packet, remaining)) = split_initial(rest) {
            rest = remaining;
            let Some(payload) = self.decrypt(&packet) else {
                break;
            };
            if !self.crypto.absorb(&payload) {
                self.done = true;
                break;
            }
        }
        if !self.is_quic() {
            self.done = true;
            return Status::NotQuic;
        }
        if !self.done {
            match client_hello_server_name(self.crypto.prefix(), self.crypto.is_truncated()) {
                Parsed::Found(name) => {
                    self.hostname = name;
                    self.done = true;
                }
                Parsed::NeedMore => self.done = self.datagrams >= MAX_DATAGRAMS,
            }
        }
        if self.done {
            self.crypto = Crypto::default();
            Status::Done(self.hostname.clone())
        } else {
            Status::Incomplete
        }
    }

    fn decrypt(&mut self, packet: &InitialPacket<'_>) -> Option<Vec<u8>> {
        match &self.keys {
            // Later Initials keep the first destination ID until the server answers.
            Some(initial)
                if initial.version != packet.version
                    || *initial.destination != *packet.destination =>
            {
                return None;
            }
            Some(_) => {}
            None => {
                let candidate = Initial {
                    version: packet.version,
                    destination: packet.destination.into(),
                    keys: initial_keys(packet.version, packet.destination)?,
                };
                let payload = open(&candidate.keys, packet)?;
                self.keys = Some(candidate);
                return Some(payload);
            }
        }
        open(&self.keys.as_ref()?.keys, packet)
    }
}

fn initial_keys(version: u32, destination: &[u8]) -> Option<Keys> {
    let rustls::SupportedCipherSuite::Tls13(suite) =
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
    else {
        return None;
    };
    let version = match version {
        0x0000_0001 => Version::V1,
        0x6b33_43cf => Version::V2,
        0xff00_001d..=0xff00_0020 => Version::V1Draft,
        _ => return None,
    };
    // The server side reads what the client wrote.
    Some(suite.quic_suite()?.keys(destination, Side::Server, version))
}

struct InitialPacket<'a> {
    version: u32,
    destination: &'a [u8],
    /// Header bytes up to the protected packet number.
    header: &'a [u8],
    /// Packet number, payload and tag.
    protected: &'a [u8],
}

/// Splits one long-header Initial packet off the front of a datagram.
fn split_initial(datagram: &[u8]) -> Option<(InitialPacket<'_>, &[u8])> {
    let mut reader = Reader(datagram);
    let first = reader.u8()?;
    // Long header with the fixed bit set.
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes(reader.take(4)?.try_into().ok()?);
    let initial_type = if version == 0x6b33_43cf { 0x10 } else { 0x00 };
    if first & 0x30 != initial_type {
        return None;
    }
    let destination_len = reader.u8()? as usize;
    if destination_len > MAX_CONNECTION_ID {
        return None;
    }
    let destination = reader.take(destination_len)?;
    let source_len = reader.u8()? as usize;
    if source_len > MAX_CONNECTION_ID {
        return None;
    }
    reader.take(source_len)?;
    let token_len = reader.varint()?;
    reader.take(usize::try_from(token_len).ok()?)?;
    let length = usize::try_from(reader.varint()?).ok()?;
    let header = &datagram[..datagram.len() - reader.0.len()];
    let protected = reader.take(length)?;
    Some((
        InitialPacket {
            version,
            destination,
            header,
            protected,
        },
        reader.0,
    ))
}

/// Removes header and packet protection, returning the frame bytes.
fn open(keys: &Keys, packet: &InitialPacket<'_>) -> Option<Vec<u8>> {
    // The sample starts four bytes after the packet number begins.
    let sample = packet.protected.get(4..4 + SAMPLE_LEN)?;
    let mut first = packet.header[0];
    let mut number = [0u8; 4];
    number.copy_from_slice(&packet.protected[..4]);
    keys.remote
        .header
        .decrypt_in_place(sample, &mut first, &mut number)
        .ok()?;
    let number_len = (first & 0x03) as usize + 1;
    // Early client packet numbers fit their encoding, so no window expansion is needed.
    let packet_number = number[..number_len]
        .iter()
        .fold(0u64, |value, byte| value << 8 | u64::from(*byte));
    let mut header = Vec::with_capacity(packet.header.len() + number_len);
    header.push(first);
    header.extend_from_slice(&packet.header[1..]);
    header.extend_from_slice(&number[..number_len]);
    let mut payload = packet.protected.get(number_len..)?.to_vec();
    if payload.len() < TAG_LEN {
        return None;
    }
    let len = keys
        .remote
        .packet
        .decrypt_in_place(packet_number, &header, &mut payload)
        .ok()?
        .len();
    payload.truncate(len);
    Some(payload)
}

/// Offset-ordered reassembly of the Initial CRYPTO stream.
#[derive(Default)]
struct Crypto {
    data: Vec<u8>,
    /// Sorted, disjoint filled ranges of `data`.
    filled: Vec<(usize, usize)>,
    truncated: bool,
}

impl Crypto {
    /// Collects the CRYPTO frames of one packet. False means the payload is not
    /// a frame sequence a client Initial may carry.
    fn absorb(&mut self, payload: &[u8]) -> bool {
        let mut reader = Reader(payload);
        while let Some(frame) = reader.u8() {
            let parsed = match frame {
                // PADDING and PING.
                0x00 | 0x01 => Some(()),
                // ACK, with ECN counts for 0x03.
                0x02 | 0x03 => (|| {
                    reader.varint()?;
                    reader.varint()?;
                    let ranges = reader.varint()?;
                    reader.varint()?;
                    for _ in 0..ranges {
                        reader.varint()?;
                        reader.varint()?;
                    }
                    if frame == 0x03 {
                        for _ in 0..3 {
                            reader.varint()?;
                        }
                    }
                    Some(())
                })(),
                0x06 => (|| {
                    let offset = usize::try_from(reader.varint()?).ok()?;
                    let len = usize::try_from(reader.varint()?).ok()?;
                    let data = reader.take(len)?;
                    self.insert(offset, data);
                    Some(())
                })(),
                // CONNECTION_CLOSE or anything else ends the inspection.
                _ => None,
            };
            if parsed.is_none() {
                return false;
            }
        }
        true
    }

    fn insert(&mut self, offset: usize, data: &[u8]) {
        let end = offset.saturating_add(data.len());
        if end > MAX_CRYPTO_BYTES {
            self.truncated = true;
        }
        let end = end.min(MAX_CRYPTO_BYTES);
        if offset >= end {
            return;
        }
        if self.data.len() < end {
            self.data.resize(end, 0);
        }
        self.data[offset..end].copy_from_slice(&data[..end - offset]);
        self.filled.push((offset, end));
        self.filled.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(self.filled.len());
        for &(start, end) in &self.filled {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        self.filled = merged;
    }

    /// Contiguous bytes from the start of the stream.
    fn prefix(&self) -> &[u8] {
        match self.filled.first() {
            Some(&(0, end)) => &self.data[..end],
            _ => &[],
        }
    }

    fn is_truncated(&self) -> bool {
        self.truncated && self.prefix().len() == MAX_CRYPTO_BYTES
    }
}

enum Parsed {
    /// The server name question is settled, with or without a usable name.
    Found(Option<String>),
    NeedMore,
}

/// Reads the server name from a possibly incomplete ClientHello handshake message.
fn client_hello_server_name(stream: &[u8], truncated: bool) -> Parsed {
    let missing = if truncated {
        Parsed::Found(None)
    } else {
        Parsed::NeedMore
    };
    let mut reader = Reader(stream);
    let Some(kind) = reader.u8() else {
        return missing;
    };
    if kind != 0x01 {
        return Parsed::Found(None);
    }
    let Some(len) = reader.take(3) else {
        return missing;
    };
    let len = u32::from_be_bytes([0, len[0], len[1], len[2]]) as usize;
    // A complete message that ends without the extension has no server name.
    let complete = reader.0.len() >= len;
    let mut reader = Reader(&reader.0[..reader.0.len().min(len)]);
    let end = if complete {
        Parsed::Found(None)
    } else {
        missing
    };
    let skipped = (|| {
        // Legacy version and random.
        reader.take(2 + 32)?;
        let session = reader.u8()? as usize;
        reader.take(session)?;
        let suites = reader.u16()? as usize;
        reader.take(suites)?;
        let compression = reader.u8()? as usize;
        reader.take(compression)?;
        reader.u16()
    })();
    if skipped.is_none() {
        return end;
    }
    loop {
        let Some(kind) = reader.u16() else {
            return end;
        };
        let Some(len) = reader.u16() else {
            return end;
        };
        let Some(body) = reader.take(len as usize) else {
            return end;
        };
        if kind == 0 {
            return Parsed::Found(server_name(body));
        }
    }
}

fn server_name(extension: &[u8]) -> Option<String> {
    let mut reader = Reader(extension);
    let list = reader.u16()? as usize;
    let mut reader = Reader(reader.take(list)?);
    while let Some(kind) = reader.u8() {
        let len = reader.u16()? as usize;
        let name = reader.take(len)?;
        if kind != 0 {
            continue;
        }
        let name = std::str::from_utf8(name).ok()?;
        let valid = !name.is_empty()
            && name.len() <= 253
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
            && name.trim_end_matches('.').parse::<IpAddr>().is_err();
        return valid.then(|| name.to_ascii_lowercase());
    }
    None
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.0.len() < len {
            return None;
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// RFC 9000 variable-length integer.
    fn varint(&mut self) -> Option<u64> {
        let first = *self.0.first()?;
        let bytes = self.take(1 << (first >> 6))?;
        Some(
            bytes[1..]
                .iter()
                .fold(u64::from(first & 0x3f), |value, byte| {
                    value << 8 | u64::from(*byte)
                }),
        )
    }
}

#[cfg(test)]
pub(crate) mod tests;
