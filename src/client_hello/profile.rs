//! Encodes a hello from a declarative profile and rustls's own hello.

use aws_lc_rs::agreement;
use rand::RngExt;
use rand::seq::{IndexedRandom, SliceRandom};
use rustls::Error;
use rustls::client::ClientHelloShaper;

/// How one browser builds its hello.
#[derive(Debug)]
pub(super) struct Profile {
    /// Adds GREASE values and shuffles the extensions between two GREASE ones, as
    /// Chrome does.
    pub(super) grease_and_shuffle: bool,
    /// Without the leading GREASE value.
    pub(super) cipher_suites: &'static [u16],
    /// Without the GREASE extensions around them.
    pub(super) extensions: &'static [Extension],
}

#[derive(Debug)]
pub(super) struct Extension(pub(super) u16, pub(super) Body);

#[derive(Debug)]
pub(super) enum Body {
    /// Copied from rustls's hello, and left out if absent there.
    Keep,
    Fixed(&'static [u8]),
    /// Supported groups, after any GREASE value.
    Groups(&'static [u16]),
    /// Signature schemes, after any GREASE value.
    SignatureSchemes(&'static [u16]),
    /// Supported versions, after any GREASE value.
    Versions(&'static [u16]),
    /// rustls's shares, after any GREASE share.
    KeyShares,
    GreaseEch(GreaseEch),
}

/// An `encrypted_client_hello` extension with no key behind it, sent when the
/// server has published none.
#[derive(Debug)]
pub(super) struct GreaseEch {
    /// One is chosen per connection. The KDF is always HKDF-SHA256.
    pub(super) aeads: &'static [u16],
    /// One is chosen per connection.
    pub(super) payload_lens: &'static [usize],
    /// Whether `enc` is a real X25519 public key or random bytes. They can be told
    /// apart, because X25519 leaves the top bit clear.
    pub(super) real_public_key: bool,
}

/// GREASE values of one hello (RFC 8701).
struct Grease {
    cipher_suite: u16,
    /// Shared by supported groups and key shares.
    group: u16,
    version: u16,
    signature_scheme: u16,
    first_extension: u16,
    last_extension: u16,
}

impl Grease {
    fn new() -> Self {
        let mut rng = rand::rng();
        let mut value = || u16::from(rng.random::<u8>() & 0xf0 | 0x0a) * 0x0101;
        let first_extension = value();
        let mut last_extension = value();
        if last_extension == first_extension {
            last_extension ^= 0x1010;
        }
        Self {
            cipher_suite: value(),
            group: value(),
            version: value(),
            signature_scheme: value(),
            first_extension,
            last_extension,
        }
    }
}

impl ClientHelloShaper for &'static Profile {
    fn shape(&self, hello: &[u8], previous: Option<&[u8]>) -> Result<Vec<u8>, Error> {
        if previous.is_some() {
            // A second hello must repeat the first one's GREASE values and order.
            return Err(Error::General(
                "browser ClientHello cannot answer a HelloRetryRequest".into(),
            ));
        }
        self.encode(hello)
            .ok_or_else(|| Error::General("cannot read the TLS library's ClientHello".into()))
    }
}

impl Profile {
    fn encode(&self, hello: &[u8]) -> Option<Vec<u8>> {
        let own = Hello::parse(hello)?;
        let grease = self.grease_and_shuffle.then(Grease::new);
        let grease = grease.as_ref();

        let mut extensions = Vec::with_capacity(self.extensions.len());
        for Extension(typ, body) in self.extensions {
            let body = match body {
                Body::Keep => match own.extension(*typ) {
                    Some(body) => body.to_vec(),
                    None => continue,
                },
                Body::Fixed(body) => body.to_vec(),
                Body::Groups(groups) => with_u16_len(&u16s(grease.map(|g| g.group), groups)),
                Body::SignatureSchemes(schemes) => {
                    with_u16_len(&u16s(grease.map(|g| g.signature_scheme), schemes))
                }
                Body::Versions(versions) => {
                    let list = u16s(grease.map(|g| g.version), versions);
                    let mut body = vec![list.len() as u8];
                    body.extend(list);
                    body
                }
                Body::KeyShares => {
                    let mut shares = Vec::new();
                    if let Some(grease) = grease {
                        shares.extend(grease.group.to_be_bytes());
                        shares.extend([0, 1, 0]);
                    }
                    shares.extend(own.extension(*typ)?.get(2..)?);
                    with_u16_len(&shares)
                }
                Body::GreaseEch(ech) => ech.encode()?,
            };
            extensions.push((*typ, body));
        }
        if let Some(grease) = grease {
            extensions.shuffle(&mut rand::rng());
            extensions.insert(0, (grease.first_extension, Vec::new()));
            extensions.push((grease.last_extension, vec![0]));
        }

        let mut out = own.prefix.to_vec();
        out.extend(with_u16_len(&u16s(
            grease.map(|g| g.cipher_suite),
            self.cipher_suites,
        )));
        out.extend(own.compression_methods);
        let mut encoded = Vec::with_capacity(2048);
        for (typ, body) in extensions {
            encoded.extend(typ.to_be_bytes());
            encoded.extend(with_u16_len(&body));
        }
        out.extend(with_u16_len(&encoded));
        let len = (out.len() - 4) as u32;
        out[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        Some(out)
    }
}

impl GreaseEch {
    fn encode(&self) -> Option<Vec<u8>> {
        let mut rng = rand::rng();
        // Outer hello, then HKDF-SHA256.
        let mut body = vec![0, 0, 1];
        body.extend(self.aeads.choose(&mut rng)?.to_be_bytes());
        body.push(rng.random());
        let mut enc = [0; 32];
        if self.real_public_key {
            let key = agreement::PrivateKey::generate(&agreement::X25519).ok()?;
            enc.copy_from_slice(key.compute_public_key().ok()?.as_ref());
        } else {
            rng.fill(&mut enc);
        }
        body.extend(with_u16_len(&enc));
        let mut payload = vec![0; *self.payload_lens.choose(&mut rng)?];
        rng.fill(payload.as_mut_slice());
        body.extend(with_u16_len(&payload));
        Some(body)
    }
}

fn u16s(first: Option<u16>, rest: &[u16]) -> Vec<u8> {
    first
        .iter()
        .chain(rest)
        .flat_map(|value| value.to_be_bytes())
        .collect()
}

fn with_u16_len(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend((body.len() as u16).to_be_bytes());
    out.extend(body);
    out
}

/// The parts of a ClientHello handshake message.
pub(super) struct Hello<'a> {
    /// Handshake header, version, random and session ID.
    pub(super) prefix: &'a [u8],
    /// Without its length.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) cipher_suites: &'a [u8],
    /// With its length.
    pub(super) compression_methods: &'a [u8],
    pub(super) extensions: Vec<(u16, &'a [u8])>,
}

impl<'a> Hello<'a> {
    pub(super) fn parse(hello: &'a [u8]) -> Option<Self> {
        let (prefix, rest) = hello.split_at_checked(39 + usize::from(*hello.get(38)?))?;
        let (cipher_suites, rest) = split_u16(rest)?;
        let (compression_methods, rest) = rest.split_at_checked(1 + usize::from(*rest.first()?))?;
        let (mut list, rest) = split_u16(rest)?;
        if !rest.is_empty() {
            return None;
        }
        let mut extensions = Vec::new();
        while !list.is_empty() {
            let (typ, rest) = list.split_first_chunk()?;
            let (body, rest) = split_u16(rest)?;
            extensions.push((u16::from_be_bytes(*typ), body));
            list = rest;
        }
        Some(Self {
            prefix,
            cipher_suites,
            compression_methods,
            extensions,
        })
    }

    pub(super) fn extension(&self, typ: u16) -> Option<&'a [u8]> {
        self.extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, body)| *body)
    }
}

fn split_u16(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = data.split_first_chunk()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))
}
