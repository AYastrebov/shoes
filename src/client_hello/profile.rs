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
    /// ALPS (`application_settings`) for `h2`, left out unless ALPN offers it. A
    /// server that accepts it gets the client's settings, which Chrome leaves empty.
    Alps,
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
    /// The values a sent hello used, which the one answering a HelloRetryRequest
    /// repeats.
    fn of(hello: &Hello<'_>) -> Option<Self> {
        let value = |bytes: &[u8]| Some(u16::from_be_bytes(*bytes.first_chunk()?));
        Some(Self {
            cipher_suite: value(hello.cipher_suites)?,
            group: value(hello.extension(10)?.get(2..)?)?,
            version: value(hello.extension(43)?.get(1..)?)?,
            // Browsers that use GREASE here; Firefox is never asked.
            signature_scheme: value(hello.extension(13)?.get(2..)?)?,
            first_extension: hello.extensions.first()?.0,
            last_extension: hello.extensions.last()?.0,
        })
    }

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
        self.encode(hello, previous)
            .ok_or_else(|| Error::General("cannot read the TLS library's ClientHello".into()))
    }

    fn client_encrypted_extensions(&self, server: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        self.answer(server)
            .ok_or_else(|| Error::General("cannot read the server's EncryptedExtensions".into()))
    }
}

impl Profile {
    /// The extensions to answer the server's EncryptedExtensions with, if any. `None`
    /// is a message that cannot be read.
    fn answer(&self, server: &[u8]) -> Option<Option<Vec<u8>>> {
        // Handshake header, then the list.
        let (list, rest) = split_u16(server.get(4..)?)?;
        if !rest.is_empty() {
            return None;
        }
        let accepted = extension_list(list)?;
        let answer: Vec<u8> = self
            .extensions
            .iter()
            .filter(|Extension(typ, body)| {
                matches!(body, Body::Alps) && accepted.iter().any(|(t, _)| t == typ)
            })
            // Empty client settings.
            .flat_map(|Extension(typ, _)| [typ.to_be_bytes(), [0, 0]].concat())
            .collect();
        Some((!answer.is_empty()).then_some(answer))
    }

    /// `previous` is the first hello as sent, when answering a HelloRetryRequest.
    /// RFC 8446 section 4.1.2 then allows only the key shares and cookie to change,
    /// so GREASE values, GREASE ECH and the extension order are repeated.
    fn encode(&self, hello: &[u8], previous: Option<&[u8]>) -> Option<Vec<u8>> {
        let own = Hello::parse(hello)?;
        let previous = match previous {
            Some(previous) => Some(Hello::parse(previous)?),
            None => None,
        };
        let grease = match (self.grease_and_shuffle, &previous) {
            (false, _) => None,
            (true, None) => Some(Grease::new()),
            (true, Some(previous)) => Some(Grease::of(previous)?),
        };
        let grease = grease.as_ref();

        let mut extensions = Vec::with_capacity(self.extensions.len());
        for Extension(typ, body) in self.extensions {
            let body = match body {
                Body::Keep => match own.extension(*typ) {
                    Some(body) => body.to_vec(),
                    None => continue,
                },
                Body::Fixed(body) => body.to_vec(),
                Body::Alps if own.offers_alpn(b"h2") => vec![0, 3, 2, b'h', b'2'],
                Body::Alps => continue,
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
                    let own = own.extension(*typ)?.get(2..)?;
                    let mut shares = Vec::new();
                    if let Some(grease) = grease {
                        shares.extend(grease.group.to_be_bytes());
                        shares.extend([0, 1, 0]);
                    }
                    shares.extend(own);
                    // BoringSSL drops the GREASE share when the server asks for another
                    // group. A retry for only a cookie repeats every share.
                    match &previous {
                        Some(previous) if previous.extension(*typ)?.get(2..)? != shares => {
                            with_u16_len(own)
                        }
                        _ => with_u16_len(&shares),
                    }
                }
                Body::GreaseEch(ech) => {
                    match previous.as_ref().and_then(|hello| hello.extension(*typ)) {
                        Some(body) => body.to_vec(),
                        None => ech.encode()?,
                    }
                }
            };
            extensions.push((*typ, body));
        }
        if let Some(grease) = grease {
            match &previous {
                None => extensions.shuffle(&mut rand::rng()),
                Some(previous) => repeat_order(&mut extensions, previous),
            }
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

/// Orders extensions as `previous` had them. One it did not have, which can only
/// be the cookie, lands anywhere, as it would in Chrome's permutation.
fn repeat_order(extensions: &mut Vec<(u16, Vec<u8>)>, previous: &Hello<'_>) {
    let position = |typ| previous.extensions.iter().position(|(t, _)| *t == typ);
    let (mut kept, added): (Vec<_>, Vec<_>) = std::mem::take(extensions)
        .into_iter()
        .partition(|(typ, _)| position(*typ).is_some());
    kept.sort_by_key(|(typ, _)| position(*typ));
    for extension in added {
        let at = rand::rng().random_range(0..=kept.len());
        kept.insert(at, extension);
    }
    *extensions = kept;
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
        let (list, rest) = split_u16(rest)?;
        if !rest.is_empty() {
            return None;
        }
        Some(Self {
            prefix,
            cipher_suites,
            compression_methods,
            extensions: extension_list(list)?,
        })
    }

    fn offers_alpn(&self, protocol: &[u8]) -> bool {
        let mut names = self
            .extension(16)
            .and_then(|body| body.get(2..))
            .unwrap_or_default();
        while let Some((&len, rest)) = names.split_first() {
            let Some((name, rest)) = rest.split_at_checked(usize::from(len)) else {
                break;
            };
            if name == protocol {
                return true;
            }
            names = rest;
        }
        false
    }

    pub(super) fn extension(&self, typ: u16) -> Option<&'a [u8]> {
        self.extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, body)| *body)
    }
}

fn extension_list(mut list: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut extensions = Vec::new();
    while !list.is_empty() {
        let (typ, rest) = list.split_first_chunk()?;
        let (body, rest) = split_u16(rest)?;
        extensions.push((u16::from_be_bytes(*typ), body));
        list = rest;
    }
    Some(extensions)
}

fn split_u16(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = data.split_first_chunk()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))
}
