//! Browser-shaped ClientHellos.
//!
//! rustls builds its own hello and then hands it to [`ClientHelloShaper`], which
//! re-encodes it from a profile. rustls keeps the key material and checks the
//! result, so a profile can change how a connection looks, not what it trusts.

use std::io;
use std::sync::Arc;

use rustls::client::ClientHelloShaper;
use rustls::compress::CertDecompressor;
use rustls::crypto::SupportedKxGroup;
use serde::{Deserialize, Serialize};

mod chrome;
mod decompress;
mod firefox;
mod profile;
#[cfg(test)]
mod tests;

/// The ClientHello a client sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientHello {
    /// The newest Chrome profile shoes has.
    Chrome,
    /// The newest Firefox profile shoes has.
    Firefox,
    /// The TLS library's own hello.
    Rustls,
}

impl ClientHello {
    /// Applies the REALITY default. Browsers have fixed cipher lists, so custom
    /// cipher suites keep the library's hello and cannot be combined with a browser.
    pub fn for_reality(configured: Option<Self>, custom_cipher_suites: bool) -> io::Result<Self> {
        match (configured, custom_cipher_suites) {
            (None, false) => Ok(Self::Chrome),
            (None, true) => Ok(Self::Rustls),
            (Some(Self::Chrome | Self::Firefox), true) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "client_hello: browsers have a fixed cipher list, which cannot be combined with \
                 cipher_suites; remove cipher_suites or set client_hello: rustls",
            )),
            (Some(hello), _) => Ok(hello),
        }
    }

    /// Whether the hybrid and classical key shares use independent X25519 keys.
    pub fn separate_x25519_share(self) -> bool {
        self == Self::Chrome
    }

    /// Groups with a key share beside X25519MLKEM768 and X25519.
    pub fn additional_key_shares(self) -> Vec<&'static dyn SupportedKxGroup> {
        match self {
            Self::Firefox => vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1],
            Self::Chrome | Self::Rustls => Vec::new(),
        }
    }

    pub fn shaper(self) -> Option<Arc<dyn ClientHelloShaper>> {
        match self {
            Self::Chrome => Some(Arc::new(&chrome::PROFILE)),
            Self::Firefox => Some(Arc::new(&firefox::PROFILE)),
            Self::Rustls => None,
        }
    }

    /// Decompressors for every algorithm the hello offers.
    pub fn cert_decompressors(self) -> Vec<&'static dyn CertDecompressor> {
        match self {
            Self::Chrome => vec![&decompress::Brotli],
            Self::Firefox => vec![&decompress::Zlib, &decompress::Brotli, &decompress::Zstd],
            Self::Rustls => Vec::new(),
        }
    }
}
