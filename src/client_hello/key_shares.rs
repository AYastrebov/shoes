//! The key shares of a shaped hello on ordinary TLS.
//!
//! REALITY connections bring their own key exchange; see `reality_rustls_adapter`.

use rustls::client::{KeyShareSelection, KeyShareSelector};
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup, aws_lc_rs::kx_group};
use rustls::{Error, NamedGroup, ProtocolVersion};

/// X25519MLKEM768 whose classical share has its own X25519 key, as Chrome sends.
/// rustls's group repeats the hybrid's key there.
#[derive(Debug)]
pub(super) struct SeparateX25519;

impl SupportedKxGroup for SeparateX25519 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(Exchange {
            hybrid: kx_group::X25519MLKEM768.start()?,
            classical: kx_group::X25519.start()?,
        }))
    }

    fn name(&self) -> NamedGroup {
        kx_group::X25519MLKEM768.name()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        kx_group::X25519MLKEM768.usable_for_version(version)
    }
}

struct Exchange {
    hybrid: Box<dyn ActiveKeyExchange>,
    classical: Box<dyn ActiveKeyExchange>,
}

impl ActiveKeyExchange for Exchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.hybrid.complete(peer)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, self.classical.pub_key()))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.classical.complete(peer)
    }

    fn pub_key(&self) -> &[u8] {
        self.hybrid.pub_key()
    }

    fn group(&self) -> NamedGroup {
        self.hybrid.group()
    }
}

/// Sends a share for each of the first groups, whatever the server chose last time.
/// rustls's default would then send that group's share alone.
#[derive(Debug)]
pub(super) struct LeadingShares(pub(super) usize);

impl KeyShareSelector for LeadingShares {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        let mut selection = KeyShareSelection::new();
        for index in 0..self.0.min(supported.len()) {
            selection.insert(index);
        }
        selection
    }
}
