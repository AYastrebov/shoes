//! Changing an endpoint while it runs, so that a reload leaves its peers' sessions alone.

use std::{collections::HashMap, fmt, io as stdio, net::SocketAddr, sync::Arc};

use gotatun::{
    device::{Device, DeviceTransports, Error, Peer},
    x25519::PublicKey,
};
use ipnetwork::IpNetwork;
use tokio::sync::oneshot;

use super::{EndpointRuntime, PreparedEndpoint, StalePeerRefresh};
use crate::{
    config::wireguard::{WireguardDeviceConfig, WireguardPeer},
    control::flows::FlowContext,
    dns::DnsRegistry,
    tun::inbound_routes::InboundRoute,
};

/// What a reload changes of a running endpoint.
pub(super) struct Change {
    pub peers: PeerChanges,
    pub route: InboundRoute,
    pub refresh: Option<StalePeerRefresh>,
    pub flows: Option<Arc<FlowContext>>,
    pub done: oneshot::Sender<()>,
}

impl EndpointRuntime {
    /// Whether only the peers and the routing of this listener differ from those of `next`.
    pub(super) fn can_become(&self, next: &PreparedEndpoint) -> bool {
        // A client is private to its generation, with the rules and DNS groups that dial it.
        next.config.inbound.is_some()
            && next.config.phobos.is_none()
            && next.config.peer_client_chain.is_none()
            && self.socket_buffer == next.global_limits.wireguard_socket_buffer
            && same_device(&self.config, &next.config)
            && !self.task.is_finished()
    }

    /// Has this endpoint go on as `next`, or returns false if it has to be restarted for that.
    pub(super) async fn adopt(
        &mut self,
        next: &PreparedEndpoint,
        dns: &mut DnsRegistry,
    ) -> stdio::Result<bool> {
        let (Some(local), Some(route)) = (self.local, next.inbound_route(dns)?) else {
            return Ok(false);
        };
        let (done, finished) = oneshot::channel();
        let change = Change {
            peers: PeerChanges::between(&self.config.peers, next, local)?,
            route,
            refresh: StalePeerRefresh::new(next, local),
            flows: next.flows(),
            done,
        };
        if self.changes.send(change).await.is_err() || finished.await.is_err() {
            return Ok(false);
        }
        self.config = next.config.clone();
        Ok(true)
    }
}

fn same_device(current: &WireguardDeviceConfig, next: &WireguardDeviceConfig) -> bool {
    let device = |config: &WireguardDeviceConfig| {
        let mut config = config.clone();
        config.peers.clear();
        config.inbound = None;
        serde_yaml::to_value(config).ok()
    };
    device(current).is_some_and(|current| Some(current) == device(next))
}

#[derive(Default)]
pub(super) struct PeerChanges {
    removed: Vec<PublicKey>,
    added: Vec<Peer>,
    modified: Vec<ModifiedPeer>,
}

struct ModifiedPeer {
    public_key: PublicKey,
    allowed_ips: Option<Vec<IpNetwork>>,
    keepalive: Option<Option<u16>>,
    endpoint: Option<SocketAddr>,
}

impl fmt::Display for PeerChanges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "peers added={} removed={} changed={}",
            self.added.len(),
            self.removed.len(),
            self.modified.len(),
        )
    }
}

impl PeerChanges {
    fn between(
        current: &[WireguardPeer],
        next: &PreparedEndpoint,
        local: SocketAddr,
    ) -> stdio::Result<Self> {
        let mut current: HashMap<_, _> = current
            .iter()
            .map(|peer| (peer.public_key.0, peer))
            .collect();
        let mut changes = Self::default();
        let prepared = next.peers_for_socket(Some(local))?;
        for (config, peer) in next.config.peers.iter().zip(prepared) {
            let Some(previous) = current.remove(&config.public_key.0) else {
                changes.added.push(peer);
                continue;
            };
            let secret = |peer: &WireguardPeer| peer.pre_shared_key.as_ref().map(|key| key.0);
            if secret(previous) != secret(config) {
                // Its session came from the previous secret, and would go on without the new one.
                changes.removed.push(peer.public_key);
                changes.added.push(peer);
                continue;
            }
            let modified = ModifiedPeer {
                public_key: peer.public_key,
                allowed_ips: (previous.allowed_ips != config.allowed_ips)
                    .then_some(peer.allowed_ips),
                keepalive: (previous.persistent_keepalive != config.persistent_keepalive)
                    .then_some(peer.keepalive),
                // The same endpoint is left alone, as the peer may have roamed from it.
                endpoint: peer
                    .endpoint
                    .filter(|_| previous.endpoint != config.endpoint),
            };
            if modified.allowed_ips.is_some()
                || modified.keepalive.is_some()
                || modified.endpoint.is_some()
            {
                changes.modified.push(modified);
            }
        }
        changes
            .removed
            .extend(current.into_keys().map(PublicKey::from));
        Ok(changes)
    }

    pub(super) async fn apply<T: DeviceTransports>(&self, device: &Device<T>) -> Result<(), Error> {
        if self.removed.is_empty() && self.added.is_empty() && self.modified.is_empty() {
            return Ok(());
        }
        device
            .write(async |device| {
                for key in &self.removed {
                    device.remove_peer(key).await;
                }
                for modified in &self.modified {
                    device
                        .modify_peer(&modified.public_key, |peer| {
                            if let Some(allowed_ips) = &modified.allowed_ips {
                                peer.clear_allowed_ips();
                                peer.add_allowed_ips(allowed_ips.iter().copied());
                            }
                            if let Some(keepalive) = modified.keepalive {
                                peer.set_keepalive(keepalive);
                            }
                            if let Some(endpoint) = modified.endpoint {
                                peer.set_endpoint(Some(endpoint));
                            }
                        })
                        .await;
                }
                for peer in &self.added {
                    device.add_peer(peer.clone());
                }
            })
            .await
    }
}
