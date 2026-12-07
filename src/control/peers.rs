//! WireGuard peers, as the controller tells them apart and accounts for them.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, SecondsFormat, Utc};
use ipnetwork::IpNetwork;
use serde::Serialize;

/// Peers whose totals are retained, shared across reloads.
pub const MAX_PEER_TOTALS: usize = 16_384;

/// A peer's public key, as it is written in the configuration.
pub type PeerKey = Arc<str>;

/// The peer behind each tunnel prefix of an inbound.
#[derive(Debug)]
pub struct PeerTable(Vec<(IpNetwork, PeerKey)>);

impl PeerTable {
    pub fn new(peers: &[crate::config::wireguard::WireguardPeer]) -> std::io::Result<Self> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let mut prefixes = Vec::new();
        for peer in peers {
            let key: PeerKey = STANDARD.encode(peer.public_key.0).into();
            for prefix in &peer.allowed_ips {
                prefixes.push((prefix.parse().map_err(std::io::Error::other)?, key.clone()));
            }
        }
        Ok(Self(prefixes))
    }

    pub fn find(&self, source: IpAddr) -> Option<PeerKey> {
        self.0
            .iter()
            .find(|(prefix, _)| prefix.contains(source))
            .map(|(_, key)| key.clone())
    }
}

/// Cumulative payload bytes of a peer's open and closed flows, and when it last handshook.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PeerTotals {
    pub inbound: String,
    pub public_key: String,
    pub upload: u64,
    pub download: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_handshake: Option<String>,
}

#[derive(Debug, Default, Clone)]
struct PeerState {
    upload: u64,
    download: u64,
    last_handshake: Option<DateTime<Utc>>,
}

#[derive(Debug, Default, Clone)]
pub struct PeerStates {
    // Inbound, then peer: a close looks its peer up without allocating.
    inbounds: BTreeMap<String, BTreeMap<PeerKey, PeerState>>,
    count: usize,
}

impl PeerStates {
    /// The state of a peer, unless there are too many to have another.
    fn get(&mut self, inbound: &str, key: &PeerKey) -> Option<&mut PeerState> {
        if !self
            .inbounds
            .get(inbound)
            .is_some_and(|peers| peers.contains_key(key))
        {
            if self.count == MAX_PEER_TOTALS {
                return None;
            }
            self.count += 1;
            self.inbounds
                .entry(inbound.into())
                .or_default()
                .insert(key.clone(), PeerState::default());
        }
        self.inbounds.get_mut(inbound)?.get_mut(key)
    }

    pub fn add(&mut self, inbound: &str, key: &PeerKey, upload: u64, download: u64) {
        if (upload, download) != (0, 0)
            && let Some(state) = self.get(inbound, key)
        {
            state.upload += upload;
            state.download += download;
        }
    }

    pub fn handshake(&mut self, inbound: &str, key: &PeerKey, at: DateTime<Utc>) {
        if let Some(state) = self.get(inbound, key) {
            state.last_handshake = state.last_handshake.max(Some(at));
        }
    }

    pub fn into_totals(self) -> Vec<PeerTotals> {
        self.inbounds
            .into_iter()
            .flat_map(|(inbound, peers)| {
                peers
                    .into_iter()
                    .map(move |(public_key, state)| PeerTotals {
                        inbound: inbound.clone(),
                        public_key: public_key.to_string(),
                        upload: state.upload,
                        download: state.download,
                        last_handshake: state
                            .last_handshake
                            .map(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true)),
                    })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::flows::{FlowContext, FlowGuard, FlowInfo, FlowRegistry};
    use super::*;
    use crate::address::NetLocation;
    use serde_json::json;

    const FIRST: &str = "KSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSkpKSk=";
    const SECOND: &str = "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=";

    fn open(registry: &Arc<FlowRegistry>, generation: u64, source: &str) -> FlowGuard {
        let peers = serde_json::from_value::<Vec<_>>(json!([
            {"public_key": FIRST, "allowed_ips": ["10.0.0.2/32", "fd00::2/128"]},
            {"public_key": SECOND, "allowed_ips": ["10.0.1.0/24"]},
        ]));
        FlowContext {
            registry: registry.clone(),
            generation,
            inbound: "wg".into(),
            scope: "wireguard".into(),
            protocol: "WireGuard".into(),
            peers: Some(Arc::new(PeerTable::new(&peers.unwrap()).unwrap())),
        }
        .register(
            "tcp",
            &NetLocation::from_str("example.com:443", None)
                .unwrap()
                .into(),
            Vec::new(),
            "all",
            FlowInfo {
                source: Some(source.parse().unwrap()),
                ..Default::default()
            },
        )
    }

    fn totals(registry: &FlowRegistry) -> serde_json::Value {
        let snapshot = serde_json::to_value(registry.snapshot(0)).unwrap();
        snapshot["shoesPeerTotals"].clone()
    }

    #[test]
    fn peer_totals_keep_closed_flows_of_every_address_across_generations() {
        let registry = Arc::new(FlowRegistry::default());
        let idle = open(&registry, 1, "10.0.0.2:1000");
        assert_eq!(totals(&registry), json!([]));
        let v4 = open(&registry, 1, "10.0.0.2:1001");
        v4.entry.counters.upload(1);
        v4.entry.counters.download(20);
        let v6 = open(&registry, 1, "[fd00::2]:1002");
        v6.entry.counters.download(300);
        let other = open(&registry, 1, "10.0.1.77:1003");
        other.entry.counters.upload(5);
        // Nobody's, which counts in the scope alone.
        let stray = open(&registry, 1, "10.0.2.1:1004");
        stray.entry.counters.upload(7);
        let expected = json!([
            {"inbound": "wg", "publicKey": FIRST, "upload": 1, "download": 320},
            {"inbound": "wg", "publicKey": SECOND, "upload": 5, "download": 0},
        ]);
        assert_eq!(totals(&registry), expected);
        drop((idle, v4, other, stray));
        assert_eq!(totals(&registry), expected);
        assert_eq!(registry.snapshot(0).shoes_scope_totals[0].upload, 13);

        let reloaded = open(&registry, 2, "10.0.0.2:1005");
        reloaded.entry.counters.upload(100);
        drop((reloaded, v6));
        assert_eq!(totals(&registry)[0]["upload"], 101);
        assert_eq!(totals(&registry)[0]["download"], 320);
    }

    #[test]
    fn handshakes_do_not_go_back_in_time() {
        let registry = Arc::new(FlowRegistry::default());
        let at = |seconds| DateTime::from_timestamp(seconds, 999_000_000).unwrap();
        for seconds in [60, 120, 0] {
            registry.handshakes("wg", [(FIRST.into(), at(seconds))]);
        }
        assert_eq!(
            totals(&registry),
            json!([{
                "inbound": "wg", "publicKey": FIRST, "upload": 0, "download": 0,
                "lastHandshake": "1970-01-01T00:02:00Z",
            }])
        );
    }

    #[test]
    fn peer_totals_are_bounded() {
        let mut peers = PeerStates::default();
        for index in 0..MAX_PEER_TOTALS {
            peers.add("wg", &index.to_string().into(), 1, 0);
        }
        peers.add("wg", &"late".into(), 1, 0);
        peers.handshake("late", &"late".into(), Utc::now());
        peers.add("wg", &"0".into(), 1, 0);
        let totals = peers.into_totals();
        assert_eq!(totals.len(), MAX_PEER_TOTALS);
        assert_eq!(totals[0].upload, 2);
    }
}
