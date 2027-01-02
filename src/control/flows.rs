use crate::atomic::AtomicU64;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use parking_lot::Mutex;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use super::catalog::RuleDescription;
use super::connection_notes::{ConnectionNotes, MAX_FLOWS, Note};
use super::interrupt::Interrupt;
use crate::address::{NetLocation, ResolvedLocation};

/// Distinct chains with totals of their own. Kept across reloads, so names that
/// come and go fill the table up; further chains count in the process totals only.
const MAX_CHAIN_TOTALS: usize = 4096;

#[derive(Debug, Default)]
pub struct FlowCounters {
    upload: AtomicU64,
    download: AtomicU64,
}

impl FlowCounters {
    pub fn upload(&self, bytes: usize) {
        self.upload.fetch_add(bytes as u64, Ordering::Relaxed);
    }
    pub fn download(&self, bytes: usize) {
        self.download.fetch_add(bytes as u64, Ordering::Relaxed);
    }
    pub fn totals(&self) -> (u64, u64) {
        (
            self.upload.load(Ordering::Relaxed),
            self.download.load(Ordering::Relaxed),
        )
    }
}

#[derive(Debug, Clone)]
pub struct FlowContext {
    pub registry: Arc<FlowRegistry>,
    pub generation: u64,
    pub inbound: String,
    pub scope: String,
    pub protocol: String,
}

#[derive(Debug, Default)]
pub struct FlowInfo {
    pub source: Option<std::net::SocketAddr>,
    pub original: Option<NetLocation>,
    pub restored_host: Option<String>,
    pub sniff_host: Option<String>,
    pub sniff_protocol: Option<crate::rules::Protocol>,
    pub fake_dns: bool,
    pub notes: Option<Arc<ConnectionNotes>>,
    /// Set when a fallback group may close this connection.
    pub interrupt: Option<Arc<Interrupt>>,
}

#[derive(Debug, Default, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowMetadata {
    pub network: String,
    #[serde(rename = "type")]
    pub protocol: String,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    pub source_port: String,
    #[serde(rename = "destinationIP")]
    pub destination_ip: String,
    pub destination_port: String,
    pub host: String,
    pub sniff_host: String,
    pub sniff_protocol: String,
    pub dns_mode: String,
    pub inbound_name: String,
    pub process: String,
    pub process_path: String,
    pub remote_destination: String,
    pub shoes_original_destination: String,
}

#[derive(Debug, Default)]
pub struct FlowEntry {
    pub id: String,
    pub generation: u64,
    pub start: String,
    pub metadata: FlowMetadata,
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    pub counters: FlowCounters,
    pub cancel: CancellationToken,
    pub notes: Option<Arc<ConnectionNotes>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionSnapshot {
    pub id: String,
    pub start: String,
    pub metadata: FlowMetadata,
    pub chains: Vec<String>,
    pub provider_chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    pub upload: u64,
    pub download: u64,
    pub shoes_generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<Note>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionsSnapshot {
    #[serde(skip)]
    pub sequence: u64,
    pub upload_total: u64,
    pub download_total: u64,
    pub memory: u64,
    pub connections: Vec<ConnectionSnapshot>,
}

/// Cumulative payload bytes of the open and closed flows of one `chains` value.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct ChainTotals {
    pub chains: Vec<String>,
    pub upload: u64,
    pub download: u64,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSnapshot {
    pub upload_total: u64,
    pub download_total: u64,
    pub chains: Vec<ChainTotals>,
}

#[derive(Debug, Default)]
struct RegistryState {
    snapshot_sequence: u64,
    entries: BTreeMap<String, Arc<FlowEntry>>,
    closed_upload: u64,
    closed_download: u64,
    /// Closed bytes by chain. A flow makes its row when it opens, so the rows
    /// listed do not depend on which flows are still open.
    closed_chains: BTreeMap<Arc<[String]>, (u64, u64)>,
}

impl RegistryState {
    fn open(&mut self, entry: &Arc<FlowEntry>) {
        let chains = entry.chains.as_slice();
        if self.closed_chains.len() < MAX_CHAIN_TOTALS && !self.closed_chains.contains_key(chains) {
            self.closed_chains.insert(chains.into(), (0, 0));
        }
        self.entries.insert(entry.id.clone(), entry.clone());
    }

    fn open_totals(&self) -> Vec<(Arc<FlowEntry>, u64, u64)> {
        self.entries
            .values()
            .map(|entry| {
                let (upload, download) = entry.counters.totals();
                (entry.clone(), upload, download)
            })
            .collect()
    }
}

#[derive(Debug, Default)]
pub struct FlowRegistry {
    state: Mutex<RegistryState>,
    notes_slots: Option<Arc<tokio::sync::Semaphore>>,
}

#[derive(Debug)]
pub struct FlowGuard {
    registry: Arc<FlowRegistry>,
    pub entry: Arc<FlowEntry>,
    /// Keeps the fallback groups watching for as long as the connection lives.
    _interrupt: Option<Arc<Interrupt>>,
}

impl FlowGuard {
    /// A connection that no list reports but a fallback group may close.
    pub(crate) fn unlisted(interrupt: Arc<Interrupt>) -> Self {
        Self {
            registry: Arc::default(),
            entry: Arc::new(FlowEntry {
                cancel: interrupt.token.clone(),
                ..Default::default()
            }),
            _interrupt: Some(interrupt),
        }
    }
}

impl FlowContext {
    #[cfg(test)]
    pub fn register(
        &self,
        network: &str,
        target: &ResolvedLocation,
        chains: Vec<String>,
        rule_payload: &str,
        info: FlowInfo,
    ) -> FlowGuard {
        let rule = RuleDescription {
            label: rule_payload.into(),
            payload: rule_payload.into(),
            proxy: "DIRECT".into(),
            context: None,
        };
        self.register_rule(network, target, chains, &rule, info)
    }

    pub(crate) fn register_rule(
        &self,
        network: &str,
        target: &ResolvedLocation,
        chains: Vec<String>,
        rule: &RuleDescription,
        info: FlowInfo,
    ) -> FlowGuard {
        let destination: &NetLocation = target.location();
        let hostname = destination.address().hostname();
        let entry = Arc::new(FlowEntry {
            id: crate::uuid_util::generate_uuid(),
            generation: self.generation,
            start: chrono::Utc::now().to_rfc3339(),
            metadata: FlowMetadata {
                network: network.into(),
                source_ip: info
                    .source
                    .map(|addr| addr.ip().to_string())
                    .unwrap_or_default(),
                source_port: info
                    .source
                    .map(|addr| addr.port().to_string())
                    .unwrap_or_default(),
                protocol: self.protocol.clone(),
                destination_ip: target
                    .resolved_addr()
                    .map(|addr| addr.ip().to_string())
                    .unwrap_or_else(|| {
                        if hostname.is_none() {
                            destination.address().to_string()
                        } else {
                            String::new()
                        }
                    }),
                destination_port: destination.port().to_string(),
                // Clash clients name a connection by `host`; many never read `sniffHost`.
                host: info
                    .restored_host
                    .or_else(|| hostname.map(str::to_owned))
                    .or_else(|| info.sniff_host.clone())
                    .unwrap_or_default(),
                sniff_host: info.sniff_host.unwrap_or_default(),
                sniff_protocol: info.sniff_protocol.map_or("", |p| p.as_str()).into(),
                remote_destination: destination.to_string(),
                shoes_original_destination: info
                    .original
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
                inbound_name: self.inbound.clone(),
                dns_mode: if info.fake_dns { "fake-ip" } else { "normal" }.into(),
                ..Default::default()
            },
            chains: if chains.is_empty() {
                vec!["DIRECT".into()]
            } else {
                chains
            },
            rule: rule.label.clone(),
            rule_payload: format!("{} ({}): {}", self.inbound, self.scope, rule.payload),
            counters: FlowCounters::default(),
            cancel: info
                .interrupt
                .as_ref()
                .map_or_else(CancellationToken::new, |interrupt| interrupt.token.clone()),
            notes: info.notes,
        });
        self.registry.state.lock().open(&entry);
        FlowGuard {
            registry: self.registry.clone(),
            entry,
            _interrupt: info.interrupt,
        }
    }
}

impl FlowRegistry {
    pub fn new(connection_notes: bool) -> Self {
        Self {
            notes_slots: connection_notes.then(|| Arc::new(tokio::sync::Semaphore::new(MAX_FLOWS))),
            ..Default::default()
        }
    }

    pub fn notes_enabled(&self) -> bool {
        self.notes_slots.is_some()
    }

    pub fn start_notes(&self) -> Option<Arc<ConnectionNotes>> {
        let permit = self
            .notes_slots
            .as_ref()?
            .clone()
            .try_acquire_owned()
            .ok()?;
        Some(Arc::new(ConnectionNotes::new(permit)))
    }

    pub fn cancel(&self, id: &str) {
        let entry = self.state.lock().entries.get(id).cloned();
        if let Some(entry) = entry {
            entry.cancel.cancel();
        }
    }

    pub fn cancel_all(&self) {
        let entries: Vec<_> = self.state.lock().entries.values().cloned().collect();
        for entry in entries {
            entry.cancel.cancel();
        }
    }

    pub fn snapshot(&self, memory: u64) -> ConnectionsSnapshot {
        let (sequence, entries, mut upload_total, mut download_total) = {
            let mut state = self.state.lock();
            state.snapshot_sequence += 1;
            (
                state.snapshot_sequence,
                state.open_totals(),
                state.closed_upload,
                state.closed_download,
            )
        };
        let connections = entries
            .into_iter()
            .map(|(entry, upload, download)| {
                upload_total += upload;
                download_total += download;
                ConnectionSnapshot {
                    id: entry.id.clone(),
                    start: entry.start.clone(),
                    metadata: entry.metadata.clone(),
                    chains: entry.chains.clone(),
                    provider_chains: Vec::new(),
                    rule: entry.rule.clone(),
                    rule_payload: entry.rule_payload.clone(),
                    upload,
                    download,
                    shoes_generation: entry.generation,
                    notes: entry.notes.as_ref().map(|notes| notes.snapshot()),
                }
            })
            .collect();
        ConnectionsSnapshot {
            sequence,
            upload_total,
            download_total,
            memory,
            connections,
        }
    }

    /// Totals without a description of each connection: cheap enough to poll.
    pub fn traffic_snapshot(&self) -> TrafficSnapshot {
        let (entries, mut upload_total, mut download_total, mut chains) = {
            let state = self.state.lock();
            (
                state.open_totals(),
                state.closed_upload,
                state.closed_download,
                state.closed_chains.clone(),
            )
        };
        for (entry, upload, download) in entries {
            upload_total += upload;
            download_total += download;
            if let Some(totals) = chains.get_mut(entry.chains.as_slice()) {
                totals.0 += upload;
                totals.1 += download;
            }
        }
        TrafficSnapshot {
            upload_total,
            download_total,
            chains: chains
                .into_iter()
                .map(|(chains, (upload, download))| ChainTotals {
                    chains: chains.to_vec(),
                    upload,
                    download,
                })
                .collect(),
        }
    }
}

impl Drop for FlowGuard {
    fn drop(&mut self) {
        let mut state = self.registry.state.lock();
        if state.entries.remove(&self.entry.id).is_some() {
            let (upload, download) = self.entry.counters.totals();
            state.closed_upload += upload;
            state.closed_download += download;
            if let Some(totals) = state.closed_chains.get_mut(self.entry.chains.as_slice()) {
                totals.0 += upload;
                totals.1 += download;
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn test_guard() -> FlowGuard {
    FlowContext {
        registry: Arc::new(FlowRegistry::default()),
        generation: 1,
        inbound: "test".into(),
        scope: "root".into(),
        protocol: "Socks5".into(),
    }
    .register(
        "tcp",
        &NetLocation::from_str("test.example:443", None)
            .unwrap()
            .into(),
        vec!["DIRECT".into()],
        "all",
        FlowInfo::default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_notes_are_optional_and_disappear_with_active_connections() {
        use super::super::connection_notes::Phase;
        for enabled in [false, true] {
            let registry = Arc::new(FlowRegistry::new(enabled));
            let context = FlowContext {
                registry: registry.clone(),
                generation: 7,
                inbound: "test".into(),
                scope: "root".into(),
                protocol: "Socks5".into(),
            };
            let notes = registry.start_notes();
            let weak = notes.as_ref().map(Arc::downgrade);
            if let Some(notes) = &notes {
                notes.event(Phase::Routing, format_args!("fixture rule"));
            }
            assert!(registry.snapshot(0).connections.is_empty());
            let guard = context.register(
                "tcp",
                &NetLocation::from_str("fixture.test:443", None)
                    .unwrap()
                    .into(),
                vec!["DIRECT".into()],
                "all",
                FlowInfo {
                    notes,
                    ..Default::default()
                },
            );
            guard.entry.counters.upload(13);
            guard.entry.counters.download(27);
            let snapshot = serde_json::to_value(registry.snapshot(0)).unwrap();
            let connection = &snapshot["connections"][0];
            assert_eq!(connection["id"], guard.entry.id);
            assert_eq!(connection["shoesGeneration"], 7);
            assert_eq!(connection["chains"], serde_json::json!(["DIRECT"]));
            assert_eq!(connection.get("notes").is_some(), enabled);
            if enabled {
                assert_eq!(connection["notes"][0]["text"], "fixture rule");
                assert!(connection["notes"][0]["elapsedUs"].is_u64());
            }
            registry.cancel(&guard.entry.id);
            assert!(guard.entry.cancel.is_cancelled());
            drop(guard);
            assert!(weak.is_none_or(|notes| notes.upgrade().is_none()));
            let snapshot = registry.snapshot(0);
            assert!(snapshot.connections.is_empty());
            assert_eq!((snapshot.upload_total, snapshot.download_total), (13, 27));
        }
    }

    #[test]
    fn connection_notes_allow_concurrent_snapshots_and_close() {
        use super::super::connection_notes::Phase;
        let registry = Arc::new(FlowRegistry::new(true));
        let context = FlowContext {
            registry: registry.clone(),
            generation: 1,
            inbound: "test".into(),
            scope: "root".into(),
            protocol: "fixture".into(),
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..1000 {
                    registry.snapshot(0);
                }
            });
            for _ in 0..1000 {
                let notes = registry.start_notes().unwrap();
                let guard = context.register(
                    "tcp",
                    &NetLocation::from_str("fixture.test:443", None)
                        .unwrap()
                        .into(),
                    vec![],
                    "all",
                    FlowInfo {
                        notes: Some(notes.clone()),
                        ..Default::default()
                    },
                );
                notes.event(Phase::Setup, format_args!("outbound ready"));
                drop(guard);
            }
        });
        assert!(registry.snapshot(0).connections.is_empty());
    }
    #[test]
    fn sniffed_udp_protocol_is_separate_from_inbound_proxy_type() {
        let context = FlowContext {
            registry: Arc::new(FlowRegistry::default()),
            generation: 1,
            inbound: "local".into(),
            scope: "default".into(),
            protocol: "Socks5".into(),
        };
        for protocol in [
            None,
            Some(crate::rules::Protocol::Stun),
            Some(crate::rules::Protocol::Dtls),
        ] {
            let guard = context.register(
                "udp",
                &NetLocation::from_str("192.0.2.1:443", None).unwrap().into(),
                vec!["DIRECT".into()],
                "calls",
                FlowInfo {
                    sniff_protocol: protocol,
                    ..Default::default()
                },
            );
            let metadata = serde_json::to_value(&guard.entry.metadata).unwrap();
            assert_eq!(metadata["network"], "udp");
            assert_eq!(metadata["type"], "Socks5");
            assert_eq!(
                metadata["sniffProtocol"],
                protocol.map_or("", |p| p.as_str())
            );
        }
    }

    #[test]
    fn metadata_keeps_wire_restored_sniffed_and_effective_targets_separate() {
        let context = FlowContext {
            registry: Arc::new(FlowRegistry::default()),
            generation: 1,
            inbound: "local".into(),
            scope: "tls/default".into(),
            protocol: "Socks5".into(),
        };
        let guard = context.register(
            "tcp",
            &NetLocation::from_str("override.example:8443", None)
                .unwrap()
                .into(),
            vec!["exit".into(), "outbound".into()],
            "match all",
            FlowInfo {
                source: Some("192.0.2.1:1234".parse().unwrap()),
                original: Some(NetLocation::from_str("198.18.0.1:443", None).unwrap()),
                restored_host: Some("restored.example".into()),
                sniff_host: Some("sniffed.example".into()),
                fake_dns: true,
                ..Default::default()
            },
        );
        let metadata = &guard.entry.metadata;
        assert_eq!(metadata.source_ip, "192.0.2.1");
        assert_eq!(metadata.source_port, "1234");
        assert_eq!(metadata.shoes_original_destination, "198.18.0.1:443");
        assert_eq!(metadata.host, "restored.example");
        assert_eq!(metadata.sniff_host, "sniffed.example");
        assert_eq!(metadata.remote_destination, "override.example:8443");
        assert_eq!(metadata.dns_mode, "fake-ip");
    }
    #[test]
    fn sniffed_names_fill_host_only_without_a_requested_name() {
        let context = FlowContext {
            registry: Arc::new(FlowRegistry::default()),
            generation: 1,
            inbound: "tun".into(),
            scope: "root".into(),
            protocol: "Tun".into(),
        };
        for (target, sniffed, host, destination_ip) in [
            (
                "192.0.2.1:443",
                Some("sniffed.example"),
                "sniffed.example",
                "192.0.2.1",
            ),
            ("192.0.2.1:443", None, "", "192.0.2.1"),
            (
                "requested.example:443",
                Some("sniffed.example"),
                "requested.example",
                "",
            ),
        ] {
            let guard = context.register(
                "tcp",
                &NetLocation::from_str(target, None).unwrap().into(),
                vec!["DIRECT".into()],
                "all",
                FlowInfo {
                    sniff_host: sniffed.map(Into::into),
                    ..Default::default()
                },
            );
            let metadata = &guard.entry.metadata;
            assert_eq!(metadata.host, host);
            assert_eq!(metadata.sniff_host, sniffed.unwrap_or_default());
            assert_eq!(metadata.destination_ip, destination_ip);
            assert_eq!(metadata.remote_destination, target);
        }
    }

    #[test]
    fn close_transfers_totals_and_cancel_all_does_not_block_new_flows() {
        let guard = test_guard();
        let registry = guard.registry.clone();
        guard.entry.counters.upload(13);
        guard.entry.counters.download(27);
        registry.cancel_all();
        assert!(guard.entry.cancel.is_cancelled());
        let snapshot = registry.snapshot(0);
        assert_eq!((snapshot.upload_total, snapshot.download_total), (13, 27));
        assert_eq!(snapshot.connections.len(), 1);
        drop(guard);
        let snapshot = registry.snapshot(0);
        assert_eq!((snapshot.upload_total, snapshot.download_total), (13, 27));
        assert!(snapshot.connections.is_empty());
        let context = FlowContext {
            registry,
            generation: 2,
            inbound: "new".into(),
            scope: "root".into(),
            protocol: "Socks5".into(),
        };
        let new = context.register(
            "udp",
            &NetLocation::from_str("test.example:443", None)
                .unwrap()
                .into(),
            Vec::new(),
            "all",
            FlowInfo::default(),
        );
        assert!(!new.entry.cancel.is_cancelled());
    }

    fn flow(registry: &Arc<FlowRegistry>, generation: u64, chains: &[&str]) -> FlowGuard {
        FlowContext {
            registry: registry.clone(),
            generation,
            inbound: "test".into(),
            scope: "root".into(),
            protocol: "Socks5".into(),
        }
        .register(
            "tcp",
            &NetLocation::from_str("test.example:443", None)
                .unwrap()
                .into(),
            chains.iter().map(|name| name.to_string()).collect(),
            "all",
            FlowInfo::default(),
        )
    }

    fn rows(snapshot: TrafficSnapshot) -> Vec<(String, u64, u64)> {
        snapshot
            .chains
            .into_iter()
            .map(|row| (row.chains.join(" "), row.upload, row.download))
            .collect()
    }

    #[test]
    fn chain_totals_keep_closed_flows_and_continue_across_generations() {
        let registry = Arc::new(FlowRegistry::default());
        let closed = flow(&registry, 1, &["east", "outbound"]);
        closed.entry.counters.upload(13);
        closed.entry.counters.download(27);
        drop(closed);
        // The same exit without the group is another row.
        let bare = flow(&registry, 1, &["east"]);
        bare.entry.counters.upload(5);
        let open = flow(&registry, 2, &["east", "outbound"]);
        open.entry.counters.download(100);
        let expected = vec![("east".into(), 5, 0), ("east outbound".into(), 13, 127)];
        let snapshot = registry.traffic_snapshot();
        assert_eq!((snapshot.upload_total, snapshot.download_total), (18, 127));
        assert_eq!(rows(snapshot), expected);
        // Closing moves bytes, it neither loses nor repeats them.
        drop((bare, open));
        assert_eq!(rows(registry.traffic_snapshot()), expected);
        assert!(registry.snapshot(0).connections.is_empty());
    }

    #[test]
    fn chains_beyond_the_limit_count_in_the_process_totals_only() {
        let registry = Arc::new(FlowRegistry::default());
        for index in 0..MAX_CHAIN_TOTALS {
            drop(flow(&registry, 1, &[&format!("exit-{index}")]));
        }
        let late = flow(&registry, 1, &["late"]);
        late.entry.counters.upload(7);
        let known = flow(&registry, 1, &["exit-0"]);
        known.entry.counters.upload(3);
        let check = || {
            let snapshot = registry.traffic_snapshot();
            assert_eq!(snapshot.upload_total, 10);
            assert_eq!(snapshot.chains.len(), MAX_CHAIN_TOTALS);
            let listed: u64 = snapshot.chains.iter().map(|row| row.upload).sum();
            assert_eq!(listed, 3);
        };
        check();
        drop((late, known));
        check();
    }
}
