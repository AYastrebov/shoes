//! TUN UDP Session Manager.
//!
//! Provides session-based UDP handling for TUN devices. Each destination
//! connection runs in its own task, blocking on reads and processing writes
//! via channel. This eliminates the busy-polling loop that previously caused
//! CPU runaway under high-churn UDP workloads.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures::StreamExt;
use log::debug;
use lru::LruCache;
use tokio::io::ReadBuf;
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinError, JoinSet};
use tokio::time::Instant;

use crate::address::{Address, NetLocation};
use crate::async_stream::AsyncMessageStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::config::tun::TunResourceLimits;
use crate::resolver::Resolver;
use crate::resources::{Budget, BudgetPermit};

use super::live::Routes;
use super::packet::PacketBuffer;
use super::udp_flows::{Flow, FlowTable};
use super::udp_handler::{UdpMessage, UdpReader, UdpWriter};

/// Holds an upload burst while the next task is waiting to be scheduled.
const CHANNEL_SIZE: usize = 128;

/// Response channel buffer size. Bounds memory growth when destination
/// tasks produce responses faster than the manager can write to TUN.
const RESPONSE_CHANNEL_SIZE: usize = 32;

/// Maximum time to wait for a single write to complete before treating
/// the connection as dead. Bounds orphan lifetime if the underlying
/// stream stalls (e.g. unresponsive remote, full TCP send buffer).
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Convert a SocketAddr to a NetLocation.
fn socket_addr_to_net_location(addr: SocketAddr) -> NetLocation {
    let address = match addr.ip() {
        std::net::IpAddr::V4(v4) => Address::Ipv4(v4),
        std::net::IpAddr::V6(v6) => Address::Ipv6(v6),
    };
    NetLocation::new(address, addr.port())
}

/// TUN UDP Manager - handles all UDP traffic through the TUN.
///
/// Sessions are keyed by the local (app) address, ensuring each app's
/// traffic is handled independently and responses are routed correctly.
pub struct TunUdpManager {
    reader: UdpReader,
    writer: UdpWriter,
    sessions: LruCache<SocketAddr, Session>,
    /// The tasks of `sessions`. Each ends with its last flow and returns its key.
    session_tasks: JoinSet<SocketAddr>,
    routes: watch::Receiver<Routes>,
    /// Receives responses from destination tasks (across all sessions)
    response_rx: mpsc::Receiver<UdpMessage>,
    /// Cloned into each session, then into each destination task
    response_tx: mpsc::Sender<UdpMessage>,
    flows: Arc<FlowTable>,
    destinations_per_session: Option<usize>,
    queued_bytes: Arc<Budget>,
    compact_payloads: bool,
    /// Per-destination idle timeout, self-enforced by destination tasks.
    idle_timeout: Duration,
}

struct QueuedPacket {
    payload: PacketBuffer,
    _permit: BudgetPermit,
}

impl QueuedPacket {
    fn reserve(payload: PacketBuffer, budget: &Arc<Budget>, compact: bool) -> Option<Self> {
        let permit = budget.acquire(payload.len().max(1))?;
        Some(Self {
            payload: payload.into_payload(compact),
            _permit: permit,
        })
    }
}

/// A UDP session for a single local (app) address.
struct Session {
    /// Channel to send outgoing packets to the session task
    tx: mpsc::Sender<(SocketAddr, QueuedPacket)>,
    /// Aborted on drop to terminate the session task immediately
    handle: AbortHandle,
}

impl Session {
    fn is_alive(&self) -> bool {
        !self.handle.is_finished()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl TunUdpManager {
    pub(crate) fn destination_counter(&self) -> Arc<Budget> {
        self.flows.slots().clone()
    }

    /// Create a new TUN UDP manager.
    pub fn new(
        reader: UdpReader,
        writer: UdpWriter,
        proxy_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        limits: TunResourceLimits,
    ) -> Self {
        let routes = Routes {
            proxy_selector,
            resolver,
        };
        Self::with_routes(reader, writer, routes.fixed(), limits)
    }

    /// Like [`Self::new`], with routes a reload can replace.
    pub(crate) fn with_routes(
        reader: UdpReader,
        writer: UdpWriter,
        routes: watch::Receiver<Routes>,
        limits: TunResourceLimits,
    ) -> Self {
        let (response_tx, response_rx) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
        let mut sessions = LruCache::unbounded();
        if let Some(limit) = limits.max_udp_sessions {
            sessions.resize(NonZeroUsize::new(limit).unwrap());
        }

        Self {
            reader,
            writer,
            sessions,
            session_tasks: JoinSet::new(),
            routes,
            response_rx,
            response_tx,
            flows: Arc::new(FlowTable::new(Arc::new(Budget::new(
                limits.max_udp_destinations,
            )))),
            destinations_per_session: limits.max_udp_destinations_per_session,
            queued_bytes: Arc::new(Budget::new(limits.max_udp_queued_bytes)),
            compact_payloads: limits.max_udp_queued_bytes.is_some(),
            idle_timeout: Duration::from_secs(crate::config::tun::default_udp_idle_timeout_secs()),
        }
    }

    pub(crate) fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }

    /// Run the UDP manager until shutdown.
    pub async fn run(mut self) -> io::Result<()> {
        debug!("[TunUdpManager] Starting");

        loop {
            tokio::select! {
                // Handle responses from destination tasks (write to TUN)
                Some((payload, src_addr, dst_addr)) = self.response_rx.recv() => {
                    self.sessions.promote(&dst_addr);
                    debug!(
                        "[TunUdpManager] Response: {} -> {} ({} bytes)",
                        src_addr, dst_addr, payload.len()
                    );

                    if let Err(e) = self.writer.send((payload, src_addr, dst_addr)).await {
                        if e.kind() == io::ErrorKind::BrokenPipe {
                            return Err(e);
                        }
                        debug!("[TunUdpManager] Failed to write response to TUN: {}", e);
                    }
                }

                // Handle packets from TUN (route to sessions)
                packet = self.reader.next() => {
                    match packet {
                        Some((payload, local_addr, remote_addr)) => {
                            debug!(
                                "[TunUdpManager] Packet: {} -> {} ({} bytes)",
                                local_addr, remote_addr, payload.len()
                            );

                            self.handle_packet(local_addr, remote_addr, payload);
                        }
                        None => {
                            debug!("[TunUdpManager] TUN reader closed");
                            break;
                        }
                    }
                }

                Some(ended) = self.session_tasks.join_next() => self.session_ended(ended),
            }
        }

        debug!("[TunUdpManager] Stopping");
        Ok(())
    }

    /// Handle an incoming UDP packet from the TUN.
    ///
    /// Uses try_send to avoid blocking the manager event loop on a single
    /// overloaded session (prevents head-of-line blocking at the manager level).
    fn handle_packet(
        &mut self,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        payload: PacketBuffer,
    ) {
        let Some(packet) =
            QueuedPacket::reserve(payload, &self.queued_bytes, self.compact_payloads)
        else {
            debug!("[TunUdpManager] UDP queued byte budget exhausted, dropping packet");
            return;
        };
        if let Some(session) = self.sessions.get_mut(&local_addr) {
            if !session.is_alive() {
                debug!(
                    "[TunUdpManager] Session for {} died, recreating",
                    local_addr
                );
                self.sessions.pop(&local_addr);
                self.create_session(local_addr);
            }
        } else {
            self.create_session(local_addr);
        }

        let session = self.sessions.get_mut(&local_addr).unwrap();
        match session.tx.try_send((remote_addr, packet)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                debug!(
                    "[TunUdpManager] Session queue full for {}, dropping packet",
                    local_addr
                );
            }
            Err(mpsc::error::TrySendError::Closed(pkt)) => {
                debug!(
                    "[TunUdpManager] Session for {} closed, recreating",
                    local_addr
                );
                self.sessions.pop(&local_addr);
                self.create_session(local_addr);
                // Retry once on the fresh session
                if let Some(session) = self.sessions.get_mut(&local_addr) {
                    let _ = session.tx.try_send(pkt);
                }
            }
        }
    }

    /// Create a new session for a local address.
    fn create_session(&mut self, peer_addr: SocketAddr) {
        debug!("[TunUdpManager] Creating session for {}", peer_addr);

        let (tx, rx) = mpsc::channel(CHANNEL_SIZE);

        let handle = crate::network_tasks::spawn_in(
            &mut self.session_tasks,
            session_task(
                peer_addr,
                rx,
                self.response_tx.clone(),
                self.routes.clone(),
                self.flows.clone(),
                self.destinations_per_session,
                self.idle_timeout,
            ),
        );

        self.sessions.push(peer_addr, Session { tx, handle });
    }

    fn session_ended(&mut self, ended: Result<SocketAddr, JoinError>) {
        // A task that panicked returns no key.
        let ended = ended.ok().or_else(|| {
            let mut sessions = self.sessions.iter();
            sessions.find_map(|(addr, session)| (!session.is_alive()).then_some(*addr))
        });
        // The key may already belong to a new session.
        if let Some(addr) = ended
            && self
                .sessions
                .peek(&addr)
                .is_some_and(|session| !session.is_alive())
        {
            self.sessions.pop(&addr);
        }
    }
}

/// Per-destination state tracked by the session task.
///
/// Aborts the destination task on drop, ensuring child tasks are cleaned
/// up in all exit paths: graceful shutdown, LRU eviction, abort cancellation.
struct DestinationEntry {
    /// Sends write requests to the destination task
    write_tx: mpsc::Sender<QueuedPacket>,
    /// Aborted on drop to terminate the destination task immediately
    handle: AbortHandle,
    /// Queries answered here, not a flow: they move to new routes at once.
    local_dns: bool,
}

impl Drop for DestinationEntry {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Session task - handles UDP traffic for one local (app) address.
///
/// Routes outbound packets to per-destination tasks and lets those tasks
/// forward responses directly to the TUN manager. The select loop is fully
/// event-driven with no polling. Ends with its last flow and returns its key,
/// so that a client that uses a new port for every datagram leaves nothing behind.
#[allow(clippy::too_many_arguments)]
async fn session_task(
    peer_addr: SocketAddr,
    mut rx: mpsc::Receiver<(SocketAddr, QueuedPacket)>,
    response_tx: mpsc::Sender<UdpMessage>,
    mut routes: watch::Receiver<Routes>,
    flows: Arc<FlowTable>,
    destinations_per_session: Option<usize>,
    idle_timeout: Duration,
) -> SocketAddr {
    debug!("[TunUdpSession {}] Starting", peer_addr);

    let mut destinations: HashMap<NetLocation, DestinationEntry> = HashMap::new();
    // Flows whose route waits for the rest of a QUIC ClientHello.
    let mut probing: HashMap<NetLocation, Probing> = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut started = false;

    loop {
        if started && destinations.is_empty() && probing.is_empty() && rx.is_empty() {
            break;
        }
        let probe_deadline = probing.values().map(|pending| pending.deadline).min();
        tokio::select! {
            packet = rx.recv() => {
                let Some((dest_addr, packet)) = packet else {
                    debug!("[TunUdpSession {}] Channel closed", peer_addr);
                    break;
                };

                started = true;
                let dest = socket_addr_to_net_location(dest_addr);

                // A client can send every query from one port, so its DNS
                // flow might never go idle and would keep the old answers.
                if routes.has_changed().unwrap_or(false) {
                    routes.mark_unchanged();
                    destinations.retain(|_, entry| !entry.local_dns);
                }

                if let Some(pending) = probing.get_mut(&dest) {
                    pending.probe.feed(&packet.payload);
                    pending.packets.push(packet);
                    if !pending.probe.needs_more(&pending.routes.proxy_selector) {
                        let pending = probing.remove(&dest).unwrap();
                        let opened = open_destination(
                            peer_addr, &dest, pending, &mut tasks, &flows, &response_tx,
                            idle_timeout,
                        )
                        .await;
                        if let Some(entry) = opened {
                            destinations.insert(dest, entry);
                        }
                    }
                    continue;
                }

                // Remove dead destination entry so we recreate below
                if let Some(entry) = destinations.get(&dest)
                    && entry.handle.is_finished()
                {
                    debug!(
                        "[TunUdpSession {}] Destination task for {} died, recreating",
                        peer_addr, dest
                    );
                    destinations.remove(&dest);
                }

                if !destinations.contains_key(&dest) {
                    if crate::loop_guard::returned_udp(peer_addr, dest_addr) {
                        continue;
                    }
                    if destinations_per_session
                        .is_some_and(|limit| destinations.len() + probing.len() >= limit)
                    {
                        continue;
                    }
                    let Some(permit) = flows.admit().await else {
                        continue;
                    };
                    let routes = routes.borrow().clone();
                    let probe = match crate::routing::ingress::PacketProbe::new(
                        &routes.proxy_selector, dest.clone(), &packet.payload,
                    ) {
                        Ok(probe) => probe,
                        Err(e) => {
                            debug!(
                                "[TunUdpSession {}] Cannot prepare {}: {}",
                                peer_addr, dest, e
                            );
                            continue;
                        }
                    };
                    let waits = probe.needs_more(&routes.proxy_selector);
                    let pending = Probing {
                        probe,
                        routes,
                        packets: vec![packet],
                        deadline: Instant::now() + crate::sniff::SNIFF_TIMEOUT,
                        permit,
                    };
                    if waits {
                        probing.insert(dest, pending);
                        continue;
                    }
                    let opened = open_destination(
                        peer_addr, &dest, pending, &mut tasks, &flows, &response_tx,
                        idle_timeout,
                    )
                    .await;
                    if let Some(entry) = opened {
                        destinations.insert(dest, entry);
                    }
                    continue;
                }

                // Forward payload to destination task. Uses try_send to avoid
                // blocking the session loop on a single slow destination.
                let entry = destinations.get(&dest).unwrap();
                match entry.write_tx.try_send(packet) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        debug!(
                            "[TunUdpSession {}] Destination queue full for {}, dropping packet",
                            peer_addr, dest
                        );
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        debug!(
                            "[TunUdpSession {}] Destination task for {} died on send",
                            peer_addr, dest
                        );
                        destinations.remove(&dest);
                    }
                }
            }

            // Route flows whose ClientHello did not complete in time.
            _ = tokio::time::sleep_until(probe_deadline.unwrap_or_else(Instant::now)),
                if probe_deadline.is_some() =>
            {
                let now = Instant::now();
                let expired: Vec<NetLocation> = probing
                    .iter()
                    .filter(|(_, pending)| pending.deadline <= now)
                    .map(|(dest, _)| dest.clone())
                    .collect();
                for dest in expired {
                    let pending = probing.remove(&dest).unwrap();
                    let opened = open_destination(
                        peer_addr, &dest, pending, &mut tasks, &flows, &response_tx,
                        idle_timeout,
                    )
                    .await;
                    if let Some(entry) = opened {
                        destinations.insert(dest, entry);
                    }
                }
            }

            // Remove an entry whose task has exited (timeout, error, etc.)
            Some(ended) = tasks.join_next() => {
                // A task that panicked returns no key.
                let ended = ended.ok().or_else(|| {
                    let mut entries = destinations.iter();
                    entries.find_map(|(dest, entry)| entry.handle.is_finished().then(|| dest.clone()))
                });
                // The key may already belong to a new flow.
                if let Some(dest) = ended
                    && destinations.get(&dest).is_some_and(|entry| entry.handle.is_finished())
                {
                    destinations.remove(&dest);
                }
            }
        }
    }

    // `destinations` is dropped here, aborting all destination tasks via
    // DestinationEntry::Drop. This also fires when the session is
    // abort-cancelled, since tokio drops task locals on cancellation.
    debug!("[TunUdpSession {}] Stopping", peer_addr);
    peer_addr
}

/// A new flow and the datagrams held while its route is decided.
struct Probing {
    probe: crate::routing::ingress::PacketProbe,
    routes: Routes,
    packets: Vec<QueuedPacket>,
    deadline: Instant,
    permit: BudgetPermit,
}

/// Routes a new flow, starts its destination task and hands over the held datagrams.
async fn open_destination(
    peer_addr: SocketAddr,
    dest: &NetLocation,
    pending: Probing,
    tasks: &mut JoinSet<NetLocation>,
    flows: &Arc<FlowTable>,
    response_tx: &mpsc::Sender<UdpMessage>,
    idle_timeout: Duration,
) -> Option<DestinationEntry> {
    let Probing {
        probe,
        routes,
        packets,
        permit,
        ..
    } = pending;
    let local_dns = probe.is_local_dns();
    let setup = tokio::time::timeout(
        WRITE_TIMEOUT,
        probe.connect(&routes.proxy_selector, &routes.resolver, Some(peer_addr)),
    )
    .await
    .unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TUN UDP setup timed out",
        ))
    });
    let stream = match setup {
        Ok(stream) => stream,
        Err(e) => {
            debug!(
                "[TunUdpSession {}] Failed to connect to {}: {}",
                peer_addr, dest, e
            );
            return None;
        }
    };
    let source_addr = dest.to_socket_addr_nonblocking()?;

    let (write_tx, write_rx) = mpsc::channel(CHANNEL_SIZE);
    let (flow, closed) = flows.open(permit);
    let task = destination_task(
        peer_addr,
        source_addr,
        stream,
        write_rx,
        response_tx.clone(),
        flow,
        idle_timeout,
    );
    let key = dest.clone();
    let handle = crate::network_tasks::spawn_in(tasks, async move {
        tokio::select! {
            _ = task => {}
            _ = closed => debug!(
                "[TunUdpSession {}] Closed {} for a new destination",
                peer_addr, source_addr
            ),
        }
        key
    });

    debug!(
        "[TunUdpSession {}] Created destination task for {}",
        peer_addr, dest
    );
    // The fresh queue holds more than a probe retains.
    for packet in packets {
        let _ = write_tx.try_send(packet);
    }
    Some(DestinationEntry {
        write_tx,
        handle,
        local_dns,
    })
}

thread_local! {
    /// The largest datagram, for the one read a thread polls at a time. A buffer
    /// in every flow would hold 64 KiB for each address a client ever tried.
    static READ_BUFFER: RefCell<Box<[u8]>> = RefCell::new(vec![0; 65535].into());
}

fn poll_read_datagram(
    stream: Pin<&mut dyn AsyncMessageStream>,
    cx: &mut Context<'_>,
) -> Poll<io::Result<PacketBuffer>> {
    READ_BUFFER.with_borrow_mut(|buffer| {
        let mut buf = ReadBuf::new(buffer);
        stream
            .poll_read_message(cx, &mut buf)
            .map_ok(|()| PacketBuffer::copy_from_slice(buf.filled()))
    })
}

/// Per-destination task. Owns the proxy stream exclusively, handling both
/// reads (blocking) and writes (via channel). Self-terminates after
/// `idle_timeout` of inactivity. Sends responses directly to the
/// TUN manager, bypassing the session task.
async fn destination_task(
    peer_addr: SocketAddr,
    source_addr: SocketAddr,
    mut stream: Box<dyn AsyncMessageStream>,
    mut write_rx: mpsc::Receiver<QueuedPacket>,
    response_tx: mpsc::Sender<UdpMessage>,
    mut flow: Flow,
    idle_timeout: Duration,
) {
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);
    let write_timeout = tokio::time::sleep(WRITE_TIMEOUT);
    tokio::pin!(write_timeout);
    let mut pending: Option<QueuedPacket> = None;
    let mut flushing = false;

    loop {
        // All branches return an Action value, deferring stream access
        // to after the select block where all future borrows are released.
        enum Action {
            Read(io::Result<PacketBuffer>),
            Write(Option<QueuedPacket>),
            Written(io::Result<()>),
            Timeout,
        }

        let io = std::future::poll_fn(|cx| {
            // Local DNS writes can depend on the read side finishing an exchange.
            if let Some(packet) = &pending {
                if !flushing {
                    match Pin::new(&mut *stream).poll_write_message(cx, &packet.payload) {
                        Poll::Ready(Ok(())) => flushing = true,
                        Poll::Ready(Err(error)) => return Poll::Ready(Action::Written(Err(error))),
                        Poll::Pending => (),
                    }
                }
                if flushing
                    && let Poll::Ready(result) = Pin::new(&mut *stream).poll_flush_message(cx)
                {
                    return Poll::Ready(Action::Written(result));
                }
            }
            poll_read_datagram(Pin::new(&mut *stream), cx).map(Action::Read)
        });
        let action = tokio::select! {
            action = io => action,
            msg = write_rx.recv(), if pending.is_none() => Action::Write(msg),
            _ = &mut write_timeout, if pending.is_some() => Action::Timeout,
            _ = &mut sleep => Action::Timeout,
        };

        match action {
            Action::Read(Ok(payload)) => {
                let len = payload.len();
                if len == 0 && stream.read_message_eof_on_empty() {
                    break;
                }
                sleep.as_mut().reset(Instant::now() + idle_timeout);
                flow.received();

                debug!(
                    "[TunUdpSession {}] Response from {}: {} bytes",
                    peer_addr, source_addr, len
                );

                // Buffered proxy frames can fill the queue before its consumer runs.
                // At most the current read waits for capacity.
                let Ok(Ok(permit)) =
                    tokio::time::timeout(WRITE_TIMEOUT, response_tx.reserve()).await
                else {
                    break;
                };
                permit.send((payload, source_addr, peer_addr));
            }
            Action::Read(Err(e)) => {
                debug!(
                    "[TunUdpSession {}] Read error from {}: {}",
                    peer_addr, source_addr, e
                );
                break;
            }
            Action::Write(Some(packet)) => {
                sleep.as_mut().reset(Instant::now() + idle_timeout);
                flow.sent();
                write_timeout.as_mut().reset(Instant::now() + WRITE_TIMEOUT);
                pending = Some(packet);
                flushing = false;
            }
            Action::Written(Ok(())) => {
                pending = None;
            }
            Action::Written(Err(error)) => {
                debug!(
                    "[TunUdpSession {}] Send error to {}: {}",
                    peer_addr, source_addr, error
                );
                break;
            }
            Action::Write(None) => break,
            Action::Timeout => {
                debug!(
                    "[TunUdpSession {}] Idle timeout for {}",
                    peer_addr, source_addr
                );
                break;
            }
        }
    }
}

#[cfg(test)]
mod lifecycle_tests;
