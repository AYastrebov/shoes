//! The VPN connector: one session per server, shared by every connection through it.
//!
//! A session is opened by the first connection that needs one and reopened by the next after it
//! ends. Each runs in one task, spawned as network work so that it ends with the underlay.

use std::{
    collections::HashMap,
    fmt, io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, LazyLock, Weak},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use log::{debug, info, warn};
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::{
    openconnect::OpenConnect,
    session::{Input, Ports, State, Vpn},
    sstp::Sstp,
};
use crate::{
    address::{NetLocation, ResolvedLocation},
    async_stream::{AsyncMessageStream, AsyncStream},
    config::{ResolvedClientConfig, ResolvedClientProxyConfig, tun::TunResourceLimits},
    ip_stack::driver::{PacketStack, StackHandle},
    resolver::{Resolver, resolve_addresses},
    tcp::{
        carrier_dialer::{CarrierDialer, RouteKey},
        proxy_connector::ProxyConnector,
        socket_connector_impl::connect_tcp_candidates,
        tcp_handler::TcpClientSetupResult,
    },
};

/// [MS-SSTP] section 3.2.2.1's negotiation timer, for all of TCP, TLS, login and link setup.
const NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(60);
/// How long connections fail fast after a failed setup, rather than each logging in again.
const COOLDOWN: Duration = Duration::from_secs(3);

/// Caps a connection's speed at this much per round trip. The stack's default of 128 KiB held
/// one to 2.7 MB/s on a 29 ms path to the server. Each connection has four such buffers, which is
/// too much for the 50 MB that iOS gives a VPN extension.
const TCP_BUFFER_SIZE: usize = if cfg!(target_os = "ios") { 256 } else { 1024 } * 1024;

/// Keeps the source, which resource-exhaustion checks look through.
#[derive(Clone, Debug)]
struct Failure {
    error: Arc<io::Error>,
    at: Instant,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}

#[derive(Clone)]
struct Live {
    stack: StackHandle,
    v4: bool,
    v6: bool,
    /// The DNS servers the server gave.
    dns: Arc<[IpAddr]>,
}

/// A session, from the start of its setup.
#[derive(Clone)]
struct Attempt {
    outcome: watch::Receiver<Option<Result<Live, Failure>>>,
    ended: CancellationToken,
}

struct Tunnel {
    vpn: Arc<dyn Vpn>,
    location: NetLocation,
    attempt: Mutex<Option<Attempt>>,
    stop: CancellationToken,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl Tunnel {
    fn new(vpn: Arc<dyn Vpn>, location: NetLocation) -> Arc<Self> {
        Arc::new(Self {
            vpn,
            location,
            attempt: Mutex::new(None),
            stop: CancellationToken::new(),
        })
    }

    async fn session(&self, dialer: &Arc<dyn CarrierDialer>) -> io::Result<Live> {
        let mut outcome = self.current(dialer)?.outcome;
        let result = outcome.wait_for(Option::is_some).await.ok();
        match result.and_then(|outcome| outcome.clone()) {
            Some(result) => result.map_err(|failure| io::Error::new(failure.error.kind(), failure)),
            None => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("{} session setup was interrupted", self.vpn.label()),
            )),
        }
    }

    /// The session that is up or being set up, or a new one.
    fn current(&self, dialer: &Arc<dyn CarrierDialer>) -> io::Result<Attempt> {
        let mut current = self.attempt.lock();
        if let Some(attempt) = &*current {
            if !attempt.ended.is_cancelled() {
                return Ok(attempt.clone());
            }
            if let Some(Err(failure)) = &*attempt.outcome.borrow()
                && failure.at.elapsed() < COOLDOWN
            {
                return Err(io::Error::new(
                    failure.error.kind(),
                    format!("{failure} (retrying after a cooldown)"),
                ));
            }
        }
        let attempt = self.start(dialer.clone());
        *current = Some(attempt.clone());
        Ok(attempt)
    }

    fn start(&self, dialer: Arc<dyn CarrierDialer>) -> Attempt {
        let (sender, outcome) = watch::channel(None);
        let ended = CancellationToken::new();
        // Moved into the task, so that aborting it ends the session too.
        let guard = ended.clone().drop_guard();
        let state = State::new(ended.clone(), self.stop.clone());
        let (vpn, location) = (self.vpn.clone(), self.location.clone());
        let mut network = crate::kvn::hooks::network_changes();
        crate::network_tasks::spawn(async move {
            let _guard = guard;
            let label = vpn.label();
            let opened = tokio::select! {
                biased;
                _ = state.stop.cancelled() => return,
                _ = network.changed() => return,
                opened = tokio::time::timeout(NEGOTIATION_TIMEOUT, vpn.establish(&*dialer)) => {
                    opened.unwrap_or_else(|_| Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("{label}: no link to {location} within {NEGOTIATION_TIMEOUT:?}"),
                    )))
                }
            };
            drop(dialer);
            let opened = opened.and_then(|link| {
                let live = |family: fn(&IpAddr) -> bool| link.addresses.iter().any(family);
                let (v4, v6) = (live(IpAddr::is_ipv4), live(IpAddr::is_ipv6));
                let stack = PacketStack::new(
                    link.addresses,
                    link.mtu,
                    false,
                    TunResourceLimits {
                        tcp_buffer_size: TCP_BUFFER_SIZE,
                        ..Default::default()
                    },
                )?;
                Ok((link.session, stack, v4, v6, link.dns))
            });
            let (session, mut stack, v4, v6, dns) = match opened {
                Ok(opened) => opened,
                Err(error) => {
                    warn!("{label}: no session with {location}: {error}");
                    let failure = Failure {
                        error: Arc::new(error),
                        at: Instant::now(),
                    };
                    sender.send_replace(Some(Err(failure)));
                    return;
                }
            };
            let ports = Ports {
                output: stack.output.take().expect("a new stack has its output"),
                input: Input {
                    sender: stack.input.clone(),
                    wake: stack.handle.wake.clone(),
                },
            };
            sender.send_replace(Some(Ok(Live {
                stack: stack.handle.clone(),
                v4,
                v6,
                dns: dns.into(),
            })));
            let ended = tokio::select! {
                ended = session.run(ports, &state) => ended,
                // The TCP connection cannot follow, but it would take a timeout to find out.
                _ = network.changed() => Err(io::Error::other("the network changed")),
            };
            match ended {
                Err(error) if !state.stopping() => {
                    warn!("{label}: session with {location} ended: {error}")
                }
                _ => info!("{label}: session with {location} ended"),
            }
        });
        Attempt { outcome, ended }
    }
}

/// Tunnels of first-hop connectors by their configuration. VPN servers limit simultaneous
/// logins, so a server named in several rules, or kept across a reload, gets one session.
static TUNNELS: LazyLock<Mutex<HashMap<Vec<u8>, Weak<Tunnel>>>> = LazyLock::new(Mutex::default);

fn shared_tunnel(config: &ResolvedClientConfig, vpn: &Arc<dyn Vpn>) -> io::Result<Arc<Tunnel>> {
    let config_json = zeroize::Zeroizing::new(serde_json::to_vec(config)?);
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &config_json);
    let mut tunnels = TUNNELS.lock();
    tunnels.retain(|_, tunnel| tunnel.strong_count() > 0);
    if let Some(tunnel) = tunnels.get(digest.as_ref()).and_then(Weak::upgrade) {
        return Ok(tunnel);
    }
    let tunnel = Tunnel::new(vpn.clone(), config.address.clone());
    tunnels.insert(digest.as_ref().to_vec(), Arc::downgrade(&tunnel));
    Ok(tunnel)
}

type Routed = (Arc<dyn CarrierDialer>, Arc<Tunnel>);

const DNS_PORT: u16 = 53;

/// Those of `addresses` that the session can carry.
fn carried(live: &Live, addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    addresses
        .into_iter()
        .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()))
        .filter(|a| if a.is_ipv4() { live.v4 } else { live.v6 })
        .collect()
}

pub(super) struct Connector {
    location: NetLocation,
    resolver: Arc<dyn Resolver>,
    vpn: Arc<dyn Vpn>,
    /// Stands for the session's DNS servers on port 53.
    session_dns_alias: Option<IpAddr>,
    /// Used at the first hop.
    tunnel: Arc<Tunnel>,
    /// Used behind other hops. The dialers keep the identities in their keys from being reused.
    routed: Mutex<HashMap<RouteKey, Routed>>,
}

impl fmt::Debug for Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VpnConnector")
            .field("protocol", &self.vpn.label())
            .field("location", &self.location)
            .finish_non_exhaustive()
    }
}

impl Connector {
    pub fn new(
        config: &ResolvedClientConfig,
        resolver: Arc<dyn Resolver>,
    ) -> io::Result<Option<Self>> {
        let (vpn, session_dns_alias): (Arc<dyn Vpn>, _) = match &config.protocol {
            ResolvedClientProxyConfig::Sstp(sstp) => (
                Arc::new(Sstp::new(&config.address, sstp)?),
                sstp.session_dns_alias,
            ),
            ResolvedClientProxyConfig::Openconnect(openconnect) => (
                Arc::new(OpenConnect::new(&config.address, openconnect)?),
                openconnect.session_dns_alias,
            ),
            _ => return Ok(None),
        };
        Ok(Some(Self {
            location: config.address.clone(),
            resolver,
            session_dns_alias,
            tunnel: shared_tunnel(config, &vpn)?,
            vpn,
            routed: Mutex::default(),
        }))
    }

    fn tunnel(&self, dialer: &Arc<dyn CarrierDialer>) -> Arc<Tunnel> {
        let key = dialer.route_key();
        // Only the socket connector: nothing in front of this hop.
        if key.0.len() == 1 {
            return self.tunnel.clone();
        }
        let mut routed = self.routed.lock();
        let (_, tunnel) = routed.entry(key.clone()).or_insert_with(|| {
            let tunnel = Tunnel::new(self.vpn.clone(), self.location.clone());
            (dialer.clone(), tunnel)
        });
        tunnel.clone()
    }

    /// The session's DNS servers, if `target` is the alias that stands for them.
    fn session_dns(
        &self,
        live: &Live,
        target: &ResolvedLocation,
    ) -> Option<io::Result<Vec<SocketAddr>>> {
        let alias = self.session_dns_alias?.to_canonical();
        // Only the address itself: a name that resolves to it is not the alias.
        let address = target.location().to_socket_addr_nonblocking()?;
        if address.port() != DNS_PORT || address.ip().to_canonical() != alias {
            return None;
        }
        let servers = carried(
            live,
            live.dns
                .iter()
                .map(|ip| SocketAddr::new(*ip, DNS_PORT))
                .collect(),
        );
        if servers.is_empty() {
            return Some(Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!(
                    "{}: {alias} stands for the server's DNS, and the server gave none that the session carries",
                    self.vpn.label()
                ),
            )));
        }
        debug!(
            "{}: {alias} is the server's DNS at {servers:?}",
            self.vpn.label()
        );
        Some(Ok(servers))
    }

    /// The destination's addresses that the session can carry.
    async fn addresses(
        &self,
        live: &Live,
        target: &ResolvedLocation,
    ) -> io::Result<Vec<SocketAddr>> {
        if let Some(servers) = self.session_dns(live, target) {
            return servers;
        }
        let carried = |addresses| carried(live, addresses);
        // Rules keep one resolved address, which can be of the wrong family.
        let mut addresses = carried(target.resolved_addr().into_iter().collect());
        if addresses.is_empty() {
            addresses = carried(resolve_addresses(&self.resolver, target.location()).await?);
        }
        if addresses.is_empty() {
            let families = if live.v4 { "IPv4" } else { "IPv6" };
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!(
                    "{}: the session carries {families} only, and {} has no such address",
                    self.vpn.label(),
                    target.location()
                ),
            ));
        }
        Ok(addresses)
    }

    fn context(&self, error: io::Error, target: &ResolvedLocation) -> io::Error {
        io::Error::new(
            error.kind(),
            format!(
                "{}: connecting to {} through the tunnel: {}",
                self.vpn.label(),
                target.location(),
                error.kind()
            ),
        )
    }

    fn needs_dialer(&self) -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{} requires a carrier dialer", self.vpn.label()),
        )
    }

    /// Whether the first-hop session is up.
    #[cfg(test)]
    pub fn alive(&self) -> bool {
        self.tunnel.attempt.lock().as_ref().is_some_and(|attempt| {
            !attempt.ended.is_cancelled() && matches!(&*attempt.outcome.borrow(), Some(Ok(_)))
        })
    }
}

#[async_trait]
impl ProxyConnector for Connector {
    fn needs_carrier_dialer(&self) -> bool {
        true
    }

    async fn connect_tcp_with_dialer(
        &self,
        dialer: Arc<dyn CarrierDialer>,
        target: &ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let live = self.tunnel(&dialer).session(&dialer).await?;
        let addresses = self.addresses(&live, target).await?;
        let stream = connect_tcp_candidates(addresses, |address| Ok(live.stack.connect(address)))
            .await
            .map_err(|error| self.context(error, target))?;
        Ok(TcpClientSetupResult {
            client_stream: Box::new(stream),
            early_data: None,
        })
    }

    async fn connect_udp_with_dialer(
        &self,
        dialer: Arc<dyn CarrierDialer>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let live = self.tunnel(&dialer).session(&dialer).await?;
        let addresses = self.addresses(&live, &target).await?;
        let address = addresses
            .iter()
            .find(|a| a.is_ipv4())
            .unwrap_or(&addresses[0]);
        let stream = live
            .stack
            .open_udp(*address)
            .await
            .map_err(|error| self.context(error, &target))?;
        Ok(Box::new(stream))
    }

    fn proxy_location(&self) -> &NetLocation {
        &self.location
    }

    fn supports_udp(&self) -> bool {
        true
    }

    async fn setup_tcp_stream(
        &self,
        _: Box<dyn AsyncStream>,
        _: &ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        Err(self.needs_dialer())
    }

    async fn setup_udp_bidirectional(
        &self,
        _: Box<dyn AsyncStream>,
        _: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        Err(self.needs_dialer())
    }
}
