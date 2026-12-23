//! Keeps a connection that shoes dials without a tunnel out of shoes' own TUN.
//!
//! A route into the TUN applies to shoes' own sockets too. Such a dial arrives
//! as a new TUN connection, is dialed again, and so on until the process runs
//! out of memory or descriptors. Before an unbound dial the kernel is asked
//! which interface the destination would leave by. Only when that is a TUN of
//! this process is the socket bound to the interface of the default route, or
//! the dial refused when there is none. Everything else is routed as before.
//!
//! A firewall can still redirect a dial after that lookup, with a mark for
//! example. So the source address and port of every unbound dial are kept, and a
//! new TUN flow that carries them is refused. If the source was translated on
//! the way, connection tracking still tells what it was.
//!
//! Only Linux has the lookup. Elsewhere nothing is registered or checked.

/// How every message of a refused dial starts.
const REFUSAL: &str = "Refused a direct ";

/// The level a server reports a failed connection at. A refusal from here was
/// logged already, a bounded number of times, however often a client retries.
/// The text is what survives the layers that wrap the error.
pub(crate) fn failure_level(error: &impl std::fmt::Display) -> log::Level {
    if error.to_string().contains(REFUSAL) {
        log::Level::Debug
    } else {
        log::Level::Error
    }
}

#[cfg(target_os = "linux")]
mod netlink;

#[cfg(target_os = "linux")]
pub(crate) use linux::*;

#[cfg(not(target_os = "linux"))]
pub(crate) use other::*;

#[cfg(not(target_os = "linux"))]
mod other {
    use std::io;
    use std::net::SocketAddr;

    use tokio::net::{TcpSocket, TcpStream};

    pub(crate) struct TunRegistration;

    #[cfg(unix)]
    pub(crate) fn register_tun(_fd: std::os::fd::RawFd) -> Option<TunRegistration> {
        None
    }

    pub(crate) async fn connect(
        socket: TcpSocket,
        destination: SocketAddr,
        _bound: bool,
    ) -> io::Result<TcpStream> {
        socket.connect(destination).await
    }

    #[derive(Debug)]
    pub(crate) struct OwnFlow;

    impl OwnFlow {
        pub(crate) fn keep_for(self, _time: std::time::Duration) {}
    }

    pub(crate) fn udp(
        _socket: socket2::SockRef<'_>,
        _destination: SocketAddr,
        _bound: bool,
    ) -> io::Result<Option<OwnFlow>> {
        Ok(None)
    }

    pub(crate) fn udp_flow(_destination: SocketAddr, _port: u16, _mark: u32) -> Option<OwnFlow> {
        None
    }

    pub(crate) fn returned_tcp(_source: SocketAddr, _destination: SocketAddr) -> bool {
        false
    }

    pub(crate) fn returned_udp(_source: SocketAddr, _destination: SocketAddr) -> bool {
        false
    }

    pub(crate) fn udp_interface(
        _destination: SocketAddr,
        _mark: u32,
    ) -> io::Result<Option<String>> {
        Ok(None)
    }

    pub(crate) fn new_attempt() {}

    pub(crate) async fn await_route() -> io::Result<bool> {
        Ok(false)
    }

    #[derive(Debug, Default)]
    pub(crate) struct SharedSocket;

    impl SharedSocket {
        pub(crate) fn before_send(
            &self,
            _socket: socket2::SockRef<'_>,
            _target: SocketAddr,
        ) -> io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashMap;
    use std::fmt;
    use std::io;
    use std::net::{IpAddr, SocketAddr};
    use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::Poll;
    use std::time::{Duration, Instant};

    use parking_lot::Mutex;
    use tokio::net::{TcpSocket, TcpStream};

    use super::REFUSAL;
    use super::netlink::{Changes, DefaultRoute, Netlink, Query, Route};

    /// How long the default routes and the answers for a long-lived socket are reused.
    const REUSE: Duration = Duration::from_secs(1);
    /// At most one line of each kind in this time.
    const QUIET: Duration = Duration::from_secs(10);

    #[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
    enum Protocol {
        Tcp,
        Udp,
    }

    impl Protocol {
        fn number(self) -> u8 {
            match self {
                Self::Tcp => libc::IPPROTO_TCP as u8,
                Self::Udp => libc::IPPROTO_UDP as u8,
            }
        }
    }

    impl fmt::Display for Protocol {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(match self {
                Self::Tcp => "TCP",
                Self::Udp => "UDP",
            })
        }
    }

    /// The number of registered TUN devices, so that a process without one pays a load.
    static ACTIVE: AtomicUsize = AtomicUsize::new(0);
    static STATE: Mutex<State> = Mutex::new(State {
        tuns: Vec::new(),
        netlink: None,
        defaults: [None, None],
    });

    /// How long a first start waits, counted from when its TUN exists, for the
    /// host to give it routes. The host does so when the device appears, so this
    /// has to cover a busy router installing its addresses, link and routes;
    /// nobody has measured that on one. A server that is down never waits.
    const ROUTE_WAIT: Duration = Duration::from_secs(15);
    /// How long after a change the kernel is asked, so that a host that installs
    /// thousands of routes is answered a few times a second, not once for each.
    const SETTLE: Duration = Duration::from_millis(100);
    /// Destinations one attempt remembers.
    const DIALS: usize = 64;

    /// Set while [`FirstStart`] is held, so that a dial otherwise pays a load.
    static WAITING: AtomicBool = AtomicBool::new(false);
    static WAIT: Mutex<Option<Wait>> = Mutex::new(None);

    struct Wait {
        deadline: Instant,
        changes: Arc<Changes>,
        /// What the kernel said for each dial of the running attempt.
        dials: Vec<Dial>,
    }

    #[derive(Clone, Copy)]
    struct Dial {
        query: Query,
        refused: Option<Refusal>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Refusal {
        /// An error number of the route lookup, which the dial would get too.
        Kernel(i32),
        /// The route leads into an own TUN and nothing else reaches the destination.
        Loop,
    }

    static BOUND: Limited = Limited::new();
    static REFUSED: Limited = Limited::new();
    static RETURNED: Limited = Limited::new();

    /// The number of own flows kept, so that a TUN without any pays a load.
    static OWN: AtomicUsize = AtomicUsize::new(0);
    static FLOWS: Mutex<Option<Flows>> = Mutex::new(None);
    static CONNTRACK: Mutex<Option<Netlink>> = Mutex::new(None);

    /// Protocol and destination to the local addresses dialing it, each with the
    /// time it lasts until when nothing holds it.
    type Flows = HashMap<(Protocol, SocketAddr), Vec<(SocketAddr, Option<Instant>)>>;

    struct State {
        /// One entry for each running TUN server.
        tuns: Vec<u32>,
        netlink: Option<Netlink>,
        /// IPv4, IPv6
        defaults: [Option<(Instant, Vec<DefaultRoute>)>; 2],
    }

    struct Limited(Mutex<(Option<Instant>, u64)>);

    impl Limited {
        const fn new() -> Self {
            Self(Mutex::new((None, 0)))
        }

        fn log(&self, level: log::Level, message: fmt::Arguments<'_>) {
            let mut state = self.0.lock();
            if state.0.is_some_and(|last| last.elapsed() < QUIET) {
                state.1 += 1;
                return;
            }
            let held = std::mem::replace(&mut *state, (Some(Instant::now()), 0)).1;
            drop(state);
            if held == 0 {
                log::log!(level, "{message}");
            } else {
                log::log!(level, "{message} ({held} more since the last such line)");
            }
        }
    }

    fn refuse(message: String) -> io::Error {
        REFUSED.log(log::Level::Error, format_args!("{message}"));
        io::Error::new(io::ErrorKind::ConnectionRefused, message)
    }

    /// Marks one interface as a TUN of this process for as long as it is held.
    pub(crate) struct TunRegistration(u32);

    impl Drop for TunRegistration {
        fn drop(&mut self) {
            let mut state = STATE.lock();
            if let Some(at) = state.tuns.iter().position(|index| *index == self.0) {
                state.tuns.swap_remove(at);
                ACTIVE.fetch_sub(1, Ordering::Release);
            }
        }
    }

    /// Registers the device behind `fd`, whoever created it. `None` when the
    /// descriptor is not a TUN or TAP device, which no route can lead into.
    pub(crate) fn register_tun(fd: RawFd) -> Option<TunRegistration> {
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(fd, libc::TUNGETIFF as _, &mut request) } < 0 {
            log::debug!(
                "TUN descriptor names no interface: {}",
                io::Error::last_os_error()
            );
            return None;
        }
        let index = unsafe { libc::if_nametoindex(request.ifr_name.as_ptr()) };
        if index == 0 {
            log::error!(
                "Cannot find the interface of the TUN: {}; direct connections are not kept out of it",
                io::Error::last_os_error()
            );
            return None;
        }
        let mut state = STATE.lock();
        if state.netlink.is_none() {
            match open_netlink() {
                Ok(netlink) => state.netlink = Some(netlink),
                Err(error) => log::error!(
                    "Cannot read the routing table: {error}; direct connections are not kept out of the TUN"
                ),
            }
        }
        {
            let mut conntrack = CONNTRACK.lock();
            if conntrack.is_none() {
                *conntrack = Netlink::open_conntrack()
                    .inspect_err(|error| log::debug!("No connection tracking: {error}"))
                    .ok();
            }
        }
        state.tuns.push(index);
        state.defaults = [None, None];
        ACTIVE.fetch_add(1, Ordering::Release);
        Some(TunRegistration(index))
    }

    fn open_netlink() -> io::Result<Netlink> {
        let mut netlink = Netlink::open()?;
        // A system that answers no lookup at all must not have every dial refused.
        let _ = netlink.route(&Query {
            destination: IpAddr::from([127, 0, 0, 1]),
            source: None,
            protocol: Protocol::Tcp.number(),
            source_port: 0,
            destination_port: 1,
            mark: 0,
            interface: None,
        })?;
        Ok(netlink)
    }

    fn active() -> bool {
        ACTIVE.load(Ordering::Acquire) != 0
    }

    trait Routes {
        fn route(&mut self, query: &Query) -> io::Result<Result<Route, i32>>;
        fn default_routes(&mut self, ipv6: bool) -> io::Result<Vec<DefaultRoute>>;
    }

    struct Kernel<'a> {
        netlink: &'a mut Netlink,
        defaults: &'a mut [Option<(Instant, Vec<DefaultRoute>)>; 2],
    }

    impl Routes for Kernel<'_> {
        fn route(&mut self, query: &Query) -> io::Result<Result<Route, i32>> {
            self.netlink.route(query)
        }

        fn default_routes(&mut self, ipv6: bool) -> io::Result<Vec<DefaultRoute>> {
            let cached = &mut self.defaults[usize::from(ipv6)];
            if let Some((read, routes)) = cached
                && read.elapsed() < REUSE
            {
                return Ok(routes.clone());
            }
            let routes = self.netlink.default_routes(ipv6)?;
            *cached = Some((Instant::now(), routes.clone()));
            Ok(routes)
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Choice {
        /// The kernel's own route serves; it is left to choose it, with this source.
        AsRouted {
            source: Option<IpAddr>,
        },
        /// The kernel has no route: the dial fails by itself with `errno`.
        Unanswered {
            errno: i32,
        },
        /// The route leads into `tun`; bind to `interface` instead.
        Instead {
            tun: u32,
            interface: u32,
        },
        Refused {
            tun: u32,
        },
    }

    fn choose(query: Query, tuns: &[u32], routes: &mut impl Routes) -> io::Result<Choice> {
        // Without a route the dial cannot come back. It must not be bound either:
        // past a route that rejects, an IPv4 socket bound to a device sends
        // on-link and only times out.
        let found = match routes.route(&query)? {
            Ok(found) => found,
            Err(errno) => return Ok(Choice::Unanswered { errno }),
        };
        let tun = found.interface;
        if !tuns.contains(&tun) {
            return Ok(Choice::AsRouted {
                source: found.source,
            });
        }
        if query.interface.is_none() {
            for default in routes.default_routes(query.destination.is_ipv6())? {
                let interface = default.interface;
                if tuns.contains(&interface) {
                    continue;
                }
                let bound = Query {
                    interface: Some(interface),
                    ..query
                };
                // A default route with a gateway that the bound lookup does not
                // use is shadowed by a route that rejects, and the answer is the
                // kernel's guess that the destination is on the link.
                if routes.route(&bound)?.is_ok_and(|route| {
                    route.interface == interface && (route.gateway || !default.gateway)
                }) {
                    return Ok(Choice::Instead { tun, interface });
                }
            }
        }
        Ok(Choice::Refused { tun })
    }

    fn name(interface: u32) -> String {
        let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
        if unsafe { libc::if_indextoname(interface, name.as_mut_ptr()) }.is_null() {
            return format!("#{interface}");
        }
        unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    }

    #[derive(Debug)]
    enum Path {
        /// Bind to this interface, which also keeps a firewall from redirecting.
        Bind(String),
        /// Leave the socket alone. It sends from `source`, when that is known.
        Routed { source: Option<IpAddr> },
    }

    fn path(
        protocol: Protocol,
        destination: SocketAddr,
        source_port: u16,
        mark: u32,
    ) -> io::Result<Path> {
        let ip = destination.ip().to_canonical();
        let scope = match destination {
            SocketAddr::V6(address) if address.ip().is_unicast_link_local() => {
                Some(address.scope_id()).filter(|scope| *scope != 0)
            }
            _ => None,
        };
        let query = Query {
            destination: ip,
            source: None,
            protocol: protocol.number(),
            source_port,
            destination_port: destination.port(),
            mark,
            interface: scope,
        };
        let choice = {
            let mut state = STATE.lock();
            let State {
                tuns,
                netlink,
                defaults,
            } = &mut *state;
            let Some(netlink) = netlink else {
                return Ok(Path::Routed { source: None });
            };
            choose(query, tuns, &mut Kernel { netlink, defaults })
        };
        if WAITING.load(Ordering::Acquire) {
            note(query, &choice);
        }
        let destination = SocketAddr::new(ip, destination.port());
        match choice {
            Ok(Choice::AsRouted { source }) => Ok(Path::Routed { source }),
            Ok(Choice::Unanswered { .. }) => Ok(Path::Routed { source: None }),
            Ok(Choice::Instead { tun, interface }) => {
                let (tun, interface) = (name(tun), name(interface));
                BOUND.log(
                    log::Level::Info,
                    format_args!(
                        "The route to {destination} ({protocol}) leads into shoes' own TUN {tun}; dialing it through {interface}"
                    ),
                );
                Ok(Path::Bind(interface))
            }
            Ok(Choice::Refused { tun }) => Err(refuse(format!(
                "{REFUSAL}{protocol} connection to {destination}: its route leads into shoes' own TUN {} and no default route avoids it",
                name(tun)
            ))),
            // Refusing one dial is recoverable; a loop takes the whole system down.
            Err(error) => Err(refuse(format!(
                "{REFUSAL}{protocol} connection to {destination}: the route lookup failed: {error}"
            ))),
        }
    }

    fn note(query: Query, choice: &io::Result<Choice>) {
        let refused = match choice {
            Ok(Choice::Unanswered { errno }) => matches!(
                *errno,
                libc::ENETUNREACH | libc::EHOSTUNREACH | libc::EACCES | libc::EINVAL
            )
            .then_some(Refusal::Kernel(*errno)),
            Ok(Choice::Refused { .. }) => Some(Refusal::Loop),
            Ok(Choice::AsRouted { .. } | Choice::Instead { .. }) => None,
            Err(_) => return,
        };
        if let Some(wait) = WAIT.lock().as_mut()
            && wait.dials.len() < DIALS
        {
            wait.dials.push(Dial { query, refused });
        }
    }

    /// A dial the configuration bound to an interface is not judged, only
    /// remembered: a route that rejects refuses it too, at least over IPv6.
    fn note_bound(socket: &socket2::SockRef<'_>, protocol: Protocol, destination: SocketAddr) {
        let Some(interface) = socket
            .device()
            .ok()
            .flatten()
            .and_then(|name| std::ffi::CString::new(name).ok())
            .map(|name| unsafe { libc::if_nametoindex(name.as_ptr()) })
            .filter(|interface| *interface != 0)
        else {
            return;
        };
        let query = Query {
            destination: destination.ip().to_canonical(),
            source: None,
            protocol: protocol.number(),
            source_port: 0,
            destination_port: destination.port(),
            mark: socket.mark().unwrap_or(0),
            interface: Some(interface),
        };
        let choice = {
            let mut state = STATE.lock();
            let State {
                tuns,
                netlink,
                defaults,
            } = &mut *state;
            let Some(netlink) = netlink else { return };
            choose(query, tuns, &mut Kernel { netlink, defaults })
        };
        note(query, &choice);
    }

    /// The refusal to wait out after an attempt that made these dials. Routes
    /// that reject do so whatever else was dialed. `ENETUNREACH` is also what a
    /// host without that address family says, so it counts only when no dial had
    /// a route: otherwise a server that is down would be waited for.
    fn awaited(dials: &[Dial]) -> Option<(Query, Refusal)> {
        let refused = || {
            dials
                .iter()
                .filter_map(|dial| Some((dial.query, dial.refused?)))
        };
        refused()
            .find(|(_, refusal)| *refusal != Refusal::Kernel(libc::ENETUNREACH))
            .or_else(|| {
                refused()
                    .next()
                    .filter(|_| dials.iter().all(|dial| dial.refused.is_some()))
            })
    }

    /// Whether the kernel now has a way for this dial.
    fn open(query: Query) -> bool {
        let mut state = STATE.lock();
        let State {
            tuns,
            netlink,
            defaults,
        } = &mut *state;
        let Some(netlink) = netlink else { return false };
        *defaults = [None, None];
        matches!(
            choose(query, tuns, &mut Kernel { netlink, defaults }),
            Ok(Choice::AsRouted { .. } | Choice::Instead { .. })
        )
    }

    /// Held while the first start of a process with a TUN prepares: a download or
    /// lookup that a route refused may wait for the host to replace that route.
    pub(crate) struct FirstStart(());

    impl FirstStart {
        /// `None` when changes cannot be subscribed to, and every refusal is final.
        /// To be called once the TUN exists, and before the first dial.
        pub(crate) fn begin() -> Option<Self> {
            let changes = Changes::subscribe()
                .inspect_err(|error| log::debug!("Cannot follow route changes: {error}"))
                .ok()?;
            *WAIT.lock() = Some(Wait {
                deadline: Instant::now() + ROUTE_WAIT,
                changes: Arc::new(changes),
                dials: Vec::new(),
            });
            WAITING.store(true, Ordering::Release);
            Some(Self(()))
        }
    }

    impl Drop for FirstStart {
        fn drop(&mut self) {
            WAITING.store(false, Ordering::Release);
            *WAIT.lock() = None;
        }
    }

    /// Forgets the dials made so far, ahead of an attempt that may be repeated.
    pub(crate) fn new_attempt() {
        if let Some(wait) = WAIT.lock().as_mut() {
            wait.dials.clear();
        }
    }

    /// To be called after an attempt failed. `true` once a route that had refused
    /// one of its dials no longer does; `false` when waiting would not help; the
    /// refusal as an error when it outlasted the deadline of the first start.
    pub(crate) async fn await_route() -> io::Result<bool> {
        let Some((deadline, changes, dials)) = WAIT.lock().as_mut().map(|wait| {
            let dials = std::mem::take(&mut wait.dials);
            (wait.deadline, wait.changes.clone(), dials)
        }) else {
            return Ok(false);
        };
        let Some((first, refusal)) = awaited(&dials) else {
            return Ok(false);
        };
        let gave_up = || {
            let destination = SocketAddr::new(first.destination, first.destination_port);
            Err(match refusal {
                Refusal::Kernel(errno) => {
                    let error = io::Error::from_raw_os_error(errno);
                    io::Error::new(
                        error.kind(),
                        format!("the route to {destination} is refused: {error}"),
                    )
                }
                Refusal::Loop => io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!(
                        "the route to {destination} leads into shoes' own TUN and no default route avoids it"
                    ),
                ),
            })
        };
        loop {
            if Instant::now() >= deadline {
                return gave_up();
            }
            match tokio::time::timeout_at(deadline.into(), changes.next()).await {
                Err(_) => return gave_up(),
                Ok(Err(error)) => {
                    log::debug!("Cannot follow route changes: {error}");
                    return Ok(false);
                }
                Ok(Ok(())) => {}
            }
            tokio::time::sleep(SETTLE).await;
            if dials
                .iter()
                .any(|dial| dial.refused.is_some() && open(dial.query))
            {
                return Ok(true);
            }
        }
    }

    fn canonical(address: SocketAddr) -> SocketAddr {
        SocketAddr::new(address.ip().to_canonical(), address.port())
    }

    fn expired(until: Option<Instant>) -> bool {
        until.is_some_and(|until| until <= Instant::now())
    }

    /// One dial that is refused if it shows up on the TUN. Forgotten on drop.
    #[derive(Debug)]
    pub(crate) struct OwnFlow {
        key: (Protocol, SocketAddr),
        local: SocketAddr,
    }

    impl OwnFlow {
        fn insert(
            flows: &mut Option<Flows>,
            protocol: Protocol,
            local: SocketAddr,
            destination: SocketAddr,
        ) -> Self {
            let flows = flows.get_or_insert_default();
            let key = (protocol, canonical(destination));
            let local = canonical(local);
            let entries = flows.entry(key).or_default();
            let kept = entries.len();
            entries.retain(|(_, until)| !expired(*until));
            OWN.fetch_sub(kept - entries.len(), Ordering::Relaxed);
            entries.push((local, None));
            OWN.fetch_add(1, Ordering::Release);
            Self { key, local }
        }

        /// Leaves the flow known for a while, for a socket owned elsewhere.
        pub(crate) fn keep_for(self, time: Duration) {
            let mut flows = FLOWS.lock();
            if let Some(entry) = flows
                .as_mut()
                .and_then(|flows| flows.get_mut(&self.key))
                .and_then(|entries| {
                    entries
                        .iter_mut()
                        .find(|(local, until)| *local == self.local && until.is_none())
                })
            {
                entry.1 = Some(Instant::now() + time);
                std::mem::forget(self);
            }
        }
    }

    impl Drop for OwnFlow {
        fn drop(&mut self) {
            let mut flows = FLOWS.lock();
            let Some(flows) = flows.as_mut() else { return };
            if let Some(entries) = flows.get_mut(&self.key) {
                if let Some(at) = entries
                    .iter()
                    .position(|(local, until)| *local == self.local && until.is_none())
                {
                    entries.swap_remove(at);
                    OWN.fetch_sub(1, Ordering::Relaxed);
                }
                if entries.is_empty() {
                    flows.remove(&self.key);
                }
            }
        }
    }

    /// Whether a flow that arrived on the TUN is one that shoes dialed itself.
    fn returned(protocol: Protocol, source: SocketAddr, destination: SocketAddr) -> bool {
        if OWN.load(Ordering::Acquire) == 0 {
            return false;
        }
        let (source, destination) = (canonical(source), canonical(destination));
        let locals: Vec<SocketAddr> = FLOWS
            .lock()
            .as_ref()
            .and_then(|flows| flows.get(&(protocol, destination)))
            .map(|entries| {
                entries
                    .iter()
                    .filter(|(_, until)| !expired(*until))
                    .map(|(local, _)| *local)
                    .collect()
            })
            .unwrap_or_default();
        if locals.is_empty() {
            return false;
        }
        // A source address alone says nothing: a router may masquerade every
        // client to the address of the TUN. The whole tuple of a socket held
        // here cannot belong to anyone else.
        let own = locals.contains(&source)
            || CONNTRACK
                .lock()
                .as_mut()
                .and_then(|conntrack| {
                    conntrack
                        .original_source(protocol.number(), source, destination)
                        .inspect_err(|error| log::debug!("Connection lookup failed: {error}"))
                        .ok()
                        .flatten()
                })
                .is_some_and(|original| locals.contains(&canonical(original)));
        if own {
            RETURNED.log(
                log::Level::Error,
                format_args!(
                    "{REFUSAL}{protocol} connection to {destination}: shoes' own dial came back into its TUN; a firewall mark or rule sends it there"
                ),
            );
        }
        own
    }

    pub(crate) fn returned_tcp(source: SocketAddr, destination: SocketAddr) -> bool {
        returned(Protocol::Tcp, source, destination)
    }

    pub(crate) fn returned_udp(source: SocketAddr, destination: SocketAddr) -> bool {
        returned(Protocol::Udp, source, destination)
    }

    /// Connects `socket`; `bound` says that the configuration bound it to an interface.
    pub(crate) async fn connect(
        socket: TcpSocket,
        destination: SocketAddr,
        bound: bool,
    ) -> io::Result<TcpStream> {
        if bound || !active() {
            if bound && WAITING.load(Ordering::Acquire) {
                note_bound(&socket2::SockRef::from(&socket), Protocol::Tcp, destination);
            }
            return socket.connect(destination).await;
        }
        let mark = socket2::SockRef::from(&socket).mark()?;
        if let Path::Bind(interface) = path(Protocol::Tcp, destination, 0, mark)? {
            socket.bind_device(Some(interface.as_bytes()))?;
            return socket.connect(destination).await;
        }
        let descriptor = socket.as_raw_fd();
        let mut connecting = std::pin::pin!(socket.connect(destination));
        // The first poll sends the SYN and assigns the local address. The lock
        // is held across both, so the TUN cannot judge the SYN before that
        // address is kept. The flow is needed only until the handshake ends.
        let mut own = None;
        let first = std::future::poll_fn(|context| {
            let mut flows = FLOWS.lock();
            let polled = connecting.as_mut().poll(context);
            if !matches!(polled, Poll::Ready(Err(_))) {
                // SAFETY: the pending or connected socket still owns it.
                let descriptor = unsafe { BorrowedFd::borrow_raw(descriptor) };
                own = socket2::SockRef::from(&descriptor)
                    .local_addr()
                    .ok()
                    .and_then(|local| local.as_socket())
                    .map(|local| OwnFlow::insert(&mut flows, Protocol::Tcp, local, destination));
            }
            Poll::Ready(polled)
        })
        .await;
        match first {
            Poll::Ready(result) => result,
            Poll::Pending => connecting.await,
        }
    }

    /// Checks an unconnected or not yet connected UDP socket that sends to
    /// `destination` alone. The result is held as long as the socket.
    pub(crate) fn udp(
        socket: socket2::SockRef<'_>,
        destination: SocketAddr,
        bound: bool,
    ) -> io::Result<Option<OwnFlow>> {
        if bound || !active() {
            if bound && WAITING.load(Ordering::Acquire) {
                note_bound(&socket, Protocol::Udp, destination);
            }
            return Ok(None);
        }
        let port = socket.local_addr()?.as_socket().map_or(0, |a| a.port());
        match path(Protocol::Udp, destination, port, socket.mark()?)? {
            Path::Bind(interface) => {
                socket.bind_device(Some(interface.as_bytes()))?;
                Ok(None)
            }
            Path::Routed { source } => Ok(own_udp(source, port, destination)),
        }
    }

    fn own_udp(source: Option<IpAddr>, port: u16, destination: SocketAddr) -> Option<OwnFlow> {
        let local = SocketAddr::new(source?, port);
        Some(OwnFlow::insert(
            &mut FLOWS.lock(),
            Protocol::Udp,
            local,
            destination,
        ))
    }

    /// The interface a QUIC connection needs a socket of its own on.
    pub(crate) fn udp_interface(destination: SocketAddr, mark: u32) -> io::Result<Option<String>> {
        if !active() {
            return Ok(None);
        }
        Ok(match path(Protocol::Udp, destination, 0, mark)? {
            Path::Bind(interface) => Some(interface),
            Path::Routed { .. } => None,
        })
    }

    /// The flow of an unbound socket on `port`, for one shared by many destinations.
    pub(crate) fn udp_flow(destination: SocketAddr, port: u16, mark: u32) -> Option<OwnFlow> {
        if !active() {
            return None;
        }
        match path(Protocol::Udp, destination, port, mark).ok()? {
            Path::Routed { source } => own_udp(source, port, destination),
            Path::Bind(_) => None,
        }
    }

    /// A long-lived UDP socket whose targets can change or gain a route later.
    #[derive(Debug, Default)]
    pub(crate) struct SharedSocket {
        bound: AtomicBool,
        state: Mutex<Targets>,
    }

    #[derive(Debug, Default)]
    struct Targets {
        interface: Option<String>,
        checked: HashMap<SocketAddr, Target>,
    }

    #[derive(Debug)]
    struct Target {
        read: Instant,
        interface: Option<String>,
        own: Option<OwnFlow>,
    }

    impl SharedSocket {
        /// Binds or releases the socket according to the route to `target`, which
        /// is looked up at most once a second. A binding serves all targets.
        pub(crate) fn before_send(
            &self,
            socket: socket2::SockRef<'_>,
            target: SocketAddr,
        ) -> io::Result<()> {
            if !active() && !self.bound.load(Ordering::Relaxed) {
                return Ok(());
            }
            let mut state = self.state.lock();
            if state
                .checked
                .get(&target)
                .is_some_and(|checked| checked.read.elapsed() < REUSE)
            {
                return Ok(());
            }
            let mut checked = Target {
                read: Instant::now(),
                interface: None,
                own: None,
            };
            if active() {
                let port = socket.local_addr()?.as_socket().map_or(0, |a| a.port());
                match path(Protocol::Udp, target, port, socket.mark()?)? {
                    Path::Bind(interface) => checked.interface = Some(interface),
                    Path::Routed { source } => checked.own = own_udp(source, port, target),
                }
            }
            state
                .checked
                .retain(|_, checked| checked.read.elapsed() < REUSE * 60);
            state.checked.insert(target, checked);
            let wanted = state
                .checked
                .values()
                .find_map(|checked| checked.interface.clone());
            if wanted != state.interface {
                socket.bind_device(wanted.as_ref().map(String::as_bytes))?;
                self.bound.store(wanted.is_some(), Ordering::Relaxed);
                state.interface = wanted;
            }
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const TUN: u32 = 7;
        const WAN: u32 = 2;
        const OTHER: u32 = 3;

        /// Routes `(destination, interface)`; a bound lookup succeeds on `bound`.
        struct Table {
            routed: Option<u32>,
            defaults: Vec<u32>,
            bound: Vec<u32>,
            /// Default routes go through a gateway; `bound` answers use it.
            gateway: (bool, bool),
            asked_defaults: usize,
        }

        impl Routes for Table {
            fn route(&mut self, query: &Query) -> io::Result<Result<Route, i32>> {
                let interface = match query.interface {
                    Some(interface) => Some(interface).filter(|i| self.bound.contains(i)),
                    None => self.routed,
                };
                let gateway = self.gateway.1;
                Ok(interface
                    .map(|interface| Route {
                        interface,
                        source: None,
                        gateway,
                    })
                    .ok_or(libc::EHOSTUNREACH))
            }

            fn default_routes(&mut self, _: bool) -> io::Result<Vec<DefaultRoute>> {
                self.asked_defaults += 1;
                let gateway = self.gateway.0;
                Ok(self
                    .defaults
                    .iter()
                    .map(|&interface| DefaultRoute { interface, gateway })
                    .collect())
            }
        }

        fn query() -> Query {
            Query {
                destination: IpAddr::from([203, 0, 113, 10]),
                source: None,
                protocol: 6,
                source_port: 0,
                destination_port: 80,
                mark: 0,
                interface: None,
            }
        }

        fn chosen(routed: Option<u32>, defaults: &[u32], bound: &[u32]) -> (Choice, usize) {
            let mut table = Table {
                routed,
                defaults: defaults.to_vec(),
                bound: bound.to_vec(),
                gateway: (false, false),
                asked_defaults: 0,
            };
            let choice = choose(query(), &[TUN, 9], &mut table).unwrap();
            (choice, table.asked_defaults)
        }

        #[test]
        fn only_a_route_into_an_own_tun_is_changed() {
            for routed in [WAN, OTHER] {
                assert_eq!(
                    chosen(Some(routed), &[WAN], &[WAN]),
                    (Choice::AsRouted { source: None }, 0)
                );
            }
            assert_eq!(
                chosen(None, &[WAN], &[WAN]),
                (
                    Choice::Unanswered {
                        errno: libc::EHOSTUNREACH
                    },
                    0
                )
            );
            assert_eq!(
                chosen(Some(TUN), &[9, WAN], &[WAN, 9]).0,
                Choice::Instead {
                    tun: TUN,
                    interface: WAN
                }
            );
            assert_eq!(
                chosen(Some(TUN), &[OTHER, WAN], &[WAN]).0,
                Choice::Instead {
                    tun: TUN,
                    interface: WAN
                }
            );
            for (defaults, bound) in [(&[][..], &[][..]), (&[9, TUN], &[9, TUN]), (&[WAN], &[])] {
                assert_eq!(
                    chosen(Some(TUN), defaults, bound).0,
                    Choice::Refused { tun: TUN }
                );
            }
        }

        #[test]
        fn a_bound_answer_that_passes_over_the_gateway_is_not_taken() {
            for (gateway, taken) in [
                ((true, true), true),
                // A link without a gateway, such as PPPoE or a tunnel.
                ((false, false), true),
                ((true, false), false),
            ] {
                let mut table = Table {
                    routed: Some(TUN),
                    defaults: vec![WAN],
                    bound: vec![WAN],
                    gateway,
                    asked_defaults: 0,
                };
                let choice = choose(query(), &[TUN], &mut table).unwrap();
                assert_eq!(
                    choice,
                    if taken {
                        Choice::Instead {
                            tun: TUN,
                            interface: WAN,
                        }
                    } else {
                        Choice::Refused { tun: TUN }
                    }
                );
            }
        }

        #[test]
        fn a_refusing_route_is_waited_for_and_a_server_that_is_down_is_not() {
            let dial = |refused| Dial {
                query: query(),
                refused,
            };
            let kernel = |errno| Some(Refusal::Kernel(errno));
            let waits = |dials: &[Dial]| awaited(dials).map(|(_, refusal)| refusal);
            assert_eq!(waits(&[]), None);
            assert_eq!(waits(&[dial(None)]), None);
            for errno in [libc::EHOSTUNREACH, libc::EACCES, libc::EINVAL] {
                assert_eq!(waits(&[dial(None), dial(kernel(errno))]), kernel(errno));
            }
            assert_eq!(waits(&[dial(Some(Refusal::Loop))]), Some(Refusal::Loop));
            let none = kernel(libc::ENETUNREACH);
            assert_eq!(waits(&[dial(none)]), none);
            assert_eq!(waits(&[dial(none), dial(None)]), None);
        }

        #[test]
        fn only_the_whole_tuple_of_a_live_dial_is_taken_for_a_returned_one() {
            let at = |address: &str| address.parse::<SocketAddr>().unwrap();
            // An address of its own, so that no other test touches these flows.
            let (local, destination) = (at("192.0.2.1:4000"), at("192.0.2.200:443"));
            let insert = || OwnFlow::insert(&mut FLOWS.lock(), Protocol::Tcp, local, destination);
            let own = insert();
            assert!(returned_tcp(local, destination));
            assert!(returned_tcp(at("[::ffff:192.0.2.1]:4000"), destination));
            // A masqueraded client can share the address or the port, not both.
            assert!(!returned_tcp(at("192.0.2.1:4001"), destination));
            assert!(!returned_tcp(at("172.18.0.1:4000"), destination));
            assert!(!returned_tcp(local, at("192.0.2.200:80")));
            assert!(!returned_udp(local, destination));
            drop(own);
            assert!(!returned_tcp(local, destination));

            insert().keep_for(Duration::from_secs(60));
            assert!(returned_tcp(local, destination));
            let other = at("192.0.2.201:443");
            let flow = OwnFlow::insert(&mut FLOWS.lock(), Protocol::Udp, local, other);
            flow.keep_for(Duration::ZERO);
            assert!(!returned_udp(local, other));
        }

        #[test]
        fn a_descriptor_that_is_no_tun_is_not_registered() {
            use std::os::fd::AsRawFd;
            let (socket, _peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
            assert!(register_tun(socket.as_raw_fd()).is_none());
        }

        #[test]
        fn the_kernel_answers_lookups_and_lists_no_loopback_default() {
            let mut netlink = open_netlink().unwrap();
            let loopback = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
            let query = Query {
                destination: IpAddr::from([127, 0, 0, 1]),
                source: None,
                protocol: Protocol::Udp.number(),
                source_port: 4000,
                destination_port: 53,
                mark: 0,
                interface: None,
            };
            let route = netlink.route(&query).unwrap().unwrap();
            assert_eq!(route.interface, loopback);
            assert_eq!(route.source, Some(query.destination));
            let defaults = netlink.default_routes(false).unwrap();
            assert!(defaults.iter().all(|route| route.interface != loopback));
        }

        #[test]
        #[ignore = "prints the cost of one lookup"]
        fn lookup_cost() {
            let mut netlink = open_netlink().unwrap();
            for destination in ["127.0.0.1", "203.0.113.10", "2001:db8::1"] {
                let query = Query {
                    destination: destination.parse().unwrap(),
                    source: None,
                    protocol: Protocol::Tcp.number(),
                    source_port: 0,
                    destination_port: 443,
                    mark: 0,
                    interface: None,
                };
                let started = Instant::now();
                for _ in 0..100_000 {
                    let _ = netlink.route(&query).unwrap();
                }
                println!(
                    "{destination}: {:.2} us, answer {:?}",
                    started.elapsed().as_secs_f64() * 10.0,
                    netlink.route(&query).unwrap()
                );
            }
        }
    }
}
