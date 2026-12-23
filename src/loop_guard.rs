//! Keeps a connection that shoes dials without a tunnel out of shoes' own TUN.
//!
//! A route into the TUN applies to shoes' own sockets too. Such a dial arrives
//! as a new TUN connection, is dialed again, and so on until the process runs
//! out of memory or descriptors. Before an unbound dial the kernel is asked
//! which interface the destination would leave by. Only when that is a TUN of
//! this process is the socket bound to the interface of the default route, or
//! the dial refused when there is none. Everything else is routed as before.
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

    pub(crate) fn udp(
        _socket: socket2::SockRef<'_>,
        _destination: SocketAddr,
        _bound: bool,
    ) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn udp_interface(
        _destination: SocketAddr,
        _mark: u32,
    ) -> io::Result<Option<String>> {
        Ok(None)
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
    use std::os::fd::RawFd;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use parking_lot::Mutex;
    use tokio::net::{TcpSocket, TcpStream};

    use super::REFUSAL;
    use super::netlink::{Netlink, Query, Route};

    /// How long the default routes and the answers for a long-lived socket are reused.
    const REUSE: Duration = Duration::from_secs(1);
    /// At most one line of each kind in this time.
    const QUIET: Duration = Duration::from_secs(10);

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

    static BOUND: Limited = Limited::new();
    static REFUSED: Limited = Limited::new();

    struct State {
        /// One entry for each running TUN server.
        tuns: Vec<u32>,
        netlink: Option<Netlink>,
        /// IPv4, IPv6
        defaults: [Option<(Instant, Vec<u32>)>; 2],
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
        REFUSED.log(log::Level::Warn, format_args!("{message}"));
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
            log::warn!(
                "Cannot find the interface of the TUN: {}; direct connections are not kept out of it",
                io::Error::last_os_error()
            );
            return None;
        }
        let mut state = STATE.lock();
        if state.netlink.is_none() {
            match open_netlink() {
                Ok(netlink) => state.netlink = Some(netlink),
                Err(error) => log::warn!(
                    "Cannot read the routing table: {error}; direct connections are not kept out of the TUN"
                ),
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
        netlink.route(&Query {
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
        fn route(&mut self, query: &Query) -> io::Result<Option<Route>>;
        fn default_routes(&mut self, ipv6: bool) -> io::Result<Vec<u32>>;
    }

    struct Kernel<'a> {
        netlink: &'a mut Netlink,
        defaults: &'a mut [Option<(Instant, Vec<u32>)>; 2],
    }

    impl Routes for Kernel<'_> {
        fn route(&mut self, query: &Query) -> io::Result<Option<Route>> {
            self.netlink.route(query)
        }

        fn default_routes(&mut self, ipv6: bool) -> io::Result<Vec<u32>> {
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
        /// The kernel's own route serves; it is left to choose it.
        AsRouted,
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
        // No answer means no route: the dial fails by itself and cannot come back.
        let Some(found) = routes.route(&query)? else {
            return Ok(Choice::AsRouted);
        };
        let tun = found.interface;
        if !tuns.contains(&tun) {
            return Ok(Choice::AsRouted);
        }
        if query.interface.is_none() {
            for interface in routes.default_routes(query.destination.is_ipv6())? {
                if tuns.contains(&interface) {
                    continue;
                }
                let bound = Query {
                    interface: Some(interface),
                    ..query
                };
                if routes
                    .route(&bound)?
                    .is_some_and(|route| route.interface == interface)
                {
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

    /// The interface an unbound dial has to be bound to, `None` to leave it alone.
    fn interface_for(
        protocol: Protocol,
        destination: SocketAddr,
        source_port: u16,
        mark: u32,
    ) -> io::Result<Option<String>> {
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
                return Ok(None);
            };
            choose(query, tuns, &mut Kernel { netlink, defaults })
        };
        let destination = SocketAddr::new(ip, destination.port());
        match choice {
            Ok(Choice::AsRouted) => Ok(None),
            Ok(Choice::Instead { tun, interface }) => {
                let (tun, interface) = (name(tun), name(interface));
                BOUND.log(
                    log::Level::Info,
                    format_args!(
                        "The route to {destination} ({protocol}) leads into shoes' own TUN {tun}; dialing it through {interface}"
                    ),
                );
                Ok(Some(interface))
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

    /// Connects `socket`; `bound` says that the configuration bound it to an interface.
    pub(crate) async fn connect(
        socket: TcpSocket,
        destination: SocketAddr,
        bound: bool,
    ) -> io::Result<TcpStream> {
        if !bound && active() {
            let mark = socket2::SockRef::from(&socket).mark()?;
            if let Some(interface) = interface_for(Protocol::Tcp, destination, 0, mark)? {
                socket.bind_device(Some(interface.as_bytes()))?;
            }
        }
        socket.connect(destination).await
    }

    /// Checks an unconnected or not yet connected UDP socket that sends to `destination` alone.
    pub(crate) fn udp(
        socket: socket2::SockRef<'_>,
        destination: SocketAddr,
        bound: bool,
    ) -> io::Result<()> {
        if bound || !active() {
            return Ok(());
        }
        let port = socket.local_addr()?.as_socket().map_or(0, |a| a.port());
        if let Some(interface) = interface_for(Protocol::Udp, destination, port, socket.mark()?)? {
            socket.bind_device(Some(interface.as_bytes()))?;
        }
        Ok(())
    }

    /// The interface a QUIC connection needs a socket of its own on.
    pub(crate) fn udp_interface(destination: SocketAddr, mark: u32) -> io::Result<Option<String>> {
        if !active() {
            return Ok(None);
        }
        interface_for(Protocol::Udp, destination, 0, mark)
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
        checked: HashMap<SocketAddr, (Instant, Option<String>)>,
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
                .is_some_and(|(read, _)| read.elapsed() < REUSE)
            {
                return Ok(());
            }
            let interface = if active() {
                interface_for(Protocol::Udp, target, 0, socket.mark()?)?
            } else {
                None
            };
            state
                .checked
                .retain(|_, (read, _)| read.elapsed() < REUSE * 60);
            state.checked.insert(target, (Instant::now(), interface));
            let wanted = state
                .checked
                .values()
                .find_map(|(_, interface)| interface.clone());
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
            asked_defaults: usize,
        }

        impl Routes for Table {
            fn route(&mut self, query: &Query) -> io::Result<Option<Route>> {
                let interface = match query.interface {
                    Some(interface) => Some(interface).filter(|i| self.bound.contains(i)),
                    None => self.routed,
                };
                Ok(interface.map(|interface| Route {
                    interface,
                    source: None,
                }))
            }

            fn default_routes(&mut self, _: bool) -> io::Result<Vec<u32>> {
                self.asked_defaults += 1;
                Ok(self.defaults.clone())
            }
        }

        fn chosen(routed: Option<u32>, defaults: &[u32], bound: &[u32]) -> (Choice, usize) {
            let mut table = Table {
                routed,
                defaults: defaults.to_vec(),
                bound: bound.to_vec(),
                asked_defaults: 0,
            };
            let query = Query {
                destination: IpAddr::from([203, 0, 113, 10]),
                source: None,
                protocol: 6,
                source_port: 0,
                destination_port: 80,
                mark: 0,
                interface: None,
            };
            let choice = choose(query, &[TUN, 9], &mut table).unwrap();
            (choice, table.asked_defaults)
        }

        #[test]
        fn only_a_route_into_an_own_tun_is_changed() {
            for routed in [None, Some(WAN), Some(OTHER)] {
                assert_eq!(chosen(routed, &[WAN], &[WAN]), (Choice::AsRouted, 0));
            }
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
            assert!(!netlink.default_routes(false).unwrap().contains(&loopback));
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
                    netlink.route(&query).unwrap();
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
