//! What the loop guard asks over raw netlink sockets, two requests for routes
//! and one for connection tracking, and the route and link changes it waits for.
//!
//! Only what Linux 3.x and 4.x routers understand is required: a kernel that
//! does not know an attribute ignores it, and one that refuses a request with
//! the optional attributes is asked again without them.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

const HEADER: usize = 16;
const ROUTE_MESSAGE: usize = 12;

const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
const RTA_GATEWAY: u16 = 5;
const RTA_PREFSRC: u16 = 7;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;
const RTA_MARK: u16 = 16;
const RTA_IP_PROTO: u16 = 27;
const RTA_SPORT: u16 = 28;
const RTA_DPORT: u16 = 29;
const RTA_VIA: u16 = 18;

/// `RTMGRP_LINK`, `RTMGRP_IPV4_ROUTE` and `RTMGRP_IPV6_ROUTE`
const CHANGES: u32 = 1 | 0x40 | 0x400;

const TABLE_DEFAULT: u32 = 253;
const TABLE_MAIN: u32 = 254;
const UNICAST: u8 = 1;
/// `RTNH_F_DEAD | RTNH_F_LINKDOWN`
const UNUSABLE: u8 = 1 | 16;

const CTNETLINK: u16 = 1 << 8;
/// `IPCTNL_MSG_CT_NEW` and `IPCTNL_MSG_CT_GET`
const CT_NEW: u16 = CTNETLINK;
const CT_GET: u16 = CTNETLINK | 1;
/// `struct nfgenmsg { u8 family; u8 version; u16 resource; }`
const NETFILTER_MESSAGE: usize = 4;
const NESTED: u16 = 0x8000;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;

/// What a route lookup is told about one dial.
#[derive(Clone, Copy, Debug)]
pub(super) struct Query {
    pub destination: IpAddr,
    pub source: Option<IpAddr>,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
    pub mark: u32,
    /// The interface the dial is bound to.
    pub interface: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Route {
    pub interface: u32,
    pub source: Option<IpAddr>,
    /// The route goes through a gateway.
    pub gateway: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DefaultRoute {
    pub interface: u32,
    pub gateway: bool,
}

pub(super) struct Netlink {
    socket: OwnedFd,
    sequence: u32,
}

impl Netlink {
    pub(super) fn open() -> io::Result<Self> {
        Self::open_protocol(libc::NETLINK_ROUTE)
    }

    pub(super) fn open_conntrack() -> io::Result<Self> {
        Self::open_protocol(libc::NETLINK_NETFILTER)
    }

    fn open_protocol(protocol: libc::c_int) -> io::Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                protocol,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // The kernel answers inside `send`; the limit only keeps a surprise from hanging a dial.
        socket2::SockRef::from(&socket)
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))?;
        Ok(Self {
            socket,
            sequence: 0,
        })
    }

    /// The route the kernel would take, or the error number it gives instead.
    pub(super) fn route(&mut self, query: &Query) -> io::Result<Result<Route, i32>> {
        match self.ask_route(query, true)? {
            Err(libc::EINVAL | libc::EOPNOTSUPP | libc::ERANGE) => self.ask_route(query, false),
            answer => Ok(answer),
        }
    }

    fn ask_route(&mut self, query: &Query, detailed: bool) -> io::Result<Result<Route, i32>> {
        self.sequence = self.sequence.wrapping_add(1);
        self.send(&route_request(query, detailed, self.sequence))?;
        let mut buffer = [0u8; 4096];
        loop {
            let length = self.receive(&mut buffer)?;
            for (kind, sequence, body) in messages(&buffer[..length]) {
                if sequence != self.sequence {
                    continue;
                }
                return match i32::from(kind) {
                    libc::NLMSG_ERROR => Ok(Err(body
                        .first_chunk()
                        .map_or(libc::EIO, |code| -i32::from_ne_bytes(*code)))),
                    _ if kind == libc::RTM_NEWROUTE => Ok(parse_answer(body).ok_or(0)),
                    _ => Err(io::Error::other("unexpected route answer")),
                };
            }
        }
    }

    /// The address the tracked connection that `source` to `destination`
    /// belongs to came from, before any source translation. `None` when the
    /// kernel tracks no such connection.
    pub(super) fn original_source(
        &mut self,
        protocol: u8,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> io::Result<Option<SocketAddr>> {
        self.sequence = self.sequence.wrapping_add(1);
        self.send(&conntrack_request(
            protocol,
            source,
            destination,
            self.sequence,
        ))?;
        let mut buffer = [0u8; 4096];
        loop {
            let length = self.receive(&mut buffer)?;
            if let Some((kind, _, body)) =
                messages(&buffer[..length]).find(|(_, sequence, _)| *sequence == self.sequence)
            {
                return Ok((kind == CT_NEW).then(|| parse_original(body)).flatten());
            }
        }
    }

    /// The default routes of the main and default tables, best first.
    pub(super) fn default_routes(&mut self, ipv6: bool) -> io::Result<Vec<DefaultRoute>> {
        self.sequence = self.sequence.wrapping_add(1);
        let mut request = header(
            libc::RTM_GETROUTE,
            (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16,
            self.sequence,
        );
        let mut message = [0u8; ROUTE_MESSAGE];
        message[0] = family(ipv6);
        request.extend_from_slice(&message);
        finish(&mut request);
        self.send(&request)?;

        let mut found = Vec::new();
        let mut buffer = vec![0u8; 32 * 1024];
        loop {
            let length = self.receive(&mut buffer)?;
            for (kind, sequence, body) in messages(&buffer[..length]) {
                if sequence != self.sequence {
                    continue;
                }
                match i32::from(kind) {
                    libc::NLMSG_DONE => {
                        found.sort_by_key(|found: &Found| (found.table_rank, found.metric));
                        return Ok(found.into_iter().map(|found| found.route).collect());
                    }
                    libc::NLMSG_ERROR => return Err(io::Error::other("route dump refused")),
                    _ if kind == libc::RTM_NEWROUTE => parse_default(body, &mut found),
                    _ => {}
                }
            }
        }
    }

    fn send(&self, request: &[u8]) -> io::Result<()> {
        // Without an address a netlink datagram goes to the kernel.
        let sent = unsafe {
            libc::send(
                self.socket.as_raw_fd(),
                request.as_ptr().cast(),
                request.len(),
                0,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let length = unsafe {
                libc::recv(
                    self.socket.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            if length > 0 {
                return Ok(length as usize);
            }
            let error = if length == 0 {
                io::ErrorKind::UnexpectedEof.into()
            } else {
                io::Error::last_os_error()
            };
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

fn family(ipv6: bool) -> u8 {
    if ipv6 {
        libc::AF_INET6 as u8
    } else {
        libc::AF_INET as u8
    }
}

pub(super) fn header(kind: u16, flags: u16, sequence: u32) -> Vec<u8> {
    let mut message = Vec::with_capacity(128);
    message.extend_from_slice(&0u32.to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(&flags.to_ne_bytes());
    message.extend_from_slice(&sequence.to_ne_bytes());
    message.extend_from_slice(&0u32.to_ne_bytes());
    message
}

pub(super) fn finish(message: &mut [u8]) {
    let length = (message.len() as u32).to_ne_bytes();
    message[..4].copy_from_slice(&length);
}

pub(super) fn attribute(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
    message.extend_from_slice(&(value.len() as u16 + 4).to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(value);
    message.resize(message.len().next_multiple_of(4), 0);
}

pub(super) fn address_bytes(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

pub(super) fn address_from(bytes: &[u8]) -> Option<IpAddr> {
    if let Ok(octets) = <[u8; 4]>::try_from(bytes) {
        Some(Ipv4Addr::from(octets).into())
    } else {
        <[u8; 16]>::try_from(bytes)
            .ok()
            .map(|octets| Ipv6Addr::from(octets).into())
    }
}

fn route_request(query: &Query, detailed: bool, sequence: u32) -> Vec<u8> {
    let mut request = header(libc::RTM_GETROUTE, libc::NLM_F_REQUEST as u16, sequence);
    let bits = if query.destination.is_ipv6() { 128 } else { 32 };
    let source = query.source.filter(|_| detailed);
    let mut message = [0u8; ROUTE_MESSAGE];
    message[0] = family(query.destination.is_ipv6());
    message[1] = bits;
    message[2] = if source.is_some() { bits } else { 0 };
    request.extend_from_slice(&message);
    attribute(&mut request, RTA_DST, &address_bytes(query.destination));
    if let Some(interface) = query.interface {
        attribute(&mut request, RTA_OIF, &interface.to_ne_bytes());
    }
    if detailed {
        if let Some(source) = source {
            attribute(&mut request, RTA_SRC, &address_bytes(source));
        }
        if query.mark != 0 {
            attribute(&mut request, RTA_MARK, &query.mark.to_ne_bytes());
        }
        attribute(&mut request, RTA_IP_PROTO, &[query.protocol]);
        if query.source_port != 0 {
            attribute(&mut request, RTA_SPORT, &query.source_port.to_be_bytes());
        }
        attribute(
            &mut request,
            RTA_DPORT,
            &query.destination_port.to_be_bytes(),
        );
    }
    finish(&mut request);
    request
}

/// Asks for the connection whose replies go from `destination` to `source`.
fn conntrack_request(
    protocol: u8,
    source: SocketAddr,
    destination: SocketAddr,
    sequence: u32,
) -> Vec<u8> {
    let mut request = header(CT_GET, libc::NLM_F_REQUEST as u16, sequence);
    request.extend_from_slice(&[family(destination.is_ipv6()), 0, 0, 0]);
    let (from, to) = if destination.is_ipv6() {
        (CTA_IP_V6_SRC, CTA_IP_V6_DST)
    } else {
        (CTA_IP_V4_SRC, CTA_IP_V4_DST)
    };
    let mut ip = Vec::new();
    attribute(&mut ip, from, &address_bytes(destination.ip()));
    attribute(&mut ip, to, &address_bytes(source.ip()));
    let mut ports = Vec::new();
    attribute(&mut ports, CTA_PROTO_NUM, &[protocol]);
    attribute(
        &mut ports,
        CTA_PROTO_SRC_PORT,
        &destination.port().to_be_bytes(),
    );
    attribute(&mut ports, CTA_PROTO_DST_PORT, &source.port().to_be_bytes());
    let mut tuple = Vec::new();
    attribute(&mut tuple, CTA_TUPLE_IP | NESTED, &ip);
    attribute(&mut tuple, CTA_TUPLE_PROTO | NESTED, &ports);
    attribute(&mut request, CTA_TUPLE_REPLY | NESTED, &tuple);
    finish(&mut request);
    request
}

fn nested(data: &[u8], wanted: u16) -> Option<&[u8]> {
    attributes(data).find_map(|(kind, value)| (kind == wanted).then_some(value))
}

fn parse_original(body: &[u8]) -> Option<SocketAddr> {
    let tuple = nested(body.get(NETFILTER_MESSAGE..)?, CTA_TUPLE_ORIG)?;
    let ip = nested(tuple, CTA_TUPLE_IP)?;
    let address = nested(ip, CTA_IP_V4_SRC).or_else(|| nested(ip, CTA_IP_V6_SRC))?;
    let port = nested(nested(tuple, CTA_TUPLE_PROTO)?, CTA_PROTO_SRC_PORT)?;
    Some(SocketAddr::new(
        address_from(address)?,
        u16::from_be_bytes(*port.first_chunk()?),
    ))
}

/// Splits a datagram into `(type, sequence, body)`.
pub(super) fn messages(mut data: &[u8]) -> impl Iterator<Item = (u16, u32, &[u8])> {
    std::iter::from_fn(move || {
        let length = u32::from_ne_bytes(*data.first_chunk()?) as usize;
        if length < HEADER || length > data.len() {
            return None;
        }
        let kind = u16::from_ne_bytes([data[4], data[5]]);
        let sequence = u32::from_ne_bytes(*data[8..].first_chunk()?);
        let body = &data[HEADER..length];
        data = &data[length.next_multiple_of(4).min(data.len())..];
        Some((kind, sequence, body))
    })
}

pub(super) fn attributes(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let length = usize::from(u16::from_ne_bytes(*data.first_chunk()?));
        if length < 4 || length > data.len() {
            return None;
        }
        // The top bits say that a value is nested or in network order.
        let kind = u16::from_ne_bytes([data[2], data[3]]) & 0x3fff;
        let value = &data[4..length];
        data = &data[length.next_multiple_of(4).min(data.len())..];
        Some((kind, value))
    })
}

fn number(value: &[u8]) -> Option<u32> {
    value.first_chunk().map(|bytes| u32::from_ne_bytes(*bytes))
}

fn parse_answer(body: &[u8]) -> Option<Route> {
    let mut route = Route::default();
    for (kind, value) in attributes(body.get(ROUTE_MESSAGE..)?) {
        match kind {
            RTA_OIF => route.interface = number(value)?,
            RTA_PREFSRC => route.source = address_from(value),
            RTA_GATEWAY | RTA_VIA => route.gateway = true,
            _ => {}
        }
    }
    (route.interface != 0).then_some(route)
}

struct Found {
    table_rank: u8,
    metric: u32,
    route: DefaultRoute,
}

fn has_gateway(data: &[u8]) -> bool {
    attributes(data).any(|(kind, _)| matches!(kind, RTA_GATEWAY | RTA_VIA))
}

fn parse_default(body: &[u8], found: &mut Vec<Found>) {
    let Some(message) = body.first_chunk::<ROUTE_MESSAGE>() else {
        return;
    };
    let (prefix_length, kind) = (message[1], message[7]);
    // `rtm_flags` is a `u32` of the host's byte order.
    let flags = u32::from_ne_bytes([message[8], message[9], message[10], message[11]]);
    if prefix_length != 0 || kind != UNICAST {
        return;
    }
    let mut table = u32::from(message[4]);
    let mut metric = 0;
    let mut interfaces = Vec::new();
    let gateway = has_gateway(&body[ROUTE_MESSAGE..]);
    for (kind, value) in attributes(&body[ROUTE_MESSAGE..]) {
        match kind {
            RTA_TABLE => table = number(value).unwrap_or(table),
            RTA_PRIORITY => metric = number(value).unwrap_or(0),
            RTA_OIF if flags & u32::from(UNUSABLE) == 0 => interfaces
                .extend(number(value).map(|interface| DefaultRoute { interface, gateway })),
            RTA_MULTIPATH => {
                let mut next = value;
                // struct rtnexthop { u16 length; u8 flags; u8 hops; i32 interface }
                while let Some(hop) = next.first_chunk::<8>() {
                    let length = usize::from(u16::from_ne_bytes([hop[0], hop[1]]));
                    if hop[2] & UNUSABLE == 0 {
                        let attributes = next.get(8..length).unwrap_or_default();
                        interfaces.extend(number(&hop[4..]).map(|interface| DefaultRoute {
                            interface,
                            gateway: has_gateway(attributes),
                        }));
                    }
                    if length < 8 || length > next.len() {
                        break;
                    }
                    next = &next[length.next_multiple_of(4).min(next.len())..];
                }
            }
            _ => {}
        }
    }
    let table_rank = match table {
        TABLE_MAIN => 0,
        TABLE_DEFAULT => 1,
        _ => return,
    };
    found.extend(interfaces.into_iter().map(|route| Found {
        table_rank,
        metric,
        route,
    }));
}

/// Announces that links or routes changed. The messages are not read for their
/// content: whoever waits asks the kernel again.
pub(super) struct Changes(tokio::io::unix::AsyncFd<OwnedFd>);

impl Changes {
    /// Every change from now on is kept until [`Changes::next`] takes it.
    pub(super) fn subscribe() -> io::Result<Self> {
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        address.nl_groups = CHANGES;
        let bound = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&raw const address).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bound < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the `AsyncFd` owns the descriptor, which stays open with it.
        let socket = unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(socket, tokio::io::Interest::READABLE)
        };
        Ok(Self(socket.map_err(io::Error::from)?))
    }

    /// Returns once something changed since the last call, or may have: a full
    /// buffer loses messages, which counts as a change.
    pub(super) async fn next(&self) -> io::Result<()> {
        loop {
            let mut ready = self.0.readable().await?;
            let mut changed = false;
            let mut buffer = [0u8; 4096];
            // Bounded, so that a host adding routes without a pause is still answered.
            for _ in 0..1024 {
                let length = unsafe {
                    libc::recv(
                        self.0.as_raw_fd(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                        0,
                    )
                };
                if length >= 0 {
                    changed = true;
                    continue;
                }
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::ENOBUFS) => changed = true,
                    Some(libc::EINTR) => {}
                    Some(libc::EAGAIN) => {
                        ready.clear_ready();
                        break;
                    }
                    _ => return Err(error),
                }
            }
            if changed {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(destination: &str) -> Query {
        Query {
            destination: destination.parse().unwrap(),
            source: None,
            protocol: libc::IPPROTO_TCP as u8,
            source_port: 0,
            destination_port: 443,
            mark: 7,
            interface: None,
        }
    }

    fn sent(request: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let (kind, _, body) = messages(request).next().unwrap();
        assert_eq!(kind, libc::RTM_GETROUTE);
        attributes(&body[ROUTE_MESSAGE..])
            .map(|(kind, value)| (kind, value.to_vec()))
            .collect()
    }

    #[test]
    fn a_lookup_carries_the_dial_and_can_be_repeated_without_the_optional_part() {
        let detailed = sent(&route_request(&query("203.0.113.10"), true, 1));
        assert_eq!(
            detailed,
            [
                (RTA_DST, vec![203, 0, 113, 10]),
                (RTA_MARK, 7u32.to_ne_bytes().to_vec()),
                (RTA_IP_PROTO, vec![6]),
                (RTA_DPORT, vec![1, 187]),
            ]
        );
        let plain = sent(&route_request(&query("2001:db8::1"), false, 1));
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0].1.len(), 16);
    }

    fn route(prefix_length: u8, kind: u8, flags: u8, table: u8, extra: &[(u16, u32)]) -> Vec<u8> {
        let mut body = vec![0u8; ROUTE_MESSAGE];
        body[1] = prefix_length;
        body[4] = table;
        body[7] = kind;
        body[8..12].copy_from_slice(&u32::from(flags).to_ne_bytes());
        for (kind, value) in extra {
            attribute(&mut body, *kind, &value.to_ne_bytes());
        }
        body
    }

    #[test]
    fn only_usable_default_routes_of_the_main_tables_are_taken_best_first() {
        let main = TABLE_MAIN as u8;
        let mut found = Vec::new();
        for body in [
            route(0, UNICAST, 0, main, &[(RTA_OIF, 3), (RTA_PRIORITY, 100)]),
            route(24, UNICAST, 0, main, &[(RTA_OIF, 4)]),
            route(0, 7, 0, main, &[(RTA_OIF, 5)]),
            route(0, UNICAST, 16, main, &[(RTA_OIF, 6)]),
            route(0, UNICAST, 0, 100, &[(RTA_OIF, 7)]),
            route(0, UNICAST, 0, main, &[(RTA_OIF, 8), (RTA_PRIORITY, 5)]),
            route(0, UNICAST, 0, TABLE_DEFAULT as u8, &[(RTA_OIF, 9)]),
        ] {
            parse_default(&body, &mut found);
        }
        parse_default(
            &route(
                0,
                UNICAST,
                0,
                main,
                &[(RTA_OIF, 10), (RTA_GATEWAY, 1), (RTA_PRIORITY, 200)],
            ),
            &mut found,
        );
        found.sort_by_key(|found| (found.table_rank, found.metric));
        let order: Vec<(u32, bool)> = found
            .iter()
            .map(|found| (found.route.interface, found.route.gateway))
            .collect();
        assert_eq!(order, [(8, false), (3, false), (10, true), (9, false)]);
    }

    #[test]
    fn a_conntrack_question_is_answered_with_the_untranslated_source() {
        let source: SocketAddr = "172.18.0.1:4000".parse().unwrap();
        let destination: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let request = conntrack_request(17, source, destination, 1);
        let (kind, _, body) = messages(&request).next().unwrap();
        assert_eq!(kind, CT_GET);
        let reply = nested(&body[NETFILTER_MESSAGE..], CTA_TUPLE_REPLY).unwrap();
        let ip = nested(reply, CTA_TUPLE_IP).unwrap();
        assert_eq!(nested(ip, CTA_IP_V4_SRC), Some(&[203, 0, 113, 10][..]));
        assert_eq!(nested(ip, CTA_IP_V4_DST), Some(&[172, 18, 0, 1][..]));
        // An answer carries the same shape as its original direction.
        let mut answer = body[..NETFILTER_MESSAGE].to_vec();
        attribute(&mut answer, CTA_TUPLE_ORIG | NESTED, reply);
        assert_eq!(parse_original(&answer), Some(destination));
        assert_eq!(parse_original(&answer[..NETFILTER_MESSAGE]), None);
    }

    #[test]
    fn truncated_messages_end_the_walk() {
        assert_eq!(messages(&[200, 0, 0, 0, 1, 0]).count(), 0);
        assert_eq!(attributes(&[9, 0, 1, 0, 1]).count(), 0);
        assert_eq!(parse_answer(&[0; 4]), None);
    }
}
