//! Shared by the VPN tests: a connector with a route to dial, and the far side of a server double.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use parking_lot::Mutex;
use smoltcp::iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::{HardwareAddress, IpCidr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::tunnel::Connector;
use crate::address::{NetLocation, ResolvedLocation};
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncReadMessage, AsyncStream, AsyncWriteMessage,
};
use crate::client_proxy_selector::{ClientProxySelector, ConnectDecision};
use crate::config::{ResolvedClientConfig, ResolvedClientProxyConfig, ResolvedConfig};
use crate::network_tasks::NetworkLifetime;
use crate::resolver::{NativeResolver, Resolver};
use crate::tcp::carrier_dialer::{CarrierDialer, RouteKey};
use crate::tcp::proxy_connector::ProxyConnector;
use crate::tcp::tcp_client_handler_factory::create_tcp_client_proxy_selector;

pub const ECHO_PORT: u16 = 7;
/// The far side answers DNS here: a VPN server gives its own address as the DNS server, as a
/// router does.
pub const DNS_PORT: u16 = 53;
/// The far side's answer to every A question.
pub const DNS_ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 99);

/// The reply to a DNS query: [`DNS_ANSWER`] for an A question, no records for any other.
fn dns_reply(query: &[u8]) -> Vec<u8> {
    let mut end = 12;
    while end < query.len() && query[end] != 0 {
        end += 1 + query[end] as usize;
    }
    let question_end = end + 5;
    let mut reply = query[..question_end].to_vec();
    reply[2] |= 0x80;
    reply[3] = 0x80;
    reply[8..12].fill(0);
    if query[end + 1..end + 3] == [0, 1] {
        reply[6..8].copy_from_slice(&1u16.to_be_bytes());
        reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        reply.extend_from_slice(&DNS_ANSWER.octets());
    } else {
        reply[6..8].fill(0);
    }
    reply
}

/// An A question for `a.test`.
pub fn dns_query() -> Vec<u8> {
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(b"\x01a\x04test\x00\x00\x01\x00\x01");
    query
}

/// The address in a reply to [`dns_query`].
pub fn dns_answer(reply: &[u8]) -> Ipv4Addr {
    assert_eq!(reply[..2], [0x12, 0x34], "the reply answers the query");
    let at = reply.len() - 4;
    Ipv4Addr::new(reply[at], reply[at + 1], reply[at + 2], reply[at + 3])
}

/// Known-answer vectors, computed by the reference implementations.
pub mod kat {
    use serde_json::Value;

    pub fn vectors(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    /// The array under `key`, which every vector file uses for its cases.
    pub fn cases<'a>(vectors: &'a Value, key: &str) -> &'a [Value] {
        vectors[key]
            .as_array()
            .unwrap_or_else(|| panic!("no array {key:?} in the vectors"))
    }

    pub fn hex(value: &Value) -> Vec<u8> {
        let text = value
            .as_str()
            .unwrap_or_else(|| panic!("{value} is not a hex string"));
        assert!(text.len().is_multiple_of(2), "odd-length hex {text:?}");
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    pub fn text(value: &Value) -> &str {
        value
            .as_str()
            .unwrap_or_else(|| panic!("{value} is not a string"))
    }
}

pub fn resolver() -> Arc<dyn Resolver> {
    Arc::new(NativeResolver::new())
}

pub fn location(ip: impl Into<IpAddr>, port: u16) -> ResolvedLocation {
    NetLocation::from_ip_addr(ip.into(), port).into()
}

pub fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + i / 251) as u8).collect()
}

fn now() -> smoltcp::time::Instant {
    static BASE: OnceLock<std::time::Instant> = OnceLock::new();
    let elapsed = BASE.get_or_init(std::time::Instant::now).elapsed();
    smoltcp::time::Instant::from_micros(elapsed.as_micros() as i64)
}

/// A self-signed certificate: a server's TLS settings, the DER, and the SHA-256 to pin.
pub fn certificate() -> (Arc<rustls::ServerConfig>, Vec<u8>, String) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let der = certified.cert.der().to_vec();
    let config = crate::rustls_config_util::try_create_server_config(
        certified.cert.pem().as_bytes(),
        certified.signing_key.serialize_pem().as_bytes(),
        vec![],
        &[],
        &[],
        &Default::default(),
    )
    .unwrap();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &der);
    let fingerprint = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    (Arc::new(config), der, fingerprint)
}

#[derive(Debug)]
struct Dialer {
    server: SocketAddr,
    key: RouteKey,
}

#[async_trait::async_trait]
impl CarrierDialer for Dialer {
    fn route_key(&self) -> &RouteKey {
        &self.key
    }

    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
        let stream = TcpStream::connect(self.server).await?;
        stream.set_nodelay(true)?;
        Ok(Box::new(stream))
    }
}

/// A first-hop connector on a network of its own.
pub struct Client {
    connector: Connector,
    dialer: Arc<dyn CarrierDialer>,
    network: Mutex<NetworkLifetime>,
}

impl Client {
    pub fn new(server: SocketAddr, protocol: ResolvedClientProxyConfig) -> Self {
        Self::with_resolver(server, protocol, resolver())
    }

    pub fn with_resolver(
        server: SocketAddr,
        protocol: ResolvedClientProxyConfig,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        let config = ResolvedClientConfig {
            address: NetLocation::from_ip_addr(server.ip(), server.port()),
            protocol,
            ..Default::default()
        };
        Self {
            connector: Connector::new(&config, resolver).unwrap().unwrap(),
            dialer: Arc::new(Dialer {
                server,
                key: RouteKey(vec![1]),
            }),
            network: Mutex::default(),
        }
    }

    pub async fn connect_tcp(&self, target: ResolvedLocation) -> io::Result<Box<dyn AsyncStream>> {
        let network = self.network.lock().clone();
        let connect = self
            .connector
            .connect_tcp_with_dialer(self.dialer.clone(), &target);
        Ok(network.scope(connect).await?.client_stream)
    }

    pub async fn connect_udp(
        &self,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let network = self.network.lock().clone();
        let connect = self
            .connector
            .connect_udp_with_dialer(self.dialer.clone(), target);
        network.scope(connect).await
    }

    /// Writes `payload` to an echo service and reads it back.
    pub async fn echo(&self, target: ResolvedLocation, payload: &[u8]) -> io::Result<()> {
        tcp_echo(&mut self.connect_tcp(target).await?, payload).await
    }

    pub fn alive(&self) -> bool {
        self.connector.alive()
    }

    pub async fn wait_until_dead(&self) {
        wait_for(|| !self.alive(), "the session did not end").await;
    }

    /// Drops the connector, leaving its network up.
    pub fn close(self) -> NetworkLifetime {
        self.network.into_inner()
    }

    pub fn network_changed(&self) {
        *self.network.lock() = NetworkLifetime::default();
    }
}

pub async fn wait_for(condition: impl Fn() -> bool, what: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

pub async fn tcp_echo(stream: &mut Box<dyn AsyncStream>, payload: &[u8]) -> io::Result<()> {
    let (mut read, mut write) = tokio::io::split(stream);
    let mut back = vec![0u8; payload.len()];
    let (written, read) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(
            async {
                write.write_all(payload).await?;
                write.flush().await
            },
            read.read_exact(&mut back),
        )
    })
    .await
    .expect("the echo did not come back in time");
    written?;
    read?;
    assert!(back == payload, "the echo came back altered");
    Ok(())
}

/// Exchanges a datagram with an echo service, sending again what got no answer.
pub async fn udp_echo(stream: &mut Box<dyn AsyncMessageStream>, payload: &[u8]) {
    assert_eq!(udp_exchange(stream, payload).await, payload);
}

/// Sends a datagram until one comes back, and returns that.
async fn udp_exchange(stream: &mut Box<dyn AsyncMessageStream>, payload: &[u8]) -> Vec<u8> {
    for _ in 0..40 {
        std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, payload))
            .await
            .unwrap();
        std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx))
            .await
            .unwrap();
        let mut buf = vec![0u8; 65535];
        let mut read_buf = ReadBuf::new(&mut buf);
        let read =
            std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_read_message(cx, &mut read_buf));
        if let Ok(read) = tokio::time::timeout(Duration::from_millis(250), read).await {
            read.unwrap();
            return read_buf.filled().to_vec();
        }
    }
    panic!("no reply arrived");
}

/// Asks [`dns_query`] at `target` over TCP, then over UDP, and returns both answers.
pub async fn lookup(client: &Client, target: ResolvedLocation) -> io::Result<[Ipv4Addr; 2]> {
    let query = dns_query();
    let mut stream = client.connect_tcp(target.clone()).await?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    stream.write_all(&framed).await?;
    stream.flush().await?;
    let reply = tokio::time::timeout(Duration::from_secs(20), async {
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let mut reply = vec![0u8; u16::from_be_bytes(len).into()];
        stream.read_exact(&mut reply).await?;
        io::Result::Ok(reply)
    })
    .await
    .expect("no DNS reply over TCP")?;
    let over_tcp = dns_answer(&reply);
    let mut datagrams = client.connect_udp(target).await?;
    let over_udp = dns_answer(&udp_exchange(&mut datagrams, &query).await);
    Ok([over_tcp, over_udp])
}

/// A selector built from configuration text whose one rule uses `chain`, as the server would.
pub fn selector(chain: serde_json::Value) -> ClientProxySelector {
    let yaml = serde_json::json!([{
        "address": "127.0.0.1:0",
        "protocol": {"type": "socks"},
        "rules": [{"mask": "0.0.0.0/0", "action": "allow", "client_chain": chain}],
    }]);
    let configs = serde_yaml::from_str(&yaml.to_string()).unwrap();
    let rules = crate::config::create_server_configs(configs)
        .unwrap()
        .configs
        .into_iter()
        .find_map(|config| match config {
            ResolvedConfig::Server(server) => Some(server.rules),
            _ => None,
        })
        .unwrap();
    create_tcp_client_proxy_selector(rules.into_vec(), resolver()).unwrap()
}

/// Echoes TCP and UDP through a selector.
pub async fn echo_through(selector: &ClientProxySelector, target: ResolvedLocation) {
    let resolver = resolver();
    let ConnectDecision::Allow {
        chain_group,
        remote_location,
    } = selector.judge(target, &resolver).await.unwrap()
    else {
        panic!("the rule allows everything");
    };
    let mut stream = chain_group
        .connect_tcp(remote_location.clone(), &resolver)
        .await
        .unwrap()
        .client_stream;
    tcp_echo(&mut stream, b"through the selector")
        .await
        .unwrap();
    let mut udp = chain_group
        .connect_udp_with_info(&resolver, remote_location, Default::default())
        .await
        .unwrap();
    udp_echo(&mut udp, b"udp through the selector").await;
}

/// A SOCKS5 proxy for IPv4 CONNECT, to put in front of a VPN. Counts connections.
pub async fn socks_proxy() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let connections = count.clone();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                client.read_exact(&mut head).await?;
                let mut methods = vec![0u8; usize::from(head[1])];
                client.read_exact(&mut methods).await?;
                client.write_all(&[5, 0]).await?;
                let mut request = [0u8; 10];
                client.read_exact(&mut request).await?;
                assert_eq!(request[..4], [5, 1, 0, 1]);
                let ip: [u8; 4] = request[4..8].try_into().unwrap();
                let port = u16::from_be_bytes([request[8], request[9]]);
                let mut server = TcpStream::connect(SocketAddr::from((ip, port))).await?;
                client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                tokio::io::copy_bidirectional(&mut client, &mut server).await
            });
        }
    });
    (address, count)
}

/// The network behind a VPN server: an interface at `addresses` echoing TCP
/// and UDP on [`ECHO_PORT`] and answering DNS on [`DNS_PORT`], whose packets go to `send`.
pub async fn far_side(
    mut ip_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    addresses: Vec<IpCidr>,
    send: impl Fn(&[u8]),
) {
    let mut device = Queue::default();
    let mut config = InterfaceConfig::new(HardwareAddress::Ip);
    config.random_seed = rand::random();
    let mut iface = Interface::new(config, &mut device, now());
    iface.update_ip_addrs(|addrs| {
        for address in addresses {
            addrs.push(address).unwrap();
        }
    });
    let mut sockets = SocketSet::new(vec![]);
    // With what a DNS connection has sent but not yet completed.
    let mut tcp: Vec<(SocketHandle, u16, Vec<u8>)> = Vec::new();
    let mut udp_handles = Vec::new();
    for (port, listeners) in [(ECHO_PORT, 16), (DNS_PORT, 2)] {
        for _ in 0..listeners {
            let mut socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; 256 * 1024]),
                tcp::SocketBuffer::new(vec![0; 256 * 1024]),
            );
            socket.listen(port).unwrap();
            tcp.push((sockets.add(socket), port, Vec::new()));
        }
        let mut socket = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 64 * 2048]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 64 * 2048]),
        );
        socket.bind(port).unwrap();
        udp_handles.push((sockets.add(socket), port));
    }
    let mut scratch = vec![0u8; 64 * 1024];

    loop {
        let at = now();
        iface.poll(at, &mut device, &mut sockets);
        for (handle, port, pending) in &mut tcp {
            let socket = sockets.get_mut::<tcp::Socket>(*handle);
            if *port == DNS_PORT {
                while let Ok(n @ 1..) = socket.recv_slice(&mut scratch) {
                    pending.extend_from_slice(&scratch[..n]);
                }
                while let [high, low, rest @ ..] = &pending[..]
                    && let len = u16::from_be_bytes([*high, *low]) as usize
                    && rest.len() >= len
                {
                    let reply = dns_reply(&rest[..len]);
                    socket
                        .send_slice(&(reply.len() as u16).to_be_bytes())
                        .unwrap();
                    socket.send_slice(&reply).unwrap();
                    pending.drain(..2 + len);
                }
            }
            while *port != DNS_PORT && socket.can_recv() && socket.can_send() {
                let room = socket.send_capacity() - socket.send_queue();
                let take = room.min(scratch.len());
                let n = socket.recv_slice(&mut scratch[..take]).unwrap();
                if n == 0 {
                    break;
                }
                socket.send_slice(&scratch[..n]).unwrap();
            }
            if socket.state() == tcp::State::CloseWait && socket.send_queue() == 0 {
                socket.close();
            }
            if socket.state() == tcp::State::Closed {
                pending.clear();
                socket.listen(*port).unwrap();
            }
        }
        for (handle, port) in &udp_handles {
            let socket = sockets.get_mut::<udp::Socket>(*handle);
            while let Ok((n, meta)) = socket.recv_slice(&mut scratch) {
                let reply = if *port == DNS_PORT {
                    dns_reply(&scratch[..n])
                } else {
                    scratch[..n].to_vec()
                };
                let _ = socket.send_slice(&reply, meta.endpoint);
            }
        }
        iface.poll(at, &mut device, &mut sockets);
        for ip in device.tx.borrow_mut().drain(..) {
            send(&ip);
        }

        let delay = iface
            .poll_delay(now(), &sockets)
            .map(|d| std::time::Duration::from_micros(d.total_micros()))
            .unwrap_or(std::time::Duration::from_millis(50))
            .min(std::time::Duration::from_millis(5));
        tokio::select! {
            packet = ip_rx.recv() => match packet {
                Some(packet) => {
                    device.rx.push_back(packet);
                    while let Ok(packet) = ip_rx.try_recv() {
                        device.rx.push_back(packet);
                    }
                }
                None => return,
            },
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

#[derive(Default)]
struct Queue {
    rx: VecDeque<Vec<u8>>,
    tx: RefCell<Vec<Vec<u8>>>,
}

impl Device for Queue {
    type RxToken<'a> = QueueRx;
    type TxToken<'a> = QueueTx<'a>;

    fn receive(
        &mut self,
        _: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((QueueRx(packet), QueueTx(&self.tx)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        Some(QueueTx(&self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

struct QueueRx(Vec<u8>);

impl RxToken for QueueRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct QueueTx<'a>(&'a RefCell<Vec<Vec<u8>>>);

impl TxToken for QueueTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        self.0.borrow_mut().push(buffer);
        result
    }
}

/// The server's TCP stream, counting the TLS records of type application
/// data (23) the client sends: how the batching test sees records.
pub struct RecordCounter {
    inner: TcpStream,
    records: Arc<AtomicUsize>,
    header: Vec<u8>,
    remaining: usize,
}

impl RecordCounter {
    pub fn new(inner: TcpStream, records: Arc<AtomicUsize>) -> Self {
        Self {
            inner,
            records,
            header: Vec::new(),
            remaining: 0,
        }
    }

    fn observe(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.remaining > 0 {
                let n = self.remaining.min(bytes.len());
                self.remaining -= n;
                bytes = &bytes[n..];
                continue;
            }
            let n = (5 - self.header.len()).min(bytes.len());
            self.header.extend_from_slice(&bytes[..n]);
            bytes = &bytes[n..];
            if self.header.len() == 5 {
                if self.header[0] == 23 {
                    self.records.fetch_add(1, Ordering::SeqCst);
                }
                self.remaining = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                self.header.clear();
            }
        }
    }
}

impl AsyncRead for RecordCounter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = result {
            let read = buf.filled()[before..].to_vec();
            self.observe(&read);
        }
        result
    }
}

impl AsyncWrite for RecordCounter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
