use super::*;
use crate::async_stream::{
    AsyncFlushMessage, AsyncPing, AsyncReadMessage, AsyncShutdownMessage, AsyncWriteMessage,
};
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::Context;

#[derive(Default)]
struct FlushState {
    mode: AtomicU8,
    entered: tokio::sync::Notify,
    waker: futures::task::AtomicWaker,
}

struct StalledFlush(Arc<FlushState>);

impl AsyncReadMessage for StalledFlush {
    fn poll_read_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWriteMessage for StalledFlush {
    fn poll_write_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<()>> {
        assert_eq!(data, b"packet");
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for StalledFlush {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.waker.register(cx.waker());
        self.0.entered.notify_one();
        match self.0.mode.load(Ordering::Acquire) {
            1 => Poll::Ready(Ok(())),
            2 => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            _ => Poll::Pending,
        }
    }
}

impl AsyncShutdownMessage for StalledFlush {
    fn poll_shutdown_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for StalledFlush {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncMessageStream for StalledFlush {}

/// The only flow of its own table, taking a place of `slots`.
fn only_flow(slots: &Arc<Budget>) -> Flow {
    Arc::new(FlowTable::new(slots.clone()))
        .open(slots.acquire(1).unwrap())
        .0
}

async fn buffered_xudp_replies(count: u16) -> Box<dyn AsyncMessageStream> {
    use crate::xudp::frame::{FrameMetadata, FrameOption, SessionStatus};
    use bytes::{BufMut, BytesMut};
    use tokio::io::AsyncWriteExt;

    let mut frames = BytesMut::new();
    for sequence in 0..count {
        FrameMetadata {
            session_id: 0,
            status: SessionStatus::Keep,
            option: FrameOption::new().with_data(),
            target: None,
            network: None,
        }
        .encode(&mut frames)
        .unwrap();
        frames.put_u16(2);
        frames.put_u16(sequence);
    }
    let (inner, mut peer) = tokio::io::duplex(frames.len());
    peer.write_all(&frames).await.unwrap();
    Box::new(crate::xudp::client_stream::XudpClientStream::new(
        Box::new(inner),
        NetLocation::UNSPECIFIED,
    ))
}

#[tokio::test(start_paused = true)]
async fn buffered_xudp_replies_survive_response_queue_backpressure() {
    const COUNT: u16 = 128;
    let peer = "10.0.0.2:1234".parse().unwrap();
    let source = "1.1.1.1:443".parse().unwrap();
    let (_write_tx, write_rx) = mpsc::channel(1);
    let (response_tx, mut response_rx) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
    let slots = Arc::new(Budget::new(Some(1)));
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(destination_task(
        peer,
        source,
        buffered_xudp_replies(COUNT).await,
        write_rx,
        response_tx,
        only_flow(&slots),
        Duration::from_secs(120),
    ));
    tokio::time::timeout(Duration::from_secs(1), async {
        for sequence in 0..COUNT {
            let (payload, actual_source, actual_peer) = response_rx.recv().await.unwrap();
            assert_eq!(&*payload, &sequence.to_be_bytes());
            assert_eq!((actual_source, actual_peer), (source, peer));
        }
        tasks.join_next().await.unwrap().unwrap();
    })
    .await
    .unwrap();
    assert_eq!(slots.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn manager_replies_survive_tun_queue_backpressure() {
    const COUNT: u16 = 128;
    let (_input, from_tun) = mpsc::channel(1);
    let (to_tun, output) = mpsc::channel(1);
    let (wake, _receiver) = super::super::wake::Wake::new().unwrap();
    let (reader, writer) =
        super::super::udp_handler::UdpHandler::new(from_tun, to_tun, wake.clone()).split();
    let manager = TunUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        TunResourceLimits::default(),
    );
    let (unused, _) = mpsc::channel(1);
    let (mut received, _) =
        super::super::udp_handler::UdpHandler::new(output, unused, wake).split();
    let responses = manager.response_tx.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(manager.run());
    tasks.spawn(async move {
        for sequence in 0..COUNT {
            responses
                .send((
                    PacketBuffer::copy_from_slice(&sequence.to_be_bytes()),
                    "1.1.1.1:443".parse().unwrap(),
                    "10.0.0.2:1234".parse().unwrap(),
                ))
                .await
                .unwrap();
        }
        Ok(())
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        for sequence in 0..COUNT {
            let (payload, _, _) = received.next().await.unwrap();
            assert_eq!(&*payload, &sequence.to_be_bytes());
        }
    })
    .await
    .unwrap();
    tasks.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn backpressured_reply_releases_destination_on_every_exit_path() {
    for completion in ["success", "closed", "timeout", "cancel"] {
        let peer = "10.0.0.2:1234".parse().unwrap();
        let source = "1.1.1.1:443".parse().unwrap();
        let (_write_tx, write_rx) = mpsc::channel(1);
        let (response_tx, mut response_rx) = mpsc::channel(1);
        response_tx
            .send((PacketBuffer::copy_from_slice(b"occupied"), source, peer))
            .await
            .unwrap();
        let slots = Arc::new(Budget::new(Some(1)));
        let mut task = Box::pin(destination_task(
            peer,
            source,
            buffered_xudp_replies(1).await,
            write_rx,
            response_tx,
            only_flow(&slots),
            Duration::from_secs(120),
        ));
        assert!(futures::poll!(task.as_mut()).is_pending());
        assert_eq!(slots.available_permits(), 0);
        assert_eq!(response_rx.len(), 1);
        match completion {
            "success" => {
                response_rx.recv().await.unwrap();
                task.await;
                let (payload, _, _) = response_rx.recv().await.unwrap();
                assert_eq!(&*payload, &0u16.to_be_bytes());
            }
            "closed" => {
                drop(response_rx);
                task.await;
            }
            "timeout" => {
                tokio::time::advance(WRITE_TIMEOUT).await;
                task.await;
                assert_eq!(response_rx.len(), 1);
            }
            "cancel" => drop(task),
            _ => unreachable!(),
        }
        assert_eq!(slots.available_permits(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn buffered_reply_bursts_share_capacity_without_losing_other_flows() {
    const COUNT: u16 = 128;
    const FLOWS: usize = 4;
    let (responses, mut received) = mpsc::channel(1);
    let slots = Arc::new(Budget::new(Some(FLOWS)));
    let mut tasks = tokio::task::JoinSet::new();
    let mut writers = Vec::new();
    for flow in 0..FLOWS {
        let (tx, rx) = mpsc::channel(1);
        writers.push(tx);
        tasks.spawn(destination_task(
            SocketAddr::from(([10, 0, 0, 2], 1000 + flow as u16)),
            "1.1.1.1:443".parse().unwrap(),
            buffered_xudp_replies(COUNT).await,
            rx,
            responses.clone(),
            only_flow(&slots),
            Duration::from_secs(120),
        ));
    }
    drop(responses);
    let mut next = [0u16; FLOWS];
    tokio::time::timeout(Duration::from_secs(1), async {
        while let Some((payload, _, peer)) = received.recv().await {
            let sequence = &mut next[usize::from(peer.port() - 1000)];
            assert_eq!(&*payload, &sequence.to_be_bytes());
            *sequence += 1;
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(next, [COUNT; FLOWS]);
    assert_eq!(slots.available_permits(), FLOWS);
}

#[tokio::test(start_paused = true)]
async fn closed_tun_output_stops_the_udp_manager() {
    let (_input, from_tun) = mpsc::channel(1);
    let (to_tun, output) = mpsc::channel(1);
    let (wake, _receiver) = super::super::wake::Wake::new().unwrap();
    let (reader, writer) =
        super::super::udp_handler::UdpHandler::new(from_tun, to_tun, wake).split();
    let manager = TunUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        TunResourceLimits::default(),
    );
    manager
        .response_tx
        .send((
            PacketBuffer::copy_from_slice(b"reply"),
            "1.1.1.1:443".parse().unwrap(),
            "10.0.0.2:1234".parse().unwrap(),
        ))
        .await
        .unwrap();
    drop(output);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), manager.run())
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test(start_paused = true)]
async fn queued_fake_dns_writes_continue_polling_delayed_replies() {
    use hickory_resolver::proto::{
        op::{Message, Query},
        rr::{Name, RecordType},
    };
    #[derive(Debug)]
    struct DelayedDns;
    impl Resolver for DelayedDns {
        fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
            unreachable!()
        }
        fn exchange(&self, bytes: Vec<u8>) -> crate::resolver::DnsExchangeFuture {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(Message::from_vec(&bytes)
                    .unwrap()
                    .into_response()
                    .to_vec()
                    .unwrap())
            })
        }
    }
    let context =
        Arc::new(crate::dns::DnsContext::new(Default::default(), Arc::new(DelayedDns)).unwrap());
    let budget = Arc::new(Budget::new(Some(4096)));
    let slots = Arc::new(Budget::new(Some(1)));
    let (tx, rx) = mpsc::channel(8);
    let (responses, mut received) = mpsc::channel(8);
    for id in 0..8 {
        let mut query = Message::query();
        query.metadata.id = id;
        query.add_query(Query::query(
            Name::from_ascii("queued.example.").unwrap(),
            if id % 2 == 0 {
                RecordType::TXT
            } else {
                RecordType::A
            },
        ));
        assert!(
            tx.try_send(
                QueuedPacket::reserve(
                    PacketBuffer::copy_from_slice(&query.to_vec().unwrap()),
                    &budget,
                    true,
                )
                .unwrap(),
            )
            .is_ok()
        );
    }
    let task = tokio::spawn(destination_task(
        "10.0.0.2:1234".parse().unwrap(),
        "198.18.0.1:53".parse().unwrap(),
        context.udp_stream(),
        rx,
        responses,
        only_flow(&slots),
        Duration::from_secs(120),
    ));
    tokio::time::timeout(Duration::from_secs(1), async {
        for id in 0..8 {
            let (bytes, source, peer) = received.recv().await.unwrap();
            assert_eq!(source, "198.18.0.1:53".parse().unwrap());
            assert_eq!(peer, "10.0.0.2:1234".parse().unwrap());
            assert_eq!(Message::from_vec(&bytes).unwrap().metadata.id, id);
        }
    })
    .await
    .unwrap();
    drop(tx);
    task.await.unwrap();
    assert_eq!(budget.available_permits(), 4096);
    assert_eq!(slots.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn packet_permit_survives_pending_flush_and_all_termination_paths() {
    for completion in ["success", "error", "timeout", "cancel"] {
        let budget = Arc::new(Budget::new(Some(6)));
        let slots = Arc::new(Budget::new(Some(1)));
        let state = Arc::new(FlushState::default());
        let (write_tx, write_rx) = mpsc::channel(1);
        let (response_tx, _response_rx) = mpsc::channel(1);
        let packet =
            QueuedPacket::reserve(PacketBuffer::copy_from_slice(b"packet"), &budget, true).unwrap();
        assert!(write_tx.try_send(packet).is_ok());
        let task = tokio::spawn(destination_task(
            "127.0.0.1:1234".parse().unwrap(),
            "127.0.0.1:4321".parse().unwrap(),
            Box::new(StalledFlush(state.clone())),
            write_rx,
            response_tx,
            only_flow(&slots),
            Duration::from_secs(120),
        ));
        state.entered.notified().await;
        assert_eq!(budget.available_permits(), 0);
        assert_eq!(slots.available_permits(), 0);
        match completion {
            "success" | "error" => {
                state.mode.store(
                    if completion == "success" { 1 } else { 2 },
                    Ordering::Release,
                );
                state.waker.wake();
            }
            "timeout" => tokio::time::advance(WRITE_TIMEOUT + Duration::from_secs(1)).await,
            "cancel" => task.abort(),
            _ => unreachable!(),
        }
        drop(write_tx);
        let result = task.await;
        assert!(result.is_ok() || completion == "cancel" && result.unwrap_err().is_cancelled());
        assert_eq!(budget.available_permits(), 6);
        assert_eq!(slots.available_permits(), 1);
    }
}

#[test]
fn rejected_queue_packets_release_their_payload_permits() {
    let budget = Arc::new(Budget::new(Some(64)));
    let packet =
        || QueuedPacket::reserve(PacketBuffer::copy_from_slice(b"packet"), &budget, true).unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    assert!(tx.try_send(packet()).is_ok());
    assert!(tx.try_send(packet()).is_err());
    assert_eq!(budget.available_permits(), 58);
    rx.close();
    assert!(tx.try_send(packet()).is_err());
    assert_eq!(budget.available_permits(), 58);
    drop(rx);
    assert_eq!(budget.available_permits(), 64);
}

#[tokio::test]
async fn default_session_admission_does_not_evict_at_the_old_limit() {
    let (_, from_tun) = mpsc::channel(1);
    let (to_tun, _) = mpsc::channel(1);
    let (wake, _receiver) = super::super::wake::Wake::new().unwrap();
    let (reader, writer) =
        super::super::udp_handler::UdpHandler::new(from_tun, to_tun, wake).split();
    let mut manager = TunUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        TunResourceLimits::default(),
    );
    for port in 10000..10300 {
        manager.create_session(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    assert_eq!(manager.sessions.len(), 300);
    assert!(
        manager
            .sessions
            .contains(&SocketAddr::from(([127, 0, 0, 1], 10000)))
    );
}

#[test]
fn session_limit_does_not_preallocate_entries() {
    let limits = TunResourceLimits {
        max_udp_sessions: Some(usize::MAX),
        ..Default::default()
    };
    limits.validate().unwrap();
    let (_, from_tun) = mpsc::channel(1);
    let (to_tun, _) = mpsc::channel(1);
    let (wake, _receiver) = super::super::wake::Wake::new().unwrap();
    let (reader, writer) =
        super::super::udp_handler::UdpHandler::new(from_tun, to_tun, wake).split();
    let manager = TunUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        limits,
    );
    assert!(manager.sessions.is_empty());
    assert_eq!(manager.sessions.cap().get(), usize::MAX);
}

#[tokio::test]
async fn burst_packets_share_a_byte_budget_across_both_queue_stages() {
    const BURST: usize = 128;
    let budget = Arc::new(Budget::new(Some(BURST * 10)));
    let (session_tx, mut session_rx) = mpsc::channel(CHANNEL_SIZE);
    let (destination_tx, destination_rx) = mpsc::channel(CHANNEL_SIZE);
    for _ in 0..BURST {
        let packet =
            QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[0; 10]), &budget, true).unwrap();
        assert!(session_tx.try_send(packet).is_ok());
    }
    assert_eq!(budget.available_permits(), 0);
    assert!(QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[0]), &budget, true).is_none());
    for _ in 0..BURST {
        assert!(
            destination_tx
                .try_send(session_rx.recv().await.unwrap())
                .is_ok()
        );
    }
    assert_eq!(budget.available_permits(), 0);
    drop(destination_rx);
    assert_eq!(budget.available_permits(), BURST * 10);
    assert!(
        QueuedPacket::reserve(
            PacketBuffer::copy_from_slice(&[0; BURST * 10 + 1]),
            &budget,
            true
        )
        .is_none()
    );
    let empty = QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[]), &budget, true).unwrap();
    assert_eq!(budget.available_permits(), BURST * 10 - 1);
    drop(empty);
    assert_eq!(budget.available_permits(), BURST * 10);
}

#[tokio::test]
async fn empty_udp_reply_does_not_close_destination() {
    let remote = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let source = SocketAddr::from(([127, 0, 0, 1], remote.local_addr().unwrap().port()));
    socket.connect(source).await.unwrap();
    let budget = Arc::new(Budget::new(Some(64)));
    let (write_tx, write_rx) = mpsc::channel(CHANNEL_SIZE);
    let (response_tx, mut response_rx) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
    let flow = only_flow(&Arc::new(Budget::new(Some(1))));
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(destination_task(
        "127.0.0.1:1234".parse().unwrap(),
        source,
        Box::new(socket),
        write_rx,
        response_tx,
        flow,
        Duration::from_secs(120),
    ));
    for payload in [b"".as_slice(), b"still open".as_slice()] {
        assert!(
            write_tx
                .try_send(
                    QueuedPacket::reserve(PacketBuffer::copy_from_slice(payload), &budget, true)
                        .unwrap()
                )
                .is_ok()
        );
        let mut bytes = [0; 64];
        let (length, peer) =
            tokio::time::timeout(Duration::from_secs(1), remote.recv_from(&mut bytes))
                .await
                .unwrap()
                .unwrap();
        remote.send_to(&bytes[..length], peer).await.unwrap();
        let (response, _, _) = tokio::time::timeout(Duration::from_secs(1), response_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&*response, payload);
    }
}

#[tokio::test(start_paused = true)]
async fn reply_only_sessions_expire_only_after_inactivity() {
    let (_input, from_tun) = mpsc::channel(1);
    let (to_tun, mut output) = mpsc::channel(1);
    let (wake, _receiver) = super::super::wake::Wake::new().unwrap();
    let (reader, writer) =
        super::super::udp_handler::UdpHandler::new(from_tun, to_tun, wake).split();
    let mut manager = TunUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        TunResourceLimits::default(),
    );
    let (tx, _rx) = mpsc::channel(1);
    let (alive, mut closed) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _alive = alive;
        std::future::pending::<()>().await;
    });
    let local = "10.0.0.2:1234".parse().unwrap();
    manager.sessions.push(
        local,
        Session {
            tx,
            handle,
            last_active: Instant::now(),
        },
    );
    let responses = manager.response_tx.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(manager.run());
    for _ in 0..12 {
        tokio::time::advance(Duration::from_secs(30)).await;
        responses
            .send((
                PacketBuffer::copy_from_slice(b""),
                "1.1.1.1:443".parse().unwrap(),
                local,
            ))
            .await
            .unwrap();
        output.recv().await.unwrap();
        assert!(matches!(
            closed.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
    }
    tokio::time::advance(SESSION_TIMEOUT + Duration::from_secs(31)).await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), closed)
            .await
            .unwrap()
            .is_err()
    );
    tasks.shutdown().await;
}

#[tokio::test]
async fn lru_eviction_aborts_stalled_session() {
    let marker = Arc::new(());
    let weak = Arc::downgrade(&marker);
    let make_session = |marker| {
        let (tx, _rx) = mpsc::channel(1);
        Session {
            tx,
            handle: tokio::spawn(async move {
                let _marker = marker;
                std::future::pending::<()>().await;
            }),
            last_active: Instant::now(),
        }
    };
    let mut sessions = LruCache::new(NonZeroUsize::new(1).unwrap());
    sessions.push(1, make_session(marker));
    tokio::task::yield_now().await;
    sessions.push(2, make_session(Arc::new(())));
    tokio::task::yield_now().await;
    assert_eq!(weak.strong_count(), 0);
}

#[tokio::test]
async fn split_quic_hello_is_held_until_its_server_name_is_known() {
    use crate::client_proxy_selector::{ConnectAction, ConnectRule};
    use crate::rules::{Compiler, Expression};
    use tokio::net::UdpSocket;

    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let named = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rule = |condition, socket: &UdpSocket| {
        ConnectRule::compiled(
            Compiler::default().compile(condition).unwrap(),
            false,
            ConnectAction::new_allow(
                Some(NetLocation::from_ip_addr(
                    "127.0.0.1".parse().unwrap(),
                    socket.local_addr().unwrap().port(),
                )),
                crate::tcp::chain_builder::build_direct_chain_group(resolver.clone()),
            ),
        )
    };
    let selector = Arc::new(
        ClientProxySelector::new(vec![
            rule(
                Expression::DomainSuffix(vec!["sniff.example".into()]),
                &named,
            ),
            rule(Expression::AnyDestination(true), &fallback),
        ])
        .with_sniff(true),
    );
    let (tx, rx) = mpsc::channel(CHANNEL_SIZE);
    let (response_tx, _responses) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
    let slots = Arc::new(Budget::new(Some(8)));
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(session_task(
        "10.0.0.2:1234".parse().unwrap(),
        rx,
        response_tx,
        Routes {
            proxy_selector: selector,
            resolver,
        }
        .fixed(),
        Arc::new(FlowTable::new(slots.clone())),
        Some(2),
        Duration::from_secs(120),
    ));
    let bytes = Arc::new(Budget::new(None));
    let send = |destination: &str, payload: &[u8]| {
        let packet =
            QueuedPacket::reserve(PacketBuffer::copy_from_slice(payload), &bytes, false).unwrap();
        tx.try_send((destination.parse().unwrap(), packet))
            .ok()
            .unwrap();
    };
    let receive = |socket: &'static str, expected: Vec<u8>| {
        let socket = if socket == "named" { &named } else { &fallback };
        async move {
            let mut buffer = vec![0; 65535];
            let (len, _) =
                tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
                    .await
                    .expect("datagram was not forwarded")
                    .unwrap();
            assert_eq!(&buffer[..len], expected);
        }
    };
    let idle = |socket: &'static str| {
        let socket = if socket == "named" { &named } else { &fallback };
        async move {
            let mut buffer = [0; 1];
            assert!(
                tokio::time::timeout(Duration::from_millis(50), socket.recv_from(&mut buffer))
                    .await
                    .is_err()
            );
        }
    };
    let (first, second) = crate::sniff::quic::tests::split_hello();

    // The first datagram alone names no server, so the flow waits.
    send("192.0.2.1:443", &first);
    idle("named").await;
    idle("fallback").await;
    assert_eq!(slots.available_permits(), 7);
    send("192.0.2.1:443", &second);
    receive("named", first.clone()).await;
    receive("named", second.clone()).await;

    // A pending flow counts against the per-session destination limit.
    send("192.0.2.2:443", &first);
    send("192.0.2.3:443", b"dropped");
    // Without the rest of the hello the flow follows the ordinary rules.
    let started = Instant::now();
    receive("fallback", first.clone()).await;
    assert!(started.elapsed() >= Duration::from_millis(200));
    idle("fallback").await;
    idle("named").await;
    drop(tx);
    tasks.join_next().await.unwrap().unwrap();
}

#[tokio::test]
async fn datagrams_other_than_a_split_hello_are_routed_at_once() {
    use crate::client_proxy_selector::{ConnectAction, ConnectRule};
    use crate::rules::{Compiler, Expression};
    use tokio::net::UdpSocket;

    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let named = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rule = |condition, socket: &UdpSocket| {
        ConnectRule::compiled(
            Compiler::default().compile(condition).unwrap(),
            false,
            ConnectAction::new_allow(
                Some(NetLocation::from_ip_addr(
                    "127.0.0.1".parse().unwrap(),
                    socket.local_addr().unwrap().port(),
                )),
                crate::tcp::chain_builder::build_direct_chain_group(resolver.clone()),
            ),
        )
    };
    let (first, _) = crate::sniff::quic::tests::split_hello();
    let complete = crate::sniff::quic::tests::single_hello();
    // (sniff enabled, hostname rule present)
    for (sniff, hostname_rule) in [(true, true), (false, true), (true, false)] {
        let mut rules = Vec::new();
        if hostname_rule {
            rules.push(rule(
                Expression::DomainSuffix(vec!["sniff.example".into()]),
                &named,
            ));
        }
        rules.push(rule(Expression::AnyDestination(true), &fallback));
        let selector = Arc::new(ClientProxySelector::new(rules).with_sniff(sniff));
        let (tx, rx) = mpsc::channel(CHANNEL_SIZE);
        let (response_tx, _responses) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(session_task(
            "10.0.0.2:1234".parse().unwrap(),
            rx,
            response_tx,
            Routes {
                proxy_selector: selector,
                resolver: resolver.clone(),
            }
            .fixed(),
            Arc::new(FlowTable::new(Arc::new(Budget::new(None)))),
            None,
            Duration::from_secs(120),
        ));
        let bytes = Arc::new(Budget::new(None));
        let mut expected_named = Vec::new();
        let mut expected_fallback = Vec::new();
        for (destination, payload) in [
            ("192.0.2.1:443", &complete),
            ("192.0.2.2:443", &b"plain".to_vec()),
            ("192.0.2.3:443", &first),
        ] {
            let waits = sniff && hostname_rule && *payload == first;
            if waits {
                continue;
            }
            let packet =
                QueuedPacket::reserve(PacketBuffer::copy_from_slice(payload), &bytes, false)
                    .unwrap();
            tx.try_send((destination.parse().unwrap(), packet))
                .ok()
                .unwrap();
            if sniff && hostname_rule && *payload == complete {
                expected_named.push(payload.clone());
            } else {
                expected_fallback.push(payload.clone());
            }
        }
        for (socket, expected) in [(&named, expected_named), (&fallback, expected_fallback)] {
            for payload in expected {
                let mut buffer = vec![0; 65535];
                // Well inside the sniff window: nothing waited for more datagrams.
                let (len, _) =
                    tokio::time::timeout(Duration::from_millis(150), socket.recv_from(&mut buffer))
                        .await
                        .expect("datagram was held")
                        .unwrap();
                assert_eq!(&buffer[..len], payload);
            }
        }
    }
}

/// Forwards directly, up to `flows` UDP flows at a time.
fn limited_manager(
    flows: usize,
    from_tun: mpsc::Receiver<PacketBuffer>,
    to_tun: mpsc::Sender<PacketBuffer>,
) -> TunUdpManager {
    let (wake, _receiver) = super::super::wake::Wake::new().unwrap();
    let (reader, writer) =
        super::super::udp_handler::UdpHandler::new(from_tun, to_tun, wake).split();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let selector = crate::tcp::tcp_client_handler_factory::create_test_selector(
        vec![crate::config::ResolvedRuleConfig::default()],
        resolver.clone(),
    )
    .unwrap();
    let limits = TunResourceLimits {
        max_udp_destinations: Some(flows),
        ..Default::default()
    };
    TunUdpManager::new(reader, writer, Arc::new(selector), resolver, limits)
}

/// Sends one datagram through a real flow, then reports whether the flow is
/// still open after `idle` of paused time.
async fn flow_survives_idle(timeout_secs: u64, idle: u64) -> bool {
    let remote = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (_input, from_tun) = mpsc::channel(1);
    let (to_tun, _output) = mpsc::channel(1);
    let mut manager =
        limited_manager(1, from_tun, to_tun).with_idle_timeout(Duration::from_secs(timeout_secs));
    let slots = manager.destination_counter();
    manager.handle_packet(
        "10.0.0.2:1234".parse().unwrap(),
        remote.local_addr().unwrap(),
        PacketBuffer::copy_from_slice(b"ping"),
    );
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(manager.run());
    let mut buf = [0; 16];
    tokio::time::timeout(Duration::from_secs(5), remote.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    tokio::time::pause();
    // Steps let the periodic session cleanup run at each of its ticks.
    let mut left = idle;
    while left > 0 {
        let step = left.min(30);
        tokio::time::advance(Duration::from_secs(step)).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        left -= step;
    }
    let open = slots.available_permits() == 0;
    tasks.shutdown().await;
    tokio::time::resume();
    open
}

#[tokio::test]
async fn flows_close_after_the_configured_idle_timeout() {
    // Shorter than the default, and longer than both it and the session timeout.
    for timeout in [5, 900] {
        assert!(flow_survives_idle(timeout, timeout - 1).await, "{timeout}");
        assert!(!flow_survives_idle(timeout, timeout + 1).await, "{timeout}");
    }
}

#[tokio::test]
async fn a_new_destination_replaces_the_silent_one_at_the_limit() {
    // From the port that holds the only place, and from another one.
    for second_port in [1234, 1235] {
        let (_input, from_tun) = mpsc::channel(1);
        let (to_tun, _output) = mpsc::channel(1);
        let mut manager = limited_manager(1, from_tun, to_tun);
        let slots = manager.destination_counter();
        for port in [1234, second_port] {
            let remote = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            manager.handle_packet(
                ([10, 0, 0, 2], port).into(),
                remote.local_addr().unwrap(),
                PacketBuffer::copy_from_slice(b"ping"),
            );
            let mut buf = [0; 16];
            tokio::time::timeout(Duration::from_secs(5), remote.recv_from(&mut buf))
                .await
                .expect("the flow was refused")
                .unwrap();
            assert_eq!(slots.snapshot().active, 1);
        }
    }
}

#[tokio::test]
async fn a_flow_in_use_keeps_its_place_at_the_limit() {
    let (_input, from_tun) = mpsc::channel(1);
    let (to_tun, _output) = mpsc::channel(1);
    let mut manager = limited_manager(2, from_tun, to_tun);
    let mut buf = [0; 16];
    let local = "10.0.0.2:1234".parse().unwrap();
    let call = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut sources = Vec::new();
    for _ in 0..2 {
        manager.handle_packet(
            local,
            call.local_addr().unwrap(),
            PacketBuffer::copy_from_slice(b"ping"),
        );
        let (_, source) = call.recv_from(&mut buf).await.unwrap();
        call.send_to(b"pong", source).await.unwrap();
        manager.response_rx.recv().await.unwrap();
        sources.push(source);
    }
    for _ in 0..4 {
        let other = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        manager.handle_packet(
            local,
            other.local_addr().unwrap(),
            PacketBuffer::copy_from_slice(b"ping"),
        );
        other.recv_from(&mut buf).await.unwrap();
    }
    manager.handle_packet(
        local,
        call.local_addr().unwrap(),
        PacketBuffer::copy_from_slice(b"ping"),
    );
    sources.push(call.recv_from(&mut buf).await.unwrap().1);
    // A flow that was closed would come back from another port.
    assert!(sources.iter().all(|source| *source == sources[0]));
}
