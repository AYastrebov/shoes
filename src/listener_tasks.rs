use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use futures::future::select_all;
use parking_lot::Mutex;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::control::flows::FlowContext;

tokio::task_local! {
    static QUIC_RETIREMENTS: QuicRetirements;
    static ENTERED: mpsc::UnboundedSender<Arc<CancellationToken>>;
}

/// Has the accepted connection that this task serves also end with `scope`, which is that of
/// the target it has come to. Targets without rules of their own have none.
pub(crate) fn enter_scope(scope: Option<&Arc<FlowContext>>) {
    if let Some(scope) = scope {
        let _ = ENTERED.try_with(|entered| entered.send(scope.accept()));
    }
}

/// Returns when a token is cancelled: the first one, or one that came later.
async fn cancelled(
    first: Arc<CancellationToken>,
    mut later: mpsc::UnboundedReceiver<Arc<CancellationToken>>,
) {
    let mut tokens = vec![first];
    loop {
        let token = tokio::select! {
            _ = select_all(tokens.iter().map(|token| Box::pin(token.cancelled()))) => return,
            Some(token) = later.recv() => token,
        };
        tokens.push(token);
    }
}

/// Collects listener socket releases without including outbound QUIC used by draining TCP tasks.
#[derive(Clone, Default)]
pub(crate) struct QuicRetirements(Arc<Mutex<Vec<oneshot::Receiver<()>>>>);

impl QuicRetirements {
    pub async fn track<F: Future>(&self, startup: F) -> F::Output {
        QUIC_RETIREMENTS.scope(self.clone(), startup).await
    }

    pub async fn wait(&self) -> io::Result<()> {
        let mut releases = std::mem::take(&mut *self.0.lock());
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(released) = releases.last_mut() {
                // Sender destruction, rather than a sent value, confirms socket release.
                let _ = released.await;
                releases.pop();
            }
        })
        .await;
        // A rollback must still prove release after an activation wait times out.
        self.0.lock().extend(releases);
        result.map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "QUIC listener sockets did not retire",
            )
        })
    }
}

pub(crate) struct QuicListener(pub crate::quic_endpoint::QuicEndpoint);

impl QuicListener {
    pub fn bind_all(
        address: std::net::SocketAddr,
        config: quinn::ServerConfig,
        count: usize,
        memory_bytes: usize,
    ) -> std::io::Result<Vec<Self>> {
        let reuse_port = cfg!(all(
            unix,
            not(any(target_os = "solaris", target_os = "illumos"))
        ));
        let count = if reuse_port { count } else { count.min(1) };
        (0..count)
            .map(|_| {
                let socket = crate::socket_util::new_socket2_udp_socket_with_buffer_size(
                    address.is_ipv6(),
                    None,
                    Some(address),
                    reuse_port,
                    Some(crate::resources::limits().quic_socket_buffer),
                )?;
                let (endpoint, released) = crate::quic_endpoint::QuicEndpoint::listen(
                    config.clone(),
                    socket.into(),
                    memory_bytes,
                )?;
                let _ = QUIC_RETIREMENTS.try_with(|retirements| {
                    retirements.0.lock().push(released);
                });
                Ok(Self(endpoint))
            })
            .collect()
    }
}

impl std::ops::Deref for QuicListener {
    type Target = crate::quic_endpoint::QuicEndpoint;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for QuicListener {
    fn drop(&mut self) {
        // Old reuse-port sockets must not keep serving a previous QUIC generation.
        self.0.close(0u32.into(), b"server listener stopped");
    }
}

/// Accepted connections may drain after reload, but cannot outlive its deadline.
/// The controller can end those of one inbound, or of one of its scopes, earlier.
pub(crate) struct ListenerTasks {
    tasks: JoinSet<()>,
    grace: Duration,
    inbound: Option<Arc<FlowContext>>,
}

impl ListenerTasks {
    pub fn immediate(inbound: Option<Arc<FlowContext>>) -> Self {
        Self::with_grace(inbound, Duration::ZERO)
    }

    pub fn new(inbound: Option<Arc<FlowContext>>) -> Self {
        let grace = Duration::from_secs(crate::resources::limits().reload_grace_secs);
        Self::with_grace(inbound, grace)
    }

    fn with_grace(inbound: Option<Arc<FlowContext>>, grace: Duration) -> Self {
        Self {
            tasks: JoinSet::new(),
            grace,
            inbound,
        }
    }

    pub fn spawn(&mut self, future: impl Future<Output = ()> + Send + 'static) {
        let Some(inbound) = &self.inbound else {
            crate::network_tasks::spawn_in(&mut self.tasks, future);
            return;
        };
        let accepted = inbound.accept();
        crate::network_tasks::spawn_in(&mut self.tasks, async move {
            let (entered, scopes) = mpsc::unbounded_channel();
            // Dropping a connection's future ends the streams of its tunnel, too.
            tokio::select! {
                biased;
                _ = cancelled(accepted, scopes) => {}
                _ = ENTERED.scope(entered, future) => {}
            }
        });
    }

    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub async fn join_next(&mut self) {
        if let Some(Err(error)) = self.tasks.join_next().await {
            log::warn!("Connection task failed: {error}");
        }
    }
}

impl Drop for ListenerTasks {
    fn drop(&mut self) {
        if self.tasks.is_empty() || self.grace.is_zero() {
            return;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let mut tasks = std::mem::take(&mut self.tasks);
        let deadline = tokio::time::Instant::now() + self.grace;
        crate::network_tasks::spawn(async move {
            let drained = tokio::time::timeout_at(deadline, async {
                while let Some(result) = tasks.join_next().await {
                    if let Err(error) = result {
                        log::warn!("Draining connection task failed: {error}");
                    }
                }
            })
            .await;
            if drained.is_err() {
                log::info!(
                    "Reload grace expired; cancelling {} connections",
                    tasks.len()
                );
                tasks.shutdown().await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn activation_retirement_timeout_retains_pending_socket_releases() {
        let retirements = QuicRetirements::default();
        let (socket, released) = oneshot::channel();
        retirements.0.lock().push(released);
        assert_eq!(
            retirements.wait().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(retirements.0.lock().len(), 1);
        drop(socket);
        retirements.wait().await.unwrap();
        assert!(retirements.0.lock().is_empty());
    }

    #[tokio::test]
    async fn retirement_does_not_wait_for_a_slow_peer_close_timer() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let mut config = quinn::ServerConfig::with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
        Arc::get_mut(&mut config.transport)
            .unwrap()
            .initial_rtt(Duration::from_secs(2));
        let retirements = QuicRetirements::default();
        let listener = retirements
            .track(async {
                QuicListener::bind_all("127.0.0.1:0".parse().unwrap(), config, 1, 1)
                    .unwrap()
                    .pop()
                    .unwrap()
            })
            .await;
        let address = listener.local_addr().unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(
            quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
        );
        let connecting = client.connect(address, "localhost").unwrap();
        let incoming = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        client.close(0u32.into(), b"abandon handshake");
        drop((connecting, client));
        let pending = incoming.accept().unwrap();
        drop(pending);
        drop(listener);
        tokio::time::timeout(Duration::from_secs(3), retirements.wait())
            .await
            .unwrap()
            .unwrap();
        drop(std::net::UdpSocket::bind(address).unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn reload_preserves_active_work_then_cancels_stalled_connections() {
        let marker = Arc::new(());
        let owned = marker.clone();
        let mut tasks = ListenerTasks::with_grace(None, Duration::from_secs(300));
        let (tx, rx) = oneshot::channel();
        tasks.spawn(async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            tx.send(()).unwrap();
        });
        tasks.spawn(async move {
            let _owned = owned;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        drop(tasks);
        tokio::time::advance(Duration::from_secs(61)).await;
        rx.await.unwrap();
        assert_eq!(Arc::strong_count(&marker), 2);
        tokio::time::advance(Duration::from_secs(240)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(Arc::strong_count(&marker), 1);
    }

    #[tokio::test]
    async fn closing_an_inbound_ends_its_connections_of_every_generation() {
        let registry = Arc::new(crate::control::flows::FlowRegistry::default());
        let listener = |generation, inbound: &str| {
            let inbound = FlowContext {
                registry: registry.clone(),
                generation,
                inbound: inbound.into(),
                scope: "root".into(),
                protocol: "Socks5".into(),
                peers: None,
            };
            ListenerTasks::with_grace(Some(Arc::new(inbound)), Duration::from_secs(300))
        };
        let connection = |tasks: &mut ListenerTasks| {
            let (open, closed) = oneshot::channel::<()>();
            tasks.spawn(async move {
                let _open = open;
                std::future::pending::<()>().await;
            });
            closed
        };
        let mut retired = listener(1, "first");
        let mut current = listener(2, "first");
        let mut other = listener(2, "second");
        let mut draining = connection(&mut retired);
        let mut active = connection(&mut current);
        let mut unrelated = connection(&mut other);
        drop(retired);
        tokio::task::yield_now().await;
        let is_open = |connection: &mut oneshot::Receiver<()>| {
            connection.try_recv() == Err(oneshot::error::TryRecvError::Empty)
        };
        assert!(is_open(&mut draining) && is_open(&mut active));

        registry.cancel_inbound("first");
        draining.await.unwrap_err();
        active.await.unwrap_err();
        current.join_next().await;
        let mut accepted_later = connection(&mut current);
        tokio::task::yield_now().await;
        assert!(is_open(&mut accepted_later) && is_open(&mut unrelated));

        registry.cancel_inbound("first");
        accepted_later.await.unwrap_err();
        registry.cancel_inbound("missing");
        assert!(is_open(&mut unrelated));
    }

    #[tokio::test]
    async fn closing_a_scope_leaves_the_rest_of_its_inbound() {
        let registry = Arc::new(crate::control::flows::FlowRegistry::default());
        let context = |inbound: &str, scope: &str| {
            Arc::new(FlowContext {
                registry: registry.clone(),
                generation: 1,
                inbound: inbound.into(),
                scope: scope.into(),
                protocol: "Socks5".into(),
                peers: None,
            })
        };
        let mut shared = ListenerTasks::new(Some(context("shared", "root")));
        let mut other = ListenerTasks::new(Some(context("other", "root")));
        // A connection in the scopes of the targets that it comes to, one after the other.
        let connection = |tasks: &mut ListenerTasks, scopes: &[Arc<FlowContext>]| {
            let (open, closed) = oneshot::channel::<()>();
            let scopes = scopes.to_vec();
            tasks.spawn(async move {
                let _open = open;
                for scope in &scopes {
                    tokio::task::yield_now().await;
                    enter_scope(Some(scope));
                }
                std::future::pending::<()>().await;
            });
            closed
        };
        let ws = |inbound, index| context(inbound, &format!("root/tls/a/websocket/{index}"));
        let mut without = connection(&mut shared, &[]);
        let first = connection(&mut shared, &[ws("shared", 1)]);
        let nested = connection(
            &mut shared,
            &[context("shared", "root/tls/a"), ws("shared", 1)],
        );
        let mut tenth = connection(&mut shared, &[ws("shared", 10)]);
        let mut elsewhere = connection(&mut other, &[ws("other", 1)]);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let is_open = |connection: &mut oneshot::Receiver<()>| {
            connection.try_recv() == Err(oneshot::error::TryRecvError::Empty)
        };

        registry.cancel_scope("shared", "root/tls/a/websocket/1");
        first.await.unwrap_err();
        nested.await.unwrap_err();
        for connection in [&mut without, &mut tenth, &mut elsewhere] {
            assert!(is_open(connection));
        }

        // A scope ends with the one around it, and what is accepted afterwards goes on.
        let mut later = connection(&mut shared, &[ws("shared", 1)]);
        registry.cancel_scope("shared", "root/tls/a");
        tenth.await.unwrap_err();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(is_open(&mut later) && is_open(&mut without));
        registry.cancel_scope("shared", "missing");
        assert!(is_open(&mut later));
        registry.cancel_inbound("shared");
        later.await.unwrap_err();
        without.await.unwrap_err();
        assert!(is_open(&mut elsewhere));
    }

    #[tokio::test]
    async fn zero_grace_cancels_immediately() {
        let marker = Arc::new(());
        let owned = marker.clone();
        let mut tasks = ListenerTasks::with_grace(None, Duration::ZERO);
        tasks.spawn(async move {
            let _owned = owned;
            std::future::pending::<()>().await;
        });
        drop(tasks);
        tokio::task::yield_now().await;
        assert_eq!(Arc::strong_count(&marker), 1);
    }

    #[tokio::test]
    async fn quic_reload_disconnects_connections_and_accepts_new_peers() {
        // Concurrent harness forks can retain even CLOEXEC sockets until exec completes.
        if std::env::var_os("SHOES_QUIC_RETIREMENT_TEST_CHILD").is_none() {
            shoes_test_support::isolated::run_isolated(
                "listener_tasks::tests::quic_reload_disconnects_connections_and_accepts_new_peers",
                "SHOES_QUIC_RETIREMENT_TEST_CHILD",
                "1",
            );
            return;
        }
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let mut server_config = quinn::ServerConfig::with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
        let memory_bytes = crate::resources::configure_quic(&mut server_config, 100, 0);
        let client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        #[cfg(windows)]
        assert_eq!(
            QuicListener::bind_all(
                "0.0.0.0:0".parse().unwrap(),
                server_config.clone(),
                4,
                memory_bytes,
            )
            .unwrap()
            .len(),
            1,
        );
        let occupied = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        assert!(
            QuicListener::bind_all(
                occupied.local_addr().unwrap(),
                server_config.clone(),
                1,
                memory_bytes,
            )
            .is_err()
        );
        let create_listener = |address| {
            QuicListener::bind_all(address, server_config.clone(), 1, memory_bytes)
                .unwrap()
                .pop()
                .unwrap()
        };
        let retirements = QuicRetirements::default();
        // Keeps the released port out of the OS ephemeral pool used by parallel tests.
        let start = rand::random::<u16>() % 10000;
        let reservation = (0..10000)
            .map(|offset| 10000 + (start + offset) % 10000)
            .find_map(|port| std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).ok())
            .expect("no non-ephemeral UDP test port available");
        let bind_address = reservation.local_addr().unwrap();
        drop(reservation);
        let listener = retirements
            .track(async { create_listener(bind_address) })
            .await;
        let bind_address = listener.local_addr().unwrap();
        let target = std::net::SocketAddr::from(([127, 0, 0, 1], bind_address.port()));
        let create_client = || {
            let mut client = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
            client.set_default_client_config(client_config.clone());
            client
        };
        let client = create_client();
        let (client_conn, server_conn) = tokio::join!(
            async { client.connect(target, "localhost").unwrap().await.unwrap() },
            async {
                listener
                    .accept()
                    .await
                    .unwrap()
                    .accept()
                    .unwrap()
                    .await
                    .unwrap()
            },
        );
        client_conn
            .send_datagram(bytes::Bytes::from_static(b"before"))
            .unwrap();
        assert_eq!(server_conn.read_datagram().await.unwrap(), b"before"[..]);

        drop(listener);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), server_conn.closed())
                .await
                .unwrap(),
            quinn::ConnectionError::LocallyClosed,
        ));
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), client_conn.closed())
                .await
                .unwrap(),
            quinn::ConnectionError::ApplicationClosed(_),
        ));
        drop(server_conn);
        drop(client_conn);
        retirements.wait().await.unwrap();
        // A non-reuse socket proves retirement released the kernel port, not just Quinn state.
        drop(std::net::UdpSocket::bind(bind_address).unwrap());
        let listener = create_listener(bind_address);
        for _ in 0..12 {
            let client = create_client();
            let (connected, accepted) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(
                    async { client.connect(target, "localhost").unwrap().await },
                    async { listener.accept().await.unwrap().accept().unwrap().await },
                )
            })
            .await
            .expect("reload lost a new QUIC handshake");
            connected.unwrap().close(0u32.into(), b"done");
            accepted.unwrap();
        }
    }
}
