use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use hyper_tungstenite::tungstenite::{
    Message,
    protocol::{CloseFrame, frame::coding::CloseCode},
};
use serde_json::json;
use tokio::sync::{OwnedSemaphorePermit, mpsc, watch};
use tokio_util::sync::CancellationToken;

use super::{ApiState, json_bytes};

/// How often samples are made. Connection subscribers with this interval share one list.
const SHARED_INTERVAL: Duration = Duration::from_secs(1);

/// What the serialized connection lists of one controller share.
#[derive(Default)]
pub struct Lists {
    /// Held by each subscriber that is sent the shared list.
    readers: Arc<()>,
    /// The latest list exceeded the response limit, which is logged once.
    oversized: AtomicBool,
}

pub struct Sample {
    /// Of `connections`. 0 when nobody reads the shared list and it was not made;
    /// every subscriber has seen a later one by then.
    sequence: u64,
    pub connections: Result<Bytes, Arc<io::Error>>,
    pub traffic: Bytes,
    pub memory: Bytes,
    pub rss: u64,
}

impl Sample {
    pub fn initial() -> Self {
        Self {
            sequence: 0,
            connections: Ok(Bytes::from_static(
                b"{\"uploadTotal\":0,\"downloadTotal\":0,\"memory\":0,\"connections\":[]}",
            )),
            traffic: Bytes::from_static(b"{\"up\":0,\"down\":0,\"upTotal\":0,\"downTotal\":0}"),
            memory: Bytes::from_static(b"{\"inuse\":0,\"oslimit\":0}"),
            rss: 0,
        }
    }
}

struct SerializedConnections {
    sequence: u64,
    bytes: Result<Bytes, Arc<io::Error>>,
}

impl SerializedConnections {
    fn new(snapshot: crate::control::flows::ConnectionsSnapshot) -> Self {
        Self {
            sequence: snapshot.sequence,
            bytes: json_bytes(&snapshot).map_err(Arc::new),
        }
    }
}

async fn snapshot(
    flows: Arc<crate::control::flows::FlowRegistry>,
    gate: Arc<tokio::sync::Semaphore>,
    lists: &Lists,
    rss: u64,
) -> io::Result<SerializedConnections> {
    let permit = gate.acquire_owned().await.map_err(io::Error::other)?;
    let snapshot = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        SerializedConnections::new(flows.snapshot(rss))
    })
    .await
    .map_err(io::Error::other)?;
    let oversized = snapshot.bytes.is_err();
    if !lists.oversized.swap(oversized, Ordering::Relaxed) && oversized {
        log::warn!(
            "Clash API connection snapshot exceeds response limit; retaining complete tracking"
        );
    }
    Ok(snapshot)
}

pub(super) async fn connections(state: &ApiState) -> io::Result<Bytes> {
    let rss = state.samples.borrow().rss;
    let (flows, gate) = (state.runtime.flows.clone(), state.snapshots.clone());
    snapshot(flows, gate, &state.lists, rss)
        .await?
        .bytes
        .map_err(|error| io::Error::new(error.kind(), error))
}

pub async fn sample(state: Arc<ApiState>, sender: watch::Sender<Sample>) {
    let mut interval = tokio::time::interval_at(
        tokio::time::Instant::now() + SHARED_INTERVAL,
        SHARED_INTERVAL,
    );
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let (mut previous_upload, mut previous_download, mut rss) = (0, 0, 0);
    let mut previous = Instant::now();
    let mut rss_failed = false;
    loop {
        tokio::select! { _ = state.cancel.cancelled() => return, _ = interval.tick() => {} }
        match memory_stats::memory_stats() {
            Some(memory) => {
                rss = memory.physical_mem as u64;
                rss_failed = false;
            }
            None if !rss_failed => {
                log::warn!("Clash API could not sample process RSS; keeping last sample");
                rss_failed = true;
            }
            None => {}
        }
        let (upload_total, download_total) = state.runtime.flows.totals();
        let elapsed = previous.elapsed().as_secs_f64();
        previous = Instant::now();
        let upload_rate = (upload_total.saturating_sub(previous_upload) as f64 / elapsed) as u64;
        let download_rate =
            (download_total.saturating_sub(previous_download) as f64 / elapsed) as u64;
        let traffic = json_bytes(&json!({
            "up": upload_rate,
            "down": download_rate,
            "upTotal": upload_total,
            "downTotal": download_total,
        }))
        .expect("bounded traffic DTO");
        (previous_upload, previous_download) = (upload_total, download_total);
        let mut sample = Sample {
            traffic,
            memory: json_bytes(&json!({"inuse":rss,"oslimit":0})).unwrap(),
            rss,
            ..Sample::initial()
        };
        // The list costs far more than the totals, so it is made only to be read.
        if Arc::strong_count(&state.lists.readers) > 1 {
            let (flows, gate) = (state.runtime.flows.clone(), state.snapshots.clone());
            let Ok(list) = snapshot(flows, gate, &state.lists, rss).await else {
                return;
            };
            (sample.sequence, sample.connections) = (list.sequence, list.bytes);
        }
        sender.send_replace(sample);
    }
}

#[derive(Clone, Copy)]
pub enum Kind {
    Connections,
    Traffic,
    Memory,
    Logs,
    RuleSets,
}

pub struct Subscription {
    pub kind: Kind,
    interval: Duration,
    level: log::LevelFilter,
    structured: bool,
}

impl Subscription {
    pub fn parse(path: &str, query: &HashMap<String, String>) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid stream parameters");
        let kind = match path {
            "connections" => Kind::Connections,
            "traffic" => Kind::Traffic,
            "memory" => Kind::Memory,
            "logs" => Kind::Logs,
            "shoes/rule-sets/changes" => Kind::RuleSets,
            _ => return Err(invalid()),
        };
        let interval: u64 = query
            .get("interval")
            .map(|value| value.parse())
            .transpose()
            .map_err(|_| invalid())?
            .unwrap_or(1000);
        if !(250..=60000).contains(&interval) {
            return Err(invalid());
        }
        let level = query.get("level").map(String::as_str).unwrap_or("info");
        let level = crate::logging::parse_log_level(match level {
            "warning" => "warn",
            "silent" => "off",
            level => level,
        })
        .ok_or_else(invalid)?;
        let structured = match query.get("format").map(String::as_str) {
            None | Some("") => false,
            Some("structured") => true,
            _ => return Err(invalid()),
        };
        Ok(Self {
            kind,
            interval: Duration::from_millis(interval),
            level,
            structured,
        })
    }
}

struct Source {
    runtime: Arc<crate::control::runtime::ControlRuntime>,
    first: bool,
    last_sequence: u64,
    subscription: Subscription,
    samples: watch::Receiver<Sample>,
    logs: Option<tokio::sync::broadcast::Receiver<crate::control::logs::LogEvent>>,
    interval: tokio::time::Interval,
    snapshots: Arc<tokio::sync::Semaphore>,
    lists: Arc<Lists>,
    _reader: Option<Arc<()>>,
    activated: watch::Receiver<()>,
    rule_sets_revision: Option<String>,
}

impl Source {
    fn new(state: &ApiState, subscription: Subscription) -> Self {
        let mut interval = tokio::time::interval_at(
            tokio::time::Instant::now() + subscription.interval,
            subscription.interval,
        );
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let logs =
            matches!(subscription.kind, Kind::Logs).then(|| state.runtime.logs.sender.subscribe());
        let mut samples = state.samples.clone();
        samples.borrow_and_update();
        // Before the first frame, so the next shared list is already made for it.
        let reader = (matches!(subscription.kind, Kind::Connections)
            && subscription.interval == SHARED_INTERVAL)
            .then(|| state.lists.readers.clone());
        // Subscribed before the first read, so no activation falls between them.
        let activated = state.runtime.activated.subscribe();
        Self {
            activated,
            rule_sets_revision: None,
            runtime: state.runtime.clone(),
            first: true,
            last_sequence: 0,
            subscription,
            samples,
            logs,
            interval,
            snapshots: state.snapshots.clone(),
            lists: state.lists.clone(),
            _reader: reader,
        }
    }

    async fn next(&mut self) -> io::Result<Bytes> {
        match self.subscription.kind {
            Kind::Logs => loop {
                match self.logs.as_mut().expect("log subscription").recv().await {
                    Ok(event) if event.level.to_level_filter() <= self.subscription.level => {
                        let level = crate::control::logs::level_name(event.level.to_level_filter());
                        return json_bytes(&if self.subscription.structured {
                            json!({"time":event.time,"level":level,"message":event.message,"fields":[]})
                        } else {
                            json!({"type":level,"payload":event.message})
                        });
                    }
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => return Err(io::ErrorKind::BrokenPipe.into()),
                }
            },
            Kind::Connections => {
                if self.first || self.subscription.interval != SHARED_INTERVAL {
                    if !self.first {
                        self.interval.tick().await;
                    }
                    let rss = self.samples.borrow().rss;
                    let (flows, gate) = (self.runtime.flows.clone(), self.snapshots.clone());
                    let snapshot = snapshot(flows, gate, &self.lists, rss).await?;
                    self.first = false;
                    self.last_sequence = snapshot.sequence;
                    return snapshot
                        .bytes
                        .map_err(|error| io::Error::new(error.kind(), error));
                }
                loop {
                    self.samples.changed().await.map_err(io::Error::other)?;
                    let sample = self.samples.borrow_and_update();
                    // A shared snapshot may finish serializing after a newer first frame.
                    if sample.sequence > self.last_sequence {
                        self.last_sequence = sample.sequence;
                        return sample
                            .connections
                            .clone()
                            .map_err(|error| io::Error::new(error.kind(), error));
                    }
                }
            }
            Kind::RuleSets => loop {
                if !std::mem::take(&mut self.first) {
                    self.activated.changed().await.map_err(io::Error::other)?;
                }
                let Ok(generation) = self.runtime.generation() else {
                    continue;
                };
                let known = self.rule_sets_revision.clone();
                let (revision, notice) =
                    crate::control::rule_sets::render(self.snapshots.clone(), move || {
                        let revision = generation.rule_sets.revision();
                        let notice = if known.as_ref() == Some(&revision) {
                            None
                        } else {
                            Some(json_bytes(&generation.rule_sets.summary())?)
                        };
                        Ok((revision, notice))
                    })
                    .await?;
                self.rule_sets_revision = Some(revision);
                if let Some(notice) = notice {
                    return Ok(notice);
                }
            },
            Kind::Traffic | Kind::Memory => {
                if std::mem::take(&mut self.first) && matches!(self.subscription.kind, Kind::Memory)
                {
                    return Ok(Sample::initial().memory);
                }
                self.samples.changed().await.map_err(io::Error::other)?;
                let sample = self.samples.borrow_and_update();
                Ok(match self.subscription.kind {
                    Kind::Traffic => sample.traffic.clone(),
                    _ => sample.memory.clone(),
                })
            }
        }
    }
}

pub async fn websocket(
    state: Arc<ApiState>,
    websocket: hyper_tungstenite::HyperWebsocket,
    subscription: Subscription,
    permit: OwnedSemaphorePermit,
    connection_permit: Arc<OwnedSemaphorePermit>,
) {
    let Ok(websocket) = websocket.await else {
        return;
    };
    serve_websocket(state, websocket, subscription, permit, connection_permit).await;
}

async fn serve_websocket<S>(
    state: Arc<ApiState>,
    websocket: hyper_tungstenite::WebSocketStream<S>,
    subscription: Subscription,
    _permit: OwnedSemaphorePermit,
    _connection_permit: Arc<OwnedSemaphorePermit>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut sink, mut incoming) = websocket.split();
    let mut source = Source::new(&state, subscription);
    'stream: loop {
        // Ping/Pong handling must not cancel a pending initial snapshot or interval tick.
        let next = source.next();
        tokio::pin!(next);
        loop {
            let (message, data_frame) = tokio::select! {
                _ = state.cancel.cancelled() => break 'stream,
                data = &mut next => match data {
                    Ok(data) => (Message::Text(String::from_utf8(data.to_vec()).expect("JSON UTF8").into()), true),
                    Err(error) if error.kind() == io::ErrorKind::FileTooLarge => (Message::Close(Some(CloseFrame {
                        code: CloseCode::Size,
                        reason: "response exceeds 32 MiB".into(),
                    })), true),
                    Err(_) => break 'stream,
                },
                received = incoming.next() => match received {
                    Some(Ok(Message::Ping(bytes))) => (Message::Pong(bytes), false),
                    Some(Ok(Message::Pong(_))) => continue,
                    _ => break 'stream,
                },
            };
            let closing = message.is_close();
            if !matches!(
                tokio::time::timeout(Duration::from_secs(5), sink.send(message)).await,
                Ok(Ok(()))
            ) {
                break 'stream;
            }
            if closing {
                break 'stream;
            }
            if data_frame {
                break;
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_millis(250), sink.close()).await;
}

pub async fn http(
    state: Arc<ApiState>,
    sender: mpsc::Sender<Result<hyper::body::Frame<Bytes>, io::Error>>,
    subscription: Subscription,
    connection: CancellationToken,
    _permit: OwnedSemaphorePermit,
) {
    let mut source = Source::new(&state, subscription);
    loop {
        let data = tokio::select! {
            _ = state.cancel.cancelled() => break,
            _ = sender.closed() => return,
            data = source.next() => match data { Ok(data) => data, Err(_) => break },
        };
        let mut line = Vec::with_capacity(data.len() + 1);
        line.extend_from_slice(&data);
        line.push(b'\n');
        if !matches!(
            tokio::time::timeout(
                Duration::from_secs(5),
                sender.send(Ok(hyper::body::Frame::data(line.into())))
            )
            .await,
            Ok(Ok(()))
        ) {
            break;
        }
    }
    connection.cancel();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::flows::{FlowContext, FlowInfo};
    use crate::control::runtime::ControlService;
    use futures::FutureExt;

    #[tokio::test]
    async fn connection_notes_reach_http_and_websocket_snapshots() {
        use crate::control::connection_notes::Phase;
        tokio::time::timeout(Duration::from_secs(3), async {
            for enabled in [false, true] {
                let config = crate::config::ControlConfig {
                    listeners: vec![
                        serde_yaml::from_str(&format!(
                            "clash_api_address: '127.0.0.1:0'\nsecret: test\nconnection_notes: {enabled}"
                        ))
                        .unwrap(),
                    ],
                    ..Default::default()
                };
                let mut service = ControlService::new(config).unwrap();
                let (sender, samples) = watch::channel(Sample::initial());
                let state = Arc::new(ApiState {
                    runtime: service.runtime.clone(),
                    samples,
                    tasks: Default::default(),
                    cancel: CancellationToken::new(),
                    snapshots: Arc::new(tokio::sync::Semaphore::new(2)),
                    lists: Default::default(),
                });
                let context = FlowContext {
                    registry: service.runtime.flows.clone(),
                    generation: 1,
                    inbound: "test".into(),
                    scope: "root".into(),
                    protocol: "Socks5".into(),
                };
                let notes = context.registry.start_notes();
                if let Some(notes) = &notes {
                    notes.event(Phase::Routing, format_args!("fixture route"));
                }
                let guard = context.register(
                    "tcp",
                    &crate::address::NetLocation::from_str("fixture.test:443", None)
                        .unwrap()
                        .into(),
                    vec!["DIRECT".into()],
                    "all",
                    FlowInfo {
                        notes,
                        ..Default::default()
                    },
                );
                let http: serde_json::Value =
                    serde_json::from_slice(&connections(&state).await.unwrap()).unwrap();
                assert_eq!(http["connections"][0].get("notes").is_some(), enabled);
                if enabled {
                    assert_eq!(http["connections"][0]["notes"][0]["text"], "fixture route");
                }

                let (client, server) = tokio::io::duplex(65536);
                let server = hyper_tungstenite::WebSocketStream::from_raw_socket(
                    server,
                    hyper_tungstenite::tungstenite::protocol::Role::Server,
                    None,
                )
                .await;
                let mut client = hyper_tungstenite::WebSocketStream::from_raw_socket(
                    client,
                    hyper_tungstenite::tungstenite::protocol::Role::Client,
                    None,
                )
                .await;
                let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(serve_websocket(
                    state.clone(),
                    server,
                    Subscription::parse("connections", &HashMap::new()).unwrap(),
                    service.runtime.subscribers.clone().try_acquire_owned().unwrap(),
                    Arc::new(service.runtime.connections.clone().try_acquire_owned().unwrap()),
                )));
                let first = client.next().await.unwrap().unwrap().into_data();
                assert_eq!(serde_json::from_slice::<serde_json::Value>(&first).unwrap(), http);

                if let Some(notes) = &guard.entry.notes {
                    notes.event(Phase::Setup, format_args!("outbound ready"));
                }
                let sample = SerializedConnections::new(context.registry.snapshot(0));
                let updated = sample.bytes.as_ref().unwrap().clone();
                sender.send_replace(Sample {
                    sequence: sample.sequence,
                    connections: sample.bytes,
                    ..Sample::initial()
                });
                assert_eq!(
                    client.next().await.unwrap().unwrap().into_data().as_ref(),
                    updated.as_ref()
                );
                if enabled {
                    let updated: serde_json::Value = serde_json::from_slice(&updated).unwrap();
                    assert_eq!(updated["connections"][0]["notes"][1]["phase"], "setup");
                }
                drop(guard);
                let sample = SerializedConnections::new(context.registry.snapshot(0));
                sender.send_replace(Sample {
                    sequence: sample.sequence,
                    connections: sample.bytes,
                    ..Sample::initial()
                });
                let closed = client.next().await.unwrap().unwrap().into_data();
                let closed: serde_json::Value = serde_json::from_slice(&closed).unwrap();
                assert_eq!(closed["connections"], json!([]));
                state.cancel.cancel();
                task.await.unwrap();
                service.shutdown().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn websocket_write_deadline_releases_subscription_and_connection() {
        let service = ControlService::new(Default::default()).unwrap();
        let runtime = service.runtime.clone();
        let subscriptions = runtime.subscribers.available_permits();
        let connections = runtime.connections.available_permits();
        let (_sender, samples) = watch::channel(Sample::initial());
        let state = Arc::new(ApiState {
            runtime: runtime.clone(),
            samples,
            tasks: Default::default(),
            cancel: CancellationToken::new(),
            snapshots: Arc::new(tokio::sync::Semaphore::new(2)),
            lists: Default::default(),
        });
        let (_client, server) = tokio::io::duplex(1);
        let server = hyper_tungstenite::WebSocketStream::from_raw_socket(
            server,
            hyper_tungstenite::tungstenite::protocol::Role::Server,
            None,
        )
        .await;
        let task = serve_websocket(
            state,
            server,
            Subscription::parse("memory", &HashMap::new()).unwrap(),
            runtime.subscribers.clone().try_acquire_owned().unwrap(),
            Arc::new(runtime.connections.clone().try_acquire_owned().unwrap()),
        );
        tokio::pin!(task);
        assert!(task.as_mut().now_or_never().is_none());
        assert_eq!(runtime.subscribers.available_permits(), subscriptions - 1);
        assert_eq!(runtime.connections.available_permits(), connections - 1);
        tokio::time::advance(Duration::from_millis(4999)).await;
        assert!(task.as_mut().now_or_never().is_none());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(task.as_mut().now_or_never().is_none());
        tokio::time::advance(Duration::from_millis(250)).await;
        assert!(task.as_mut().now_or_never().is_some());
        assert_eq!(runtime.subscribers.available_permits(), subscriptions);
        assert_eq!(runtime.connections.available_permits(), connections);
    }

    #[tokio::test(start_paused = true)]
    async fn http_write_deadline_releases_subscription_and_cancels_connection() {
        let service = ControlService::new(Default::default()).unwrap();
        let runtime = service.runtime.clone();
        let subscriptions = runtime.subscribers.available_permits();
        let (samples_sender, samples) = watch::channel(Sample::initial());
        let state = Arc::new(ApiState {
            runtime: runtime.clone(),
            samples,
            tasks: Default::default(),
            cancel: CancellationToken::new(),
            snapshots: Arc::new(tokio::sync::Semaphore::new(2)),
            lists: Default::default(),
        });
        let (sender, receiver) = mpsc::channel(1);
        let connection = CancellationToken::new();
        let task = http(
            state,
            sender,
            Subscription::parse("memory", &HashMap::new()).unwrap(),
            connection.clone(),
            runtime.subscribers.clone().try_acquire_owned().unwrap(),
        );
        tokio::pin!(task);
        assert!(task.as_mut().now_or_never().is_none());
        assert_eq!(receiver.len(), 1);
        samples_sender.send_replace(Sample::initial());
        assert!(task.as_mut().now_or_never().is_none());
        assert_eq!(runtime.subscribers.available_permits(), subscriptions - 1);
        tokio::time::advance(Duration::from_millis(4999)).await;
        assert!(task.as_mut().now_or_never().is_none());
        assert!(!connection.is_cancelled());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(task.as_mut().now_or_never().is_some());
        assert_eq!(runtime.subscribers.available_permits(), subscriptions);
        assert!(connection.is_cancelled());
    }

    #[tokio::test]
    async fn oversized_snapshot_closes_websocket_with_size_reason() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let error = json_bytes(&"x".repeat(32 * 1024 * 1024)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
            let service = ControlService::new(Default::default()).unwrap();
            let (sender, samples) = watch::channel(Sample::initial());
            let state = Arc::new(ApiState {
                runtime: service.runtime.clone(),
                samples,
                tasks: Default::default(),
                cancel: CancellationToken::new(),
                snapshots: Arc::new(tokio::sync::Semaphore::new(2)),
                lists: Default::default(),
            });
            let (client, server) = tokio::io::duplex(4096);
            let server = hyper_tungstenite::WebSocketStream::from_raw_socket(
                server,
                hyper_tungstenite::tungstenite::protocol::Role::Server,
                None,
            )
            .await;
            let mut client = hyper_tungstenite::WebSocketStream::from_raw_socket(
                client,
                hyper_tungstenite::tungstenite::protocol::Role::Client,
                None,
            )
            .await;
            let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(serve_websocket(
                state,
                server,
                Subscription::parse("connections", &HashMap::new()).unwrap(),
                service
                    .runtime
                    .subscribers
                    .clone()
                    .try_acquire_owned()
                    .unwrap(),
                Arc::new(
                    service
                        .runtime
                        .connections
                        .clone()
                        .try_acquire_owned()
                        .unwrap(),
                ),
            )));
            assert!(client.next().await.unwrap().unwrap().is_text());
            sender.send_replace(Sample {
                sequence: u64::MAX,
                connections: Err(Arc::new(error)),
                ..Sample::initial()
            });
            let Message::Close(Some(frame)) = client.next().await.unwrap().unwrap() else {
                panic!("expected a close frame")
            };
            assert_eq!(frame.code, CloseCode::Size);
            assert_eq!(frame.reason, "response exceeds 32 MiB");
            task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelled_first_snapshot_stays_immediate() {
        let service = ControlService::new(Default::default()).unwrap();
        let (_sender, samples) = watch::channel(Sample::initial());
        let state = ApiState {
            runtime: service.runtime.clone(),
            samples,
            tasks: Default::default(),
            cancel: CancellationToken::new(),
            snapshots: Arc::new(tokio::sync::Semaphore::new(0)),
            lists: Default::default(),
        };
        let mut source = Source::new(
            &state,
            Subscription::parse("connections", &HashMap::new()).unwrap(),
        );
        assert!(source.next().now_or_never().is_none());
        state.snapshots.add_permits(1);
        let bytes = tokio::time::timeout(Duration::from_millis(500), source.next())
            .await
            .unwrap()
            .unwrap();
        let snapshot: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(snapshot["connections"], json!([]));
        assert!(source.last_sequence > 0);
    }

    #[tokio::test]
    async fn initial_snapshot_fences_an_older_shared_snapshot_published_later() {
        let service = ControlService::new(Default::default()).unwrap();
        let (sender, samples) = watch::channel(Sample::initial());
        let state = ApiState {
            runtime: service.runtime.clone(),
            samples,
            tasks: Default::default(),
            cancel: CancellationToken::new(),
            snapshots: Arc::new(tokio::sync::Semaphore::new(2)),
            lists: Default::default(),
        };
        let mut source = Source::new(
            &state,
            Subscription::parse("connections", &HashMap::new()).unwrap(),
        );
        let guard = FlowContext {
            registry: state.runtime.flows.clone(),
            generation: 1,
            inbound: "test".into(),
            scope: "root".into(),
            protocol: "Socks5".into(),
        }
        .register(
            "tcp",
            &crate::address::NetLocation::from_str("example.com:80", None)
                .unwrap()
                .into(),
            Vec::new(),
            "all",
            FlowInfo::default(),
        );
        guard.entry.counters.upload(10);
        let older = state.runtime.flows.snapshot(0);
        guard.entry.counters.upload(20);
        drop(guard);

        let first: serde_json::Value =
            serde_json::from_slice(&source.next().await.unwrap()).unwrap();
        assert_eq!(first["uploadTotal"], 30);
        assert_eq!(first["connections"], json!([]));
        assert!(first.get("sequence").is_none());

        // Hold serialization/publication of the shared sample until after the first frame.
        let older = SerializedConnections::new(older);
        sender.send_replace(Sample {
            sequence: older.sequence,
            connections: older.bytes,
            ..Sample::initial()
        });
        let next = source.next();
        tokio::pin!(next);
        assert!(next.as_mut().now_or_never().is_none());
        // A sample made without a list is passed over too.
        sender.send_replace(Sample::initial());
        assert!(next.as_mut().now_or_never().is_none());

        let newer = SerializedConnections::new(state.runtime.flows.snapshot(0));
        sender.send_replace(Sample {
            sequence: newer.sequence,
            connections: newer.bytes,
            ..Sample::initial()
        });
        let second: serde_json::Value = serde_json::from_slice(&next.await.unwrap()).unwrap();
        assert_eq!(first, second);
    }

    #[tokio::test(start_paused = true)]
    async fn the_shared_list_is_made_only_while_it_is_read() {
        let service = ControlService::new(Default::default()).unwrap();
        let (sender, samples) = watch::channel(Sample::initial());
        let state = Arc::new(ApiState {
            runtime: service.runtime.clone(),
            samples,
            tasks: Default::default(),
            cancel: CancellationToken::new(),
            snapshots: Arc::new(tokio::sync::Semaphore::new(2)),
            lists: Default::default(),
        });
        let flows = &state.runtime.flows;
        let guard = FlowContext {
            registry: flows.clone(),
            generation: 1,
            inbound: "test".into(),
            scope: "root".into(),
            protocol: "Socks5".into(),
        }
        .register(
            "tcp",
            &crate::address::NetLocation::from_str("example.com:80", None)
                .unwrap()
                .into(),
            Vec::new(),
            "all",
            FlowInfo::default(),
        );
        guard.entry.counters.upload(10);
        let source = |path: &str, interval: &str| {
            let query = HashMap::from([("interval".to_owned(), interval.to_owned())]);
            Source::new(&state, Subscription::parse(path, &query).unwrap())
        };
        async fn next(source: &mut Source) -> serde_json::Value {
            let frame = tokio::time::timeout(Duration::from_secs(3), source.next());
            serde_json::from_slice(&frame.await.unwrap().unwrap()).unwrap()
        }
        let task =
            tokio_util::task::AbortOnDropHandle::new(tokio::spawn(sample(state.clone(), sender)));

        // Totals, rates and memory need no list. Neither does a subscriber that makes its own.
        let mut traffic = source("traffic", "1000");
        let mut memory = source("memory", "1000");
        let mut slow = source("connections", "60000");
        assert_eq!(next(&mut slow).await["uploadTotal"], 10);
        assert_eq!(next(&mut traffic).await["upTotal"], 10);
        drop(guard);
        let second = next(&mut traffic).await;
        assert_eq!((&second["up"], &second["upTotal"]), (&json!(0), &json!(10)));
        assert_eq!(next(&mut memory).await["inuse"], 0);
        assert!(next(&mut memory).await["inuse"].as_u64().unwrap() > 0);
        assert_eq!(flows.snapshot(0).sequence, 2);
        // One who subscribes just before such a sample is published passes over it.
        assert_eq!(state.samples.borrow().sequence, 0);
        drop(slow);

        // The first frame is the subscriber's own, the following ones come every second.
        let mut reader = source("connections", "1000");
        let started = tokio::time::Instant::now();
        assert_eq!(next(&mut reader).await["uploadTotal"], 10);
        assert!(started.elapsed() < Duration::from_millis(100));
        for frames in 1..=2 {
            assert_eq!(next(&mut reader).await["uploadTotal"], 10);
            assert!(started.elapsed() < Duration::from_millis(frames * 1000 + 100));
        }
        assert_eq!(flows.snapshot(0).sequence, 6);

        drop(reader);
        for _ in 0..3 {
            next(&mut traffic).await;
        }
        assert_eq!(flows.snapshot(0).sequence, 7);
        state.cancel.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn an_oversized_list_is_noted_until_one_fits() {
        let service = ControlService::new(Default::default()).unwrap();
        let (_sender, samples) = watch::channel(Sample::initial());
        let state = ApiState {
            runtime: service.runtime.clone(),
            samples,
            tasks: Default::default(),
            cancel: CancellationToken::new(),
            snapshots: Arc::new(tokio::sync::Semaphore::new(2)),
            lists: Default::default(),
        };
        let guard = FlowContext {
            registry: state.runtime.flows.clone(),
            generation: 1,
            inbound: "test".into(),
            scope: "root".into(),
            protocol: "Socks5".into(),
        }
        .register(
            "tcp",
            &crate::address::NetLocation::from_str("example.com:80", None)
                .unwrap()
                .into(),
            vec!["x".repeat(32 * 1024 * 1024)],
            "all",
            FlowInfo::default(),
        );
        // No subscriber is needed: whichever list is too long is noted.
        let error = connections(&state).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::FileTooLarge);
        assert!(state.lists.oversized.load(Ordering::Relaxed));
        drop(guard);
        connections(&state).await.unwrap();
        assert!(!state.lists.oversized.load(Ordering::Relaxed));
    }
}
