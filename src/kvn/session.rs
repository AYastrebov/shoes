//! Runs upstream's FFI service the way a VPN app needs it: a start that reports a bad
//! configuration, an identity for each session, and word of a session that ends by itself.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    time::Duration,
};

use log::{error, info, warn};
use parking_lot::Mutex;
use tokio::sync::oneshot;
use tokio_util::task::AbortOnDropHandle;

use super::hooks;
use crate::{
    ffi::common::{self, TUN_SERVICE, TunServiceHandle},
    tun::SocketProtector,
};

/// How long a start may take. Longer than the timeout of upstream's lookup of a WireGuard
/// endpoint, which describes the problem better than this one can.
const START_TIMEOUT: Duration = Duration::from_secs(12);
const TRAFFIC_INTERVAL: Duration = Duration::from_secs(1);
const ENDED: &str = "service ended without being asked";

/// Called with the bytes uploaded and downloaded in this session.
pub(super) type TrafficCallback = Box<dyn Fn(u64, u64) + Send>;
/// Called with the session and the reason it ended.
pub(super) type StoppedCallback = Box<dyn FnOnce(u32, &str) + Send>;

/// The app's side of a session. The traffic and stopped callbacks run on a thread of their own,
/// where the app may start and stop sessions.
pub(super) struct Host {
    pub protector: Arc<dyn SocketProtector>,
    /// About once a second, while the numbers change.
    pub traffic: Option<TrafficCallback>,
    /// Once, if the session ends without [`stop`]. Not for a failed start.
    pub stopped: Option<StoppedCallback>,
}

enum Event {
    Ready,
    Exited(String),
}

struct Session {
    id: u32,
    stopping: Arc<AtomicBool>,
    /// Whether the service still holds the TUN device.
    alive: Arc<AtomicBool>,
}

/// Held for the whole of a start or a stop.
static SESSION: Mutex<Option<Session>> = Mutex::new(None);
/// Session IDs fit a C `long` on every platform.
static NEXT_ID: AtomicU32 = AtomicU32::new(1);
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);

/// Why the last start failed or the last session ended by itself.
pub(super) fn last_error() -> Option<String> {
    LAST_ERROR.lock().clone()
}

/// Starts a session and waits until it is up. Returns its ID; on an error, see [`last_error`].
/// `device_fd` replaces the one in the configuration.
pub(super) fn start(config: &str, device_fd: Option<i32>, host: Host) -> Result<u32, ()> {
    start_inner(config, device_fd, host).map_err(|error| {
        error!("start: {error}");
        *LAST_ERROR.lock() = Some(error.to_string());
    })
}

fn start_inner(config: &str, device_fd: Option<i32>, host: Host) -> io::Result<u32> {
    if !common::is_lifecycle_thread() {
        return Err(io::Error::other("start called from a shoes worker thread"));
    }
    let mut current = SESSION.lock();
    if common::is_service_running() {
        return Err(io::Error::other("service already running"));
    }
    // Reaps a session that ended by itself.
    *current = None;
    common::stop_service();

    let config = match device_fd {
        Some(fd) => with_device_fd(config, fd)?,
        None => config.to_owned(),
    };
    *LAST_ERROR.lock() = None;
    hooks::reset_traffic();
    let (events, received) = mpsc::channel();
    let alive = Arc::new(AtomicBool::new(true));
    spawn(config, host.protector, events, alive.clone())?;

    let started = match received.recv_timeout(START_TIMEOUT) {
        Ok(Event::Ready) => Ok(()),
        Ok(Event::Exited(reason)) => Err(io::Error::other(reason)),
        Err(RecvTimeoutError::Timeout) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("not started within {START_TIMEOUT:?}"),
        )),
        Err(RecvTimeoutError::Disconnected) => Err(io::Error::other(ENDED)),
    };
    hooks::forget_tun_ready();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let stopping = Arc::new(AtomicBool::new(false));
    let started = started.and_then(|()| {
        let stopping = stopping.clone();
        std::thread::Builder::new()
            .name("shoes-events".into())
            .spawn(move || report(id, &received, &stopping, host.traffic, host.stopped))
    });
    if let Err(error) = started {
        common::stop_service();
        return Err(error);
    }
    *current = Some(Session {
        id,
        stopping,
        alive,
    });
    info!("Started session {id}");
    Ok(id)
}

/// Starts upstream's service, as its own FFI does.
fn spawn(
    config: String,
    protector: Arc<dyn SocketProtector>,
    events: mpsc::Sender<Event>,
    alive: Arc<AtomicBool>,
) -> io::Result<()> {
    let _lifecycle = common::SERVICE_LIFECYCLE.lock();
    let threads = threads();
    crate::thread_util::set_num_threads(threads);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()?;
    crate::tun::set_global_socket_protector(protector);
    let ready = events.clone();
    hooks::on_tun_ready(move || {
        let _ = ready.send(Event::Ready);
    });
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    // Two flags, as stopping clears the one in the handle whether or not the service complied.
    let running = Arc::new(AtomicBool::new(true));
    let service = common::spawn_service(&runtime, config, shutdown_rx, alive);
    let service = AbortOnDropHandle::new(service);
    let exited = running.clone();
    let task = runtime.spawn(async move {
        let result = service.await.map_err(io::Error::other).flatten();
        exited.store(false, Ordering::SeqCst);
        let reason = match &result {
            Ok(()) => ENDED.to_owned(),
            Err(error) => error.to_string(),
        };
        let _ = events.send(Event::Exited(reason));
        result
    });
    *TUN_SERVICE.get_or_init(|| Mutex::new(None)).lock() = Some(TunServiceHandle {
        runtime,
        shutdown_tx: Some(shutdown_tx),
        running,
        task,
    });
    Ok(())
}

/// As many as upstream's own FFI has, on a phone.
fn threads() -> usize {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return 2;
    }
    std::thread::available_parallelism().map_or(2, |threads| threads.get().max(2))
}

fn report(
    id: u32,
    events: &mpsc::Receiver<Event>,
    stopping: &AtomicBool,
    traffic: Option<TrafficCallback>,
    stopped: Option<StoppedCallback>,
) {
    let mut reported = (0, 0);
    loop {
        match events.recv_timeout(TRAFFIC_INTERVAL) {
            Ok(Event::Ready) => {}
            Err(RecvTimeoutError::Timeout) => {
                let current = hooks::traffic();
                if current != reported
                    && !stopping.load(Ordering::SeqCst)
                    && let Some(traffic) = &traffic
                {
                    reported = current;
                    traffic(current.0, current.1);
                }
            }
            Ok(Event::Exited(reason)) => {
                if !stopping.load(Ordering::SeqCst) {
                    warn!("Session {id} ended: {reason}");
                    *LAST_ERROR.lock() = Some(reason.clone());
                    if let Some(stopped) = stopped {
                        stopped(id, &reason);
                    }
                }
                return;
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Stops the session with this ID and no other. Returns whether the TUN device is free, which it
/// also is when there is no such session.
pub(super) fn stop(id: i64) -> bool {
    if !common::is_lifecycle_thread() {
        return false;
    }
    let mut current = SESSION.lock();
    let Some(session) = current.take_if(|session| i64::from(session.id) == id) else {
        warn!("stop: there is no session {id}");
        return true;
    };
    session.stopping.store(true, Ordering::SeqCst);
    common::stop_service();
    !session.alive.load(Ordering::SeqCst)
}

/// The configuration with the descriptor of its TUN device set.
pub(super) fn with_device_fd(config: &str, fd: i32) -> io::Result<String> {
    let invalid = |error| io::Error::new(io::ErrorKind::InvalidInput, error);
    let mut value: serde_yaml::Value =
        serde_yaml::from_str(config).map_err(|error| invalid(error.to_string()))?;
    let tun = value
        .as_sequence_mut()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.as_mapping_mut())
        .find(|entry| entry.contains_key("device_fd") || entry.contains_key("device_name"))
        .ok_or_else(|| invalid("No TUN config found".to_owned()))?;
    tun.insert("device_fd".into(), fd.into());
    serde_yaml::to_string(&value).map_err(|error| invalid(error.to_string()))
}

/// Sets how much is logged, up to the level that the library was initialized with.
pub(super) fn set_log_level(level: &str) -> bool {
    match crate::logging::parse_log_level(level) {
        Some(level) => {
            log::set_max_level(level);
            true
        }
        None => false,
    }
}

/// The most that this build can log.
pub(super) fn max_log_level() -> &'static std::ffi::CStr {
    match log::STATIC_MAX_LEVEL {
        log::LevelFilter::Off => c"off",
        log::LevelFilter::Error => c"error",
        log::LevelFilter::Warn => c"warn",
        log::LevelFilter::Info => c"info",
        log::LevelFilter::Debug => c"debug",
        log::LevelFilter::Trace => c"trace",
    }
}

/// The session's counters as JSON.
pub(super) fn stats() -> String {
    let (upload, download) = hooks::traffic();
    format!(r#"{{"upload_bytes":{upload},"download_bytes":{download}}}"#)
}

#[cfg(all(test, feature = "ffi"))]
mod tests;
