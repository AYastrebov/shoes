//! The points where upstream's code reports to the KVN layer.

use std::sync::{LazyLock, atomic::Ordering};

use parking_lot::Mutex;
use tokio::sync::watch;

use crate::atomic::AtomicU64;

type Notify = Box<dyn FnOnce() + Send>;

static TUN_READY: Mutex<Option<Notify>> = Mutex::new(None);

/// Calls `notify` once, when the next TUN server is up.
pub(crate) fn on_tun_ready(notify: impl FnOnce() + Send + 'static) {
    *TUN_READY.lock() = Some(Box::new(notify));
}

pub(crate) fn forget_tun_ready() {
    *TUN_READY.lock() = None;
}

/// The TUN server is up.
pub(crate) fn tun_ready() {
    let notify = TUN_READY.lock().take();
    if let Some(notify) = notify {
        notify();
    }
}

static UPLOADED: AtomicU64 = AtomicU64::new(0);
static DOWNLOADED: AtomicU64 = AtomicU64::new(0);

/// A packet was read from the TUN device.
pub(crate) fn uploaded(bytes: usize) {
    UPLOADED.fetch_add(bytes as u64, Ordering::Relaxed);
}

/// A packet is being written to the TUN device.
pub(crate) fn downloaded(bytes: usize) {
    DOWNLOADED.fetch_add(bytes as u64, Ordering::Relaxed);
}

/// Bytes read from and written to the TUN device since the last reset.
pub(crate) fn traffic() -> (u64, u64) {
    (
        UPLOADED.load(Ordering::Relaxed),
        DOWNLOADED.load(Ordering::Relaxed),
    )
}

pub(crate) fn reset_traffic() {
    UPLOADED.store(0, Ordering::Relaxed);
    DOWNLOADED.store(0, Ordering::Relaxed);
}

static NETWORK: LazyLock<watch::Sender<()>> = LazyLock::new(|| watch::Sender::new(()));

/// Reports the device's network changes from now on. A tunnel holds this while it is up, which is
/// also what counts it in [`network_changed`].
pub(crate) fn network_changes() -> watch::Receiver<()> {
    NETWORK.subscribe()
}

/// Tells the tunnels that the device's network changed. Returns how many there are.
pub(crate) fn network_changed() -> usize {
    NETWORK.send_replace(());
    NETWORK.receiver_count()
}
