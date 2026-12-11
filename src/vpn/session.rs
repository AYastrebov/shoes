//! What a running VPN session shares with the tunnel that owns it.

use std::{
    io,
    net::IpAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::{
    ip_stack::{egress::OutputReceiver, packet::PacketBuffer, wake::Wake},
    tcp::carrier_dialer::CarrierDialer,
};

/// One configured VPN server and the protocol it speaks.
#[async_trait]
pub(super) trait Vpn: Send + Sync {
    fn label(&self) -> &'static str;
    /// Logs in and sets up a link.
    async fn establish(&self, dialer: &dyn CarrierDialer) -> io::Result<Link>;
}

/// An open link, whose packets do not flow until `session` runs.
pub(super) struct Link {
    pub addresses: Vec<IpAddr>,
    /// The DNS servers the server gave, preferred first.
    pub dns: Vec<IpAddr>,
    pub mtu: u16,
    pub session: Box<dyn Session>,
}

#[async_trait]
pub(super) trait Session: Send {
    /// Carries packets until either side ends the session, then says goodbye.
    async fn run(self: Box<Self>, ports: Ports, state: &State) -> io::Result<()>;
}

/// The IP stack's ends of the packet queues.
pub(super) struct Ports {
    pub output: OutputReceiver,
    pub input: Input,
}

pub(super) struct Input {
    pub sender: mpsc::Sender<PacketBuffer>,
    pub wake: Wake,
}

impl Input {
    /// Waits while the stack is busy, which closes the server's TCP window.
    pub async fn send(&self, ip: &[u8]) -> io::Result<()> {
        self.sender
            .send(PacketBuffer::copy_from_slice(ip))
            .await
            .map_err(|_| io::Error::other("the IP stack stopped"))?;
        self.wake.notify();
        Ok(())
    }
}

/// A session's liveness, shared by its reader, its writer and the tunnel.
pub(super) struct State {
    /// The session is over; new connections need another.
    pub dead: CancellationToken,
    /// This side wants out; the writer says goodbye first.
    pub stop: CancellationToken,
    epoch: Instant,
    last_rx: AtomicU64,
}

impl State {
    pub fn new(dead: CancellationToken, stop: CancellationToken) -> Self {
        Self {
            dead,
            stop,
            epoch: Instant::now(),
            last_rx: AtomicU64::new(0),
        }
    }

    pub fn is_dead(&self) -> bool {
        self.dead.is_cancelled()
    }

    pub fn stopping(&self) -> bool {
        self.stop.is_cancelled()
    }

    pub fn received(&self) {
        let ms = self.epoch.elapsed().as_millis() as u64;
        self.last_rx.store(ms, Ordering::Relaxed);
    }

    pub fn last_received(&self) -> Instant {
        self.epoch + Duration::from_millis(self.last_rx.load(Ordering::Relaxed))
    }

    pub async fn changed(&self) {
        tokio::select! {
            _ = self.dead.cancelled() => {}
            _ = self.stop.cancelled() => {}
        }
    }

    /// Runs a write unless the session ends first. A write parked on a dead socket would
    /// otherwise outlive the session until the kernel gave up. `false` means it ended mid-write:
    /// part of a frame may be out, so nothing can follow it, not even a goodbye.
    pub async fn raced(&self, write: impl Future<Output = io::Result<()>>) -> io::Result<bool> {
        tokio::select! {
            biased;
            _ = self.changed() => Ok(false),
            done = write => done.map(|()| true),
        }
    }

    /// Runs both directions until both are done; either one ending ends the session.
    pub async fn join(
        &self,
        reader: impl Future<Output = io::Result<()>>,
        writer: impl Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        let (read, written) = tokio::join!(
            async {
                let result = reader.await;
                self.dead.cancel();
                result
            },
            async {
                let result = writer.await;
                self.dead.cancel();
                result
            },
        );
        read.and(written)
    }
}
