//! An established tunnel: the data path and its upkeep.
//!
//! ```text
//! IP stack --output--> writer --one TLS record per frame--> server
//! IP stack <--input--- reader <--frames parsed as a stream-- server
//!          control --> writer (polled first)
//! ```
//!
//! Each frame goes out with its own `write`, and a burst is flushed once:
//! ocserv requires a TLS record to hold exactly one frame
//! (`worker-vpn.c:3005-3030`), and rustls encrypts each `write` into its
//! own record. The reader parses frames out of one buffer however the
//! records split them.
//!
//! The reader waits on a full input queue, which closes the server's TCP
//! window.
//!
//! Keepalive and DPD follow `mainloop.c:454-492`: a DPD request after the
//! server's interval without receiving, repeated after half of it, and
//! the peer declared dead after two intervals; a keepalive after the
//! keepalive interval without sending. Anything received is life
//! (`cstp.c:1004`).

use std::io;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use log::debug;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

use super::cstp::{self, kind};
use super::handshake::{Established, Link};
use crate::ip_stack::egress::OutputReceiver;
use crate::vpn::session::{Input, Ports, Session, State};
use crate::vpn::tls::TlsStream;

/// The reader's buffer: room for whole records and a straddling frame.
const READ_BUFFER: usize = 32 * 1024 + cstp::MAX_PAYLOAD + cstp::HEADER_LEN;
/// Control frames the reader queues for the writer: DPD answers. A full
/// queue means a peer sending DPD faster than one write drains it, which
/// only a broken or hostile peer does.
const CONTROL_QUEUE: usize = 16;
/// How long a stop waits for its goodbye to go out.
const STOP_WAIT: Duration = Duration::from_secs(1);
/// What the writer tells the server on a stop (`cstp.c:1237-1278`).
const BYE_REASON: &str = "user disconnect";
/// Frames a burst may hold before the writer flushes and returns to its
/// stop check: a sustained upload refills the queue as fast as it drains.
const BURST_FRAMES: usize = 64;
/// TLS's largest record plaintext (RFC 8446 §5.1): a frame past it cannot
/// be one record.
const MAX_RECORD_PLAINTEXT: usize = 16384;

#[async_trait]
impl Session for Established {
    async fn run(self: Box<Self>, ports: Ports, state: &State) -> io::Result<()> {
        // The clock counts from the start of the handshake.
        state.received();
        let (read, write) = tokio::io::split(self.stream);
        let (control_tx, control_rx) = mpsc::channel(CONTROL_QUEUE);
        let reader = Reader {
            read,
            buf: vec![0u8; READ_BUFFER].into_boxed_slice(),
            start: 0,
            end: 0,
            link: self.link.clone(),
            input: ports.input,
            control: control_tx,
        };
        state
            .join(
                reader.run(self.pending, state),
                writer(write, ports.output, control_rx, state, &self.link),
            )
            .await
    }
}

/// Whether the link has an address of this packet's family.
fn family_carried(link: &Link, ip: &[u8]) -> bool {
    match ip.first().map(|b| b >> 4) {
        Some(4) => link.ipv4.is_some(),
        Some(6) => link.ipv6.is_some(),
        _ => false,
    }
}

/// Whether this side may send the packet: its family, and within the
/// MTU. Inbound, the IP stack drops what is past the MTU.
fn carried(link: &Link, ip: &[u8]) -> bool {
    ip.len() <= usize::from(link.mtu) && family_carried(link, ip)
}

/// What the keepalive logic decides at an instant (`mainloop.c:454-492`).
#[derive(Debug, PartialEq, Eq)]
enum Upkeep {
    None,
    Keepalive,
    Dpd,
    Dead,
}

struct Timers {
    dpd: Option<Duration>,
    keepalive: Option<Duration>,
    last_tx: Instant,
    last_dpd: Option<Instant>,
}

impl Timers {
    /// The action due at `now`, given the last receipt.
    fn due(&mut self, now: Instant, last_rx: Instant) -> Upkeep {
        if let Some(dpd) = self.dpd {
            if now >= last_rx + 2 * dpd {
                return Upkeep::Dead;
            }
            let due = match self.last_dpd {
                // One is outstanding: repeat after half the period, not
                // on every tick.
                Some(sent) if sent > last_rx => sent + dpd / 2,
                _ => last_rx + dpd,
            };
            if now >= due {
                self.last_dpd = Some(now);
                return Upkeep::Dpd;
            }
        }
        if let Some(keepalive) = self.keepalive
            && now >= self.last_tx + keepalive
        {
            return Upkeep::Keepalive;
        }
        Upkeep::None
    }

    /// When to look again.
    fn next(&self, now: Instant, last_rx: Instant) -> Instant {
        let mut next = now + Duration::from_secs(3600);
        if let Some(dpd) = self.dpd {
            let due = match self.last_dpd {
                Some(sent) if sent > last_rx => sent + dpd / 2,
                _ => last_rx + dpd,
            };
            next = next.min(due).min(last_rx + 2 * dpd);
        }
        if let Some(keepalive) = self.keepalive {
            next = next.min(self.last_tx + keepalive);
        }
        next
    }
}

async fn writer(
    mut write: WriteHalf<TlsStream>,
    mut output: OutputReceiver,
    mut control: mpsc::Receiver<Vec<u8>>,
    state: &State,
    link: &Link,
) -> io::Result<()> {
    let mut packets = Vec::with_capacity(BURST_FRAMES);
    let mut frame = Vec::with_capacity(cstp::HEADER_LEN + usize::from(link.mtu));
    let mut timers = Timers {
        dpd: link.dpd,
        keepalive: link.keepalive,
        last_tx: Instant::now(),
        last_dpd: None,
    };
    loop {
        if state.is_dead() || state.stopping() {
            return finish(&mut write, &mut control, state).await;
        }
        let now = Instant::now();
        let last_rx = state.last_received();
        match timers.due(now, last_rx) {
            Upkeep::None => {}
            Upkeep::Dead => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "nothing from the server for two DPD intervals",
                ));
            }
            Upkeep::Dpd => {
                debug!("OpenConnect: sending a DPD request");
                let probe = async {
                    write.write_all(&cstp::bare(kind::DPD_REQUEST)).await?;
                    write.flush().await
                };
                if !state.raced(probe).await? {
                    return Ok(());
                }
                timers.last_tx = now;
                continue;
            }
            Upkeep::Keepalive => {
                let keepalive = async {
                    write.write_all(&cstp::bare(kind::KEEPALIVE)).await?;
                    write.flush().await
                };
                if !state.raced(keepalive).await? {
                    return Ok(());
                }
                timers.last_tx = now;
                continue;
            }
        }
        let wake_at = tokio::time::Instant::from_std(timers.next(now, last_rx));
        tokio::select! {
            // Control first: a DPD answer must not wait behind an upload.
            biased;
            _ = state.changed() => continue,
            Some(packet) = control.recv() => {
                if !state.raced(write.write_all(&packet)).await? {
                    return Ok(());
                }
            }
            count = output.recv_batch(&mut packets, BURST_FRAMES) => {
                if count == 0 {
                    return Err(io::Error::other("the IP stack stopped"));
                }
                // One flush for the burst, but a record for each frame.
                for ip in packets.drain(..) {
                    if !carried(link, &ip) {
                        debug!(
                            "OpenConnect: dropping a packet the link cannot carry ({} bytes)",
                            ip.len()
                        );
                        continue;
                    }
                    frame.clear();
                    cstp::encode(&mut frame, kind::DATA, &ip);
                    if !state.raced(write.write_all(&frame)).await? {
                        return Ok(());
                    }
                }
            }
            _ = tokio::time::sleep_until(wake_at) => continue,
        }
        if !state.raced(write.flush()).await? {
            return Ok(());
        }
        timers.last_tx = Instant::now();
    }
}

/// The writer's last act: whatever the reader queued last, then, if this
/// side is the one leaving, the goodbye, and the TLS close, each under
/// [`STOP_WAIT`].
async fn finish(
    write: &mut WriteHalf<TlsStream>,
    control: &mut mpsc::Receiver<Vec<u8>>,
    state: &State,
) -> io::Result<()> {
    // Each frame its own write, as always: a goodbye sharing a record
    // with a DPD answer would be the one frame the server never reads.
    let mut frames = Vec::new();
    while let Ok(packet) = control.try_recv() {
        frames.push(packet);
    }
    let leaving = !state.is_dead();
    if leaving {
        frames.push(cstp::disconnect(BYE_REASON));
    }
    let _ = tokio::time::timeout(STOP_WAIT, async {
        for frame in &frames {
            write.write_all(frame).await?;
        }
        if !frames.is_empty() {
            write.flush().await?;
        }
        Ok::<(), io::Error>(())
    })
    .await;
    let _ = tokio::time::timeout(STOP_WAIT, write.shutdown()).await;
    Ok(())
}

struct Reader {
    read: ReadHalf<TlsStream>,
    buf: Box<[u8]>,
    start: usize,
    end: usize,
    link: Link,
    input: Input,
    control: mpsc::Sender<Vec<u8>>,
}

impl Reader {
    async fn run(mut self, pending: Vec<u8>, state: &State) -> io::Result<()> {
        self.buf[..pending.len()].copy_from_slice(&pending);
        self.end = pending.len();
        loop {
            self.drain(state).await?;
            if state.is_dead() {
                return Ok(());
            }
            if self.start > 0 {
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            // Dead peer detection lives here, not in the writer: a writer
            // parked on a stalled socket must not stop it, and a server
            // that has sent nothing for two DPD intervals is gone whether
            // or not the probes got out (`mainloop.c:466-470`).
            let dead_at = self
                .link
                .dpd
                .map(|dpd| tokio::time::Instant::from_std(state.last_received() + 2 * dpd));
            let read = tokio::select! {
                // A stop keeps reading until the goodbye is out; a death
                // ends it at once.
                _ = state.dead.cancelled() => return Ok(()),
                read = async {
                    match dead_at {
                        Some(at) => tokio::time::timeout_at(at, self.read.read(&mut self.buf[self.end..]))
                            .await
                            .unwrap_or_else(|_| {
                                Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "nothing from the server for two DPD intervals",
                                ))
                            }),
                        None => self.read.read(&mut self.buf[self.end..]).await,
                    }
                } => read,
            };
            match read? {
                0 => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the server closed the connection",
                    ));
                }
                n => {
                    self.end += n;
                    state.received();
                }
            }
        }
    }

    /// Handle every whole frame in the buffer.
    async fn drain(&mut self, state: &State) -> io::Result<()> {
        while let Some(len) = cstp::frame_len(&self.buf[self.start..self.end])? {
            if self.end - self.start < len {
                break;
            }
            let range = self.start..self.start + len;
            self.start += len;
            let (kind, payload) = cstp::parse(&self.buf[range]);
            match kind {
                kind::DATA => {
                    if !family_carried(&self.link, payload) {
                        debug!("OpenConnect: discarding a packet the link does not carry");
                        continue;
                    }
                    self.input.send(payload).await?;
                }
                kind::DPD_REQUEST => {
                    // ocserv answers with the request's contents
                    // (`worker-vpn.c:2865-2868`); so does this, unless the
                    // answer would not fit one TLS record (16 KiB of
                    // plaintext), which rustls would split and ocserv
                    // refuse: then a bare response, which every server
                    // takes as life.
                    let echoed = if cstp::HEADER_LEN + payload.len() <= MAX_RECORD_PLAINTEXT {
                        payload
                    } else {
                        &[]
                    };
                    let mut answer = Vec::with_capacity(cstp::HEADER_LEN + echoed.len());
                    cstp::encode(&mut answer, kind::DPD_RESPONSE, echoed);
                    self.control.try_send(answer).map_err(|_| {
                        io::Error::other("the server sent DPD faster than it could be answered")
                    })?;
                }
                kind::DPD_RESPONSE | kind::KEEPALIVE => {}
                kind::DISCONNECT => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "the server disconnected the session",
                    ));
                }
                kind::TERMINATE => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "the server is shutting down",
                    ));
                }
                kind::COMPRESSED => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the server sent a compressed frame; no compression was negotiated",
                    ));
                }
                other => {
                    // ocserv logs and carries on (`worker-vpn.c:2995-2998`).
                    debug!("OpenConnect: ignoring a frame of type {other}");
                }
            }
            if state.is_dead() {
                return Ok(());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `mainloop.c:454-492`: a DPD after the interval, a repeat after half
    /// of it, dead after two, a keepalive after its own interval of sending
    /// nothing.
    #[test]
    fn the_timers_follow_openconnects_keepalive_action() {
        let t0 = Instant::now();
        let mut timers = Timers {
            dpd: Some(Duration::from_secs(30)),
            keepalive: Some(Duration::from_secs(20)),
            last_tx: t0,
            last_dpd: None,
        };
        assert_eq!(timers.due(t0 + Duration::from_secs(10), t0), Upkeep::None);
        assert_eq!(
            timers.next(t0 + Duration::from_secs(10), t0),
            t0 + Duration::from_secs(20)
        );
        assert_eq!(
            timers.due(t0 + Duration::from_secs(21), t0),
            Upkeep::Keepalive
        );
        timers.last_tx = t0 + Duration::from_secs(21);
        assert_eq!(timers.due(t0 + Duration::from_secs(31), t0), Upkeep::Dpd);
        // Outstanding: the repeat is due at 31 + 15.
        assert_eq!(timers.due(t0 + Duration::from_secs(40), t0), Upkeep::None);
        assert_eq!(
            timers.next(t0 + Duration::from_secs(40), t0),
            t0 + Duration::from_secs(41)
        );
        assert_eq!(timers.due(t0 + Duration::from_secs(47), t0), Upkeep::Dpd);
        assert_eq!(timers.due(t0 + Duration::from_secs(61), t0), Upkeep::Dead);
        // Something received resets DPD; the keepalive clock is the
        // sending side's, so it is reset by sending.
        let rx = t0 + Duration::from_secs(61);
        assert_eq!(
            timers.due(rx + Duration::from_secs(1), rx),
            Upkeep::Keepalive
        );
        timers.last_tx = rx;
        assert_eq!(timers.due(rx + Duration::from_secs(1), rx), Upkeep::None);
        assert_eq!(
            timers.next(rx + Duration::from_secs(1), rx),
            rx + Duration::from_secs(20)
        );
        let mut none = Timers {
            dpd: None,
            keepalive: None,
            last_tx: t0,
            last_dpd: None,
        };
        assert_eq!(none.due(t0 + Duration::from_secs(99999), t0), Upkeep::None);
    }

    #[test]
    fn only_a_carried_family_within_the_mtu_goes_out() {
        let link = Link {
            ipv4: Some((std::net::Ipv4Addr::new(10, 0, 0, 2), 32)),
            mtu: 100,
            ..Link::default()
        };
        assert!(carried(&link, &[0x45; 100]));
        assert!(!carried(&link, &[0x45; 101]));
        assert!(!carried(&link, &[0x60; 60]));
        assert!(!carried(&link, &[]));
        // Inbound: the family only.
        assert!(family_carried(&link, &[0x45; 1400]));
        assert!(!family_carried(&link, &[0x60; 1400]));
    }
}
