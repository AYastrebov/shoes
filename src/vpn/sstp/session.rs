//! An established SSTP session: the data path and its upkeep.
//!
//! ```text
//! IP stack --output--> writer --TLS--> server
//! IP stack <--input--- reader <--TLS-- server
//!          control --> writer (polled first)
//! ```
//!
//! The writer encodes the packets already queued into one buffer and writes
//! it once, so a burst shares a TLS record: rustls never merges writes. The
//! reader parses packets in place out of one buffer, and waits on a full
//! input queue, which closes the server's TCP window.

use std::io;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use log::debug;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::mpsc;

use super::handshake::Established;
use super::packet::{self, Packet, message};
use super::ppp::{self, Ppp};
use crate::ip_stack::egress::OutputReceiver;
use crate::vpn::session::{Input, Ports, Session, State};
use crate::vpn::tls::TlsStream;

/// TLS's largest record plaintext: a batch that fills it is one record.
const BATCH: usize = 16 * 1024;
/// The reader's buffer: room for whole records and a straddling packet.
const READ_BUFFER: usize = 32 * 1024 + packet::MAX_PACKET_LEN;
/// Control messages the reader queues for the writer: echo answers, LCP
/// replies. A full queue means a peer sending control faster than one TLS
/// write drains it, which only a broken or hostile peer does, so the
/// session ends rather than queueing without bound.
const CONTROL_QUEUE: usize = 16;
/// [MS-SSTP] §3.1.2.3: an Echo Request after 60 s with nothing received,
/// and the connection given up 60 s after that.
const HELLO: Duration = Duration::from_secs(60);
/// How long a stop waits for the server's Call Disconnect Ack. The spec's
/// 5 s is for an orderly cleanup that closing the connection also brings
/// about; on mobile, stop latency is what the user sees.
const STOP_WAIT: Duration = Duration::from_secs(1);

#[async_trait]
impl Session for Established {
    async fn run(self: Box<Self>, ports: Ports, state: &State) -> io::Result<()> {
        let (read, write) = tokio::io::split(self.stream);
        let (control_tx, control_rx) = mpsc::channel(CONTROL_QUEUE);
        let reader = Reader {
            read,
            buf: vec![0u8; READ_BUFFER].into_boxed_slice(),
            start: 0,
            end: 0,
            ppp: self.ppp,
            input: ports.input,
            control: control_tx,
        };
        state
            .join(
                reader.run(self.pending, state),
                writer(write, ports.output, control_rx, state, self.mtu),
            )
            .await
    }
}

/// One SSTP data packet carrying an IPv4 packet: the SSTP header, `FF 03`,
/// protocol 0x0021, then the packet, appended to `out`.
fn encode_ip(out: &mut Vec<u8>, ip: &[u8]) {
    out.extend_from_slice(&packet::data_header(4 + ip.len()));
    out.extend_from_slice(&[0xff, 0x03, 0x00, 0x21]);
    out.extend_from_slice(ip);
}

async fn writer(
    mut write: WriteHalf<TlsStream>,
    mut output: OutputReceiver,
    mut control: mpsc::Receiver<Vec<u8>>,
    state: &State,
    mtu: u16,
) -> io::Result<()> {
    // As many packets as fit a record at their largest: SSTP and PPP
    // headers, then an MTU of IP.
    let burst = BATCH / (8 + usize::from(mtu));
    let mut packets = Vec::with_capacity(burst);
    let mut batch = Vec::with_capacity(BATCH);
    loop {
        if state.is_dead() || state.stopping() {
            return finish(&mut write, &mut control, state).await;
        }
        batch.clear();
        tokio::select! {
            // Control first: an echo answer must not wait behind an upload.
            biased;
            _ = state.changed() => continue,
            Some(packet) = control.recv() => batch.extend_from_slice(&packet),
            count = output.recv_batch(&mut packets, burst) => {
                if count == 0 {
                    return Err(io::Error::other("the IP stack stopped"));
                }
                for ip in packets.drain(..) {
                    push_ip(&mut batch, &ip, mtu);
                }
            }
        }
        let written = state.raced(async {
            write.write_all(&batch).await?;
            write.flush().await
        });
        if !written.await? {
            return Ok(());
        }
    }
}

/// Queue one IP packet for the server. IPv4 only: the session negotiated no
/// IPv6, so the IP stack has no IPv6 address to send from, and a packet
/// over the server's MRU would be refused by it.
fn push_ip(batch: &mut Vec<u8>, ip: &[u8], mtu: u16) {
    if ip.first().map(|b| b >> 4) != Some(4) || ip.len() > usize::from(mtu) {
        debug!(
            "SSTP: dropping a packet the link cannot carry ({} bytes)",
            ip.len()
        );
        return;
    }
    encode_ip(batch, ip);
}

/// The writer's last act, under one deadline of [`STOP_WAIT`] per step:
/// whatever the reader queued last (a Disconnect Ack to a server that is
/// leaving, which must reach it), then, if this side is the one leaving,
/// LCP Terminate-Request and Call Disconnect, the wait for the server's
/// Ack, and the TLS close.
async fn finish(
    write: &mut WriteHalf<TlsStream>,
    control: &mut mpsc::Receiver<Vec<u8>>,
    state: &State,
) -> io::Result<()> {
    let mut out = Vec::new();
    while let Ok(packet) = control.try_recv() {
        out.extend_from_slice(&packet);
    }
    let leaving = !state.is_dead();
    if leaving {
        let terminate = ppp::frame(
            ppp::protocol::LCP,
            &ppp::control(ppp::code::TERMINATE_REQUEST, 0xfe, &[]),
        );
        out.extend_from_slice(&packet::data_header(terminate.len()));
        out.extend_from_slice(&terminate);
        out.extend_from_slice(&packet::bare_control(message::CALL_DISCONNECT));
    }
    let _ = tokio::time::timeout(STOP_WAIT, async {
        if !out.is_empty() {
            write.write_all(&out).await?;
            write.flush().await?;
        }
        if leaving {
            // The reader ends the session on the server's Disconnect Ack.
            state.dead.cancelled().await;
        }
        Ok::<(), io::Error>(())
    })
    .await;
    // The close flushes rustls's pending ciphertext into the same socket,
    // which is what may have stalled above.
    let _ = tokio::time::timeout(STOP_WAIT, write.shutdown()).await;
    Ok(())
}

struct Reader {
    read: ReadHalf<TlsStream>,
    buf: Box<[u8]>,
    start: usize,
    end: usize,
    ppp: Ppp,
    input: Input,
    control: mpsc::Sender<Vec<u8>>,
}

impl Reader {
    async fn run(mut self, pending: Vec<u8>, state: &State) -> io::Result<()> {
        self.buf[..pending.len()].copy_from_slice(&pending);
        self.end = pending.len();
        let mut last_received = Instant::now();
        let mut echo_sent = false;
        loop {
            self.drain().await?;
            if state.is_dead() {
                return Ok(());
            }

            // Compact: the incomplete tail, at most one packet less a byte,
            // moves to the front.
            if self.start > 0 {
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }

            let idle_until = tokio::time::Instant::from_std(last_received + HELLO);
            let read = tokio::select! {
                // A stop keeps reading, for the Disconnect Ack that ends
                // it; a death ends it at once.
                _ = state.dead.cancelled() => return Ok(()),
                read = tokio::time::timeout_at(idle_until, self.read.read(&mut self.buf[self.end..])) => read,
            };
            match read {
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the server closed the connection",
                    ));
                }
                Ok(Ok(n)) => {
                    self.end += n;
                    last_received = Instant::now();
                    echo_sent = false;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) if echo_sent => {
                    // §3.1.2.3: abort without a Call Abort.
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "nothing from the server for two hello intervals",
                    ));
                }
                Err(_) => {
                    self.send_control(packet::bare_control(message::ECHO_REQUEST))?;
                    echo_sent = true;
                    last_received = Instant::now();
                }
            }
        }
    }

    /// Handle every whole packet in the buffer.
    async fn drain(&mut self) -> io::Result<()> {
        while let Some(len) = packet::packet_len(&self.buf[self.start..self.end])? {
            if self.end - self.start < len {
                break;
            }
            let range = self.start..self.start + len;
            self.start += len;
            match packet::parse(&self.buf[range])? {
                Packet::Data(frame) => {
                    // RFC 1661 §5: a packet that does not parse is silently
                    // discarded. One bad frame from the server must not end
                    // every connection through the session; the SSTP
                    // framing above is what keeps the stream in sync, and a
                    // fault there still does.
                    let Ok((protocol, info)) = ppp::split_frame(frame) else {
                        debug!("SSTP: discarding a PPP frame with no protocol field");
                        continue;
                    };
                    if protocol == ppp::protocol::IPV4 {
                        self.input.send(info).await?;
                        continue;
                    }
                    let replies = match self.ppp.input_parts(protocol, info, Instant::now()) {
                        Ok(replies) => replies,
                        Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                            debug!("SSTP: discarding a PPP packet: {e}");
                            continue;
                        }
                        Err(e) => return Err(e),
                    };
                    for reply in replies {
                        let mut out = Vec::with_capacity(4 + reply.len());
                        out.extend_from_slice(&packet::data_header(reply.len()));
                        out.extend_from_slice(&reply);
                        self.send_control(out)?;
                    }
                    if let Some(reason) = self.ppp.terminated() {
                        // The Terminate-Ack is queued; the writer flushes
                        // it on its way out, under the stop deadline.
                        return Err(io::Error::new(io::ErrorKind::ConnectionAborted, reason));
                    }
                }
                Packet::Control(control) => match control.message {
                    message::ECHO_REQUEST => {
                        self.send_control(packet::bare_control(message::ECHO_RESPONSE))?;
                    }
                    message::CALL_DISCONNECT => {
                        self.send_control(packet::bare_control(message::CALL_DISCONNECT_ACK))?;
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "the server disconnected the call",
                        ));
                    }
                    message::CALL_DISCONNECT_ACK => {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "the call was disconnected",
                        ));
                    }
                    message::CALL_ABORT => {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "the server aborted the call",
                        ));
                    }
                    _ => {}
                },
            }
        }
        Ok(())
    }

    fn send_control(&self, packet: Vec<u8>) -> io::Result<()> {
        self.control.try_send(packet).map_err(|_| {
            io::Error::other("the server sent control messages faster than they could be answered")
        })
    }
}
