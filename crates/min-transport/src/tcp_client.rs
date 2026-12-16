// SPDX-License-Identifier: Apache-2.0
//! Persistent TCP client with HDLC framing for exchanging Reticulum announce packets.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use min_packet::{
    drain_hdlc_frames, hdlc_decode_frame, hdlc_encode, AnnouncePacket, AnnounceParseError,
    DataPacket, HdlcError, LinkProof, LinkRequest, PacketDestinationType, PacketFlags, PacketType,
    PathRequest,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, info, trace, warn};

use crate::ifac::{apply_inbound, apply_outbound, IfacContext};
use crate::lanes::{lane_channel, Lane, LaneRx, LaneTx};

mod attempt_log;
pub mod connect_budget;
use crate::obfs::{client_handshake, spawn_pump, spawn_pump_io, ClientObfs};
use crate::tcp_server::{PEER_IDLE_TIMEOUT, PEER_WRITE_TIMEOUT};
use crate::transport::SEND_ENQUEUE_TIMEOUT;
use attempt_log::{Attempt, AttemptLog};

/// Receive buffer size per read. 8192 is a compromise between latency and allocations.
const READ_CHUNK: usize = 8192;
/// Maximum size of an incomplete frame in the buffer. Protection against a malicious peer
/// that sends megabytes without a FLAG. 64 KiB is enough for any valid Reticulum packet.
const MAX_PENDING_FRAME: usize = 64 * 1024;

/// Errors of a TCP client or of a connection handler.
#[derive(Debug, Error)]
pub enum ClientError {
    /// A socket read, write, connect or shutdown failed.
    #[error("TCP I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// HDLC framing or deframing failed.
    #[error("HDLC framing error: {0}")]
    Hdlc(#[from] HdlcError),
    /// An announce could not be parsed.
    #[error("announce parse error: {0}")]
    Parse(#[from] AnnounceParseError),
    /// The connection ended: the peer closed it (a read returned zero
    /// bytes), or the receiver of the connection's events is gone.
    #[error("peer closed the connection")]
    PeerClosed,
    /// The incomplete frame in the receive buffer grew past the limit.
    #[error("frame buffer exceeded {limit} bytes, peer possibly malicious")]
    FrameTooLarge {
        /// The buffer limit, in bytes.
        limit: usize,
    },
    /// `TCP-SERVER-NO-CONN-CAP-NO-IDLE-TIMEOUT`: the connection was silent in both
    /// directions for longer than the idle cap and was closed by us.
    #[error("connection idle longer than {}s and closed", .after.as_secs())]
    IdleTimeout {
        /// The idle cap that was exceeded.
        after: std::time::Duration,
    },
    /// `TCP-PEER-WRITE-NO-TIMEOUT` (TASK-214): the peer took no bytes of an
    /// outbound frame within the write timeout and is closed by us.
    #[error("peer did not read for {}s, connection closed", .after.as_secs())]
    WriteTimeout {
        /// The write timeout that was exceeded.
        after: std::time::Duration,
    },
    /// `TCP-SERVER-HARDENING`: the peer sent a frame that failed our IFAC, so
    /// it is not on our segment and the connection was closed.
    #[error("frame failed the interface access code, peer is not on our segment")]
    IfacRejected,
}

/// A byte stream a handler runs on: a plain socket, or the handler's end of
/// a wrapper pump ([`crate::obfs::spawn_pump`]).
pub(crate) trait Conn: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Conn for T {}

/// TASK-489: how long a connect may wait for the server's answer. It covers
/// the kernel's first three SYN retransmissions (sent 1, 3 and 7 s in), so
/// one lost SYN on a lossy link does not fail the attempt; past it the
/// attempt is failed and waits out the reconnect pause.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// The socket of a client connection: connected within [`CONNECT_TIMEOUT`],
/// `TCP_NODELAY` set, unacknowledged data bounded (`TCP_USER_TIMEOUT`).
async fn connect_tcp(addr: impl tokio::net::ToSocketAddrs) -> Result<TcpStream, ClientError> {
    let Ok(connected) = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await
    else {
        return Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("no answer to connect within {}s", CONNECT_TIMEOUT.as_secs()),
        )));
    };
    let stream = connected?;
    stream.set_nodelay(true)?;
    bound_unacknowledged_data(&stream);
    crate::lanes::bound_unsent_bytes(&stream);
    Ok(stream)
}

/// TASK-489: data the server does not acknowledge within
/// [`PEER_WRITE_TIMEOUT`] ends the connection in the kernel, the bound the
/// handler keeps on a write the server does not take. A server gone without
/// a FIN otherwise holds the client for the kernel's retransmissions (about
/// fifteen minutes by default): the node's announce every 240 s fits the
/// socket buffer, so no write of ours ever blocks. Costs no traffic, unlike
/// keepalive probes, which python-rns also sets (5 s idle, 2 s apart): on a
/// phone those wake the radio every few seconds of silence, and the idle
/// limit already ends a server that sends nothing.
///
/// Best effort: a refused option leaves the idle and write limits in charge.
/// `set_tcp_user_timeout` is behind socket2's `all` feature, which tokio's
/// `net` feature turns on.
fn bound_unacknowledged_data(stream: &TcpStream) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(e) = socket2::SockRef::from(stream).set_tcp_user_timeout(Some(PEER_WRITE_TIMEOUT)) {
        debug!(error = %e, "TCP_USER_TIMEOUT not set");
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = stream;
}

/// Open a connection to `addr`, wrapped when `obfs` is given. With a wrapper
/// the handshake is part of the connect: a node that does not answer as the
/// node of the link is a failed connect, never a plain fallback.
pub(crate) async fn open_conn(
    addr: impl tokio::net::ToSocketAddrs,
    obfs: Option<&ClientObfs>,
) -> Result<Box<dyn Conn>, ClientError> {
    open_conn_noting(addr, obfs, || {}).await
}

/// [`open_conn`] that calls `tcp_up` once the TCP connection is up, before
/// the TLS or wrapper handshake: from that moment the node has seen a
/// handshake start, whatever comes of it ([`connect_budget`]).
async fn open_conn_noting(
    addr: impl tokio::net::ToSocketAddrs,
    obfs: Option<&ClientObfs>,
    tcp_up: impl FnOnce(),
) -> Result<Box<dyn Conn>, ClientError> {
    let mut stream = connect_tcp(addr).await?;
    tcp_up();
    let Some(obfs) = obfs else {
        return Ok(Box::new(stream));
    };
    if let Some(target) = obfs.tls() {
        let peer = stream.peer_addr().ok();
        let mut plain = crate::tls_client::tls_connect(stream, target).await?;
        let session = client_handshake(&mut plain, obfs).await?;
        return Ok(Box::new(spawn_pump_io(plain, session, obfs.params(), peer)));
    }
    let session = client_handshake(&mut stream, obfs).await?;
    Ok(Box::new(spawn_pump(stream, session, obfs.params())))
}

/// Persistent client: establishes TCP, holds the connection, sends outgoing announces,
/// and receives incoming ones until an explicit `close()` or the peer closes it.
pub struct TcpAnnounceClient {
    stream: Box<dyn Conn>,
    rx_buf: Vec<u8>,
    /// Packets parsed from one read batch but not yet handed
    /// to the caller. Previously `try_extract_packet` returned the first packet of the batch,
    /// and discarded the other frames (already drained from `rx_buf`) —
    /// silent packet loss, when, for example, a LinkProof arrives in the same
    /// read as an announce.
    pending: VecDeque<IncomingPacket>,
    ifac: Option<IfacContext>,
}

impl TcpAnnounceClient {
    /// Connect to `addr` (for example `127.0.0.1:4242`).
    pub async fn connect(addr: &str, ifac: Option<IfacContext>) -> Result<Self, ClientError> {
        Self::connect_obfs(addr, ifac, None).await
    }

    /// [`Self::connect`], wrapped by the link's `w` profile when `obfs` is
    /// given.
    pub async fn connect_obfs(
        addr: &str,
        ifac: Option<IfacContext>,
        obfs: Option<&ClientObfs>,
    ) -> Result<Self, ClientError> {
        let stream = open_conn(addr, obfs).await?;
        debug!(
            addr,
            ifac = ifac.is_some(),
            wrapped = obfs.is_some(),
            "TCP connected"
        );
        Ok(Self {
            stream,
            rx_buf: Vec::with_capacity(READ_CHUNK),
            pending: VecDeque::new(),
            ifac,
        })
    }

    /// Send an announce packet. Serialised, wrapped in HDLC, written to the socket.
    pub async fn send_announce(&mut self, packet: &AnnouncePacket) -> Result<(), ClientError> {
        self.send_raw(&packet.to_bytes()).await
    }

    /// Send a data packet (encrypted envelope inside).
    pub async fn send_data(&mut self, packet: &DataPacket) -> Result<(), ClientError> {
        self.send_raw(&packet.to_bytes()).await
    }

    /// Send a LINK_REQUEST (initiator side).
    pub async fn send_link_request(&mut self, packet: &LinkRequest) -> Result<(), ClientError> {
        self.send_raw(&packet.to_bytes()).await
    }

    /// Send a PATH_REQUEST (PLAIN data to the fixed `rnstransport.path.request` address).
    pub async fn send_path_request(&mut self, packet: &PathRequest) -> Result<(), ClientError> {
        self.send_raw(&packet.to_bytes()).await
    }

    async fn send_raw(&mut self, raw: &[u8]) -> Result<(), ClientError> {
        let wrapped =
            apply_outbound(self.ifac.as_ref(), raw).ok_or(ClientError::FrameTooLarge {
                limit: crate::ifac::IFAC_MAX_FRAME_LEN,
            })?;
        let framed = hdlc_encode(&wrapped);
        trace!(
            packet_bytes = raw.len(),
            framed_bytes = framed.len(),
            "sending packet"
        );
        self.stream.write_all(&framed).await?;
        self.stream.flush().await?;
        Ok(())
    }

    /// Read one incoming announce. Non-announce frames are skipped.
    pub async fn recv_announce(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<AnnouncePacket>, ClientError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            while let Some(pkt) = self.try_extract_packet()? {
                if let IncomingPacket::Announce(a) = pkt {
                    return Ok(Some(a));
                }
                // Data — skipped for this method.
            }

            if self.rx_buf.len() > MAX_PENDING_FRAME {
                return Err(ClientError::FrameTooLarge {
                    limit: MAX_PENDING_FRAME,
                });
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let remaining = deadline - now;

            let mut chunk = vec![0u8; READ_CHUNK];
            let read_fut = self.stream.read(&mut chunk);
            let res = tokio::time::timeout(remaining, read_fut).await;
            match res {
                Err(_) => return Ok(None),
                Ok(Ok(0)) => return Err(ClientError::PeerClosed),
                Ok(Ok(n)) => {
                    self.rx_buf.extend_from_slice(&chunk[..n]);
                    trace!(read = n, buf = self.rx_buf.len(), "recv chunk");
                }
                Ok(Err(e)) => return Err(ClientError::Io(e)),
            }
        }
    }

    /// Read **any** incoming packet (Announce or Data).
    pub async fn recv_packet(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<IncomingPacket>, ClientError> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(pkt) = self.try_extract_packet()? {
                return Ok(Some(pkt));
            }

            if self.rx_buf.len() > MAX_PENDING_FRAME {
                return Err(ClientError::FrameTooLarge {
                    limit: MAX_PENDING_FRAME,
                });
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let remaining = deadline - now;

            let mut chunk = vec![0u8; READ_CHUNK];
            let read_fut = self.stream.read(&mut chunk);
            match tokio::time::timeout(remaining, read_fut).await {
                Err(_) => return Ok(None),
                Ok(Ok(0)) => return Err(ClientError::PeerClosed),
                Ok(Ok(n)) => self.rx_buf.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => return Err(ClientError::Io(e)),
            }
        }
    }

    /// TASK-778: the open connection and the bytes read past the last
    /// parsed frame, for [`connect_supervised_profiles`] to keep. Packets
    /// already parsed and not taken are dropped: the node hears them again.
    fn into_conn(self) -> (Box<dyn Conn>, Vec<u8>) {
        (self.stream, self.rx_buf)
    }

    /// Close the connection cleanly (half-close the write side).
    pub async fn close(&mut self) -> Result<(), ClientError> {
        self.stream.shutdown().await?;
        Ok(())
    }

    /// Try to extract and parse one packet (Announce or Data) from the buffer.
    /// All complete frames of the batch are parsed at once and stored in `pending` —
    /// the caller receives them one by one without loss.
    fn try_extract_packet(&mut self) -> Result<Option<IncomingPacket>, ClientError> {
        if let Some(p) = self.pending.pop_front() {
            return Ok(Some(p));
        }
        self.pending
            .extend(parse_frames(&mut self.rx_buf, None, self.ifac.as_ref()));
        Ok(self.pending.pop_front())
    }
}

/// S6-A4c marker byte of a pre-Link PQ handshake fragment. Prefixes EVERY
/// generic fragment ([`crate::preauth_frag`]) on the wire. The marker is stripped at
/// parse time; `IncomingPacket::PreauthFragment` carries the raw fragment
/// (`[hs_id|seq|total|payload]`).
///
/// ⚠️ **Value changed from `0xFF` to `0x0A` (`IFAC-WRAP-NOT-ROUNDTRIP-FOR-BIT7`).**
/// The previous value relied on the top bits `11`, impossible for `flags`, — and it broke
/// precisely on IFAC: the wrapper forces bit 7 (`ifac.rs:154`), and strips it
/// unconditionally (`:213`), so a signed `0xFF` came back as `0x7F` and
/// the frame died on a token mismatch. Measurement: with one segment, 0 of 3
/// fragments got through, without a segment — 3 of 3.
///
/// `0x0A` = `(packet_type = LinkRequest, destination_type = Plain)`, bit 7
/// cleared. The pair is legal per `PacketFlags`, but **is not built by any of our
/// builders** (`LinkRequest` is built only with `Single` —
/// `min-packet/src/link.rs:187,454`; `Plain` — only with `Data`) and is not
/// served by any arm of `try_parse_packet` ⇒ today it would fall into the
/// default arm.
///
/// A free value without bit 7 does not exist in principle: `PacketFlags::pack`
/// bijectively covers all 128 bytes `0x00..0x7F` (the arm
/// `all_128_legal_flags_bytes_are_free_of_the_wrapped_bit`). Therefore the marker
/// stopped being structurally impossible and the discriminator became **double**: the marker
/// AND [`crate::preauth_frag::header_high_bytes_are_free`].
pub const PREAUTH_FRAG_MARKER: u8 = 0x0A;

// Variant sizes are inherently large and skewed by post-quantum wire material
// (ML-KEM ct / ML-DSA sig in Announce and LinkProof). This is a parse-dispatch
// enum consumed immediately after construction, so boxing every large variant
// would only add allocation churn on the hot recv path for marginal stack savings.
#[allow(clippy::large_enum_variant)]
/// A packet parsed from one received frame ([`try_parse_packet`]).
#[derive(Debug)]
pub enum IncomingPacket {
    /// An announce (`Announce`, `Single` destination).
    Announce(AnnouncePacket),
    /// A data packet to a non-`Plain` destination.
    Data(DataPacket),
    /// A link request (`LinkRequest`, `Single` destination).
    LinkRequest(LinkRequest),
    /// A link proof (`Proof`, `Link` destination).
    LinkProof(LinkProof),
    /// A path request (`Data`, `Plain` destination).
    PathRequest(PathRequest),
    /// A delivery proof for a sent data packet (`Proof`, `Single` destination).
    Proof(min_packet::ProofPacket),
    /// S6-A4c: a pre-Link PQ handshake fragment (`[hs_id|seq|total|payload]`,
    /// marker byte already stripped). Reassembled by the node loop through
    /// [`crate::preauth_guard::PreauthGuard`] before parsing LR/LP.
    PreauthFragment(Vec<u8>),
}

/// Why the frame did not become a packet. `PARSE-FAILURE-WARNS-PER-PACKET`.
///
/// The causes are kept separate rather than merged into one: "an announce from a
/// neighbour of another version"
/// and "broken HDLC on the line" are cured differently, and a one-off warning
/// for one cause must not suppress the first warning for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseFailure {
    /// A frame flagged as an announce failed to parse.
    Announce,
    /// A frame flagged as a path request failed to parse.
    PathRequest,
    /// A frame flagged as a data packet failed to parse.
    Data,
    /// A frame flagged as a link request failed to parse.
    LinkRequest,
    /// A frame flagged as a link proof failed to parse.
    LinkProof,
    /// A frame flagged as a delivery proof failed to parse.
    Proof,
    /// The frame failed HDLC deframing.
    Hdlc,
}

/// All causes by name. It exists for the sake of the examined counter: an arm
/// iterating the causes must see all of them, not only those the author remembered.
pub const PARSE_FAILURE_KINDS: [ParseFailure; 7] = [
    ParseFailure::Announce,
    ParseFailure::PathRequest,
    ParseFailure::Data,
    ParseFailure::LinkRequest,
    ParseFailure::LinkProof,
    ParseFailure::Proof,
    ParseFailure::Hdlc,
];

/// How many frames were suppressed per cause and how many times it was reported.
///
/// The counters are per process, not per interface, for the same reason as in
/// [`crate::ifac::note_foreign_segment_frame`]: [`try_parse_packet`] —
/// a free function, there is no interface state in it.
static PARSE_FAILURES: [AtomicU64; PARSE_FAILURE_KINDS.len()] =
    [const { AtomicU64::new(0) }; PARSE_FAILURE_KINDS.len()];
static PARSE_FAILURES_SPOKEN: [AtomicU64; PARSE_FAILURE_KINDS.len()] =
    [const { AtomicU64::new(0) }; PARSE_FAILURE_KINDS.len()];

/// Account for the suppressed frame and decide whether to speak up.
///
/// `PARSE-FAILURE-WARNS-PER-PACKET`: previously each unparsed frame produced an
/// unconditional `warn!`, and the CLI default filter (`EnvFilter::new("info")`) let it through
/// unchanged. Measurement on the real `target/debug/min`: 2000 bad frames → log
/// +2003 lines, 427 696 bytes at ~8 B per frame on the wire, that is, **an amplification
/// of disk writes ≈26×** from an unauthenticated peer. As a second effect
/// the one-off diagnostics drowned in the noise.
///
/// `true` — speak (the first case of this cause in the process), `false` — stay silent.
/// The decision lives here and nowhere else — by the same rule as in
/// `auto_iface::data::DataDropCounts::diagnose`: "spoke on the first" and
/// "stayed silent on the second" differ only in that the decision can be called
/// directly and counted as `true`.
pub fn note_parse_failure(kind: ParseFailure) -> bool {
    let i = kind as usize;
    if PARSE_FAILURES[i].fetch_add(1, Ordering::Relaxed) != 0 {
        return false;
    }
    PARSE_FAILURES_SPOKEN[i].fetch_add(1, Ordering::Relaxed);
    true
}

/// How many frames were suppressed for this cause over the process lifetime.
pub fn parse_failures(kind: ParseFailure) -> u64 {
    PARSE_FAILURES[kind as usize].load(Ordering::Relaxed)
}

/// How many times this cause was reported aloud. A pair to [`parse_failures`]:
/// the divergence is exactly "warned once, but N happened".
pub fn parse_failures_spoken(kind: ParseFailure) -> u64 {
    PARSE_FAILURES_SPOKEN[kind as usize].load(Ordering::Relaxed)
}

/// One suppression site: count it, say it once, after that in `trace`.
fn note_and_log(kind: ParseFailure, err: &dyn std::fmt::Display) {
    if note_parse_failure(kind) {
        warn!(
            ?kind,
            error = %err,
            "transport: frame did not parse. From here on silently for this reason — \
             an unconditional warn per frame gave ≈26-fold write amplification \
             to disk from an unauthenticated peer"
        );
    } else {
        trace!(?kind, error = %err, "transport: frame did not parse");
    }
}

/// Try to parse the wire bytes as one of the known packet types.
///
/// Dispatches on the `flags` byte (packet_type + destination_type), and then
/// delegates to the concrete parser. This is faster and more robust than
/// a cascade of "try parser after parser" (avoids TooShort / mismatches).
///
/// The gate for a foreign IFAC segment also sits here
/// ([`crate::ifac::has_ifac_wrapped_bit`]): this is the only place in the
/// library where [`IncomingPacket`] is constructed, so one gate
/// closes all receive paths at once.
pub fn try_parse_packet(raw: &[u8]) -> Option<IncomingPacket> {
    if raw.is_empty() {
        return None;
    }
    // `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES`: a frame of a foreign IFAC segment
    // that reached parsing unwrapped. `wrap_outbound` forces
    // `IFAC_WRAPPED_BIT` unconditionally, and a legitimate `flags` never carries it,
    // so the bit is the marker. The gate sits HERE, not on the two receive
    // pipelines, because `IncomingPacket` is constructed in this function and
    // nowhere else in the library — so TCP, the UDP plane
    // of AutoInterface and BLE are closed at once, not one by one.
    //
    // ⚠️ The order of the branches was changed together with `PREAUTH_FRAG_MARKER`:
    // previously the branch
    // of the marker had to come ABOVE, because with `0xFF` bit 7 was set
    // legitimately. Now the marker has no bit, and the gate goes first — so
    // "a frame with the bit" no longer has a single legitimate exception. This is not
    // cosmetic: the previous order was the only place where bit 7 meant
    // two different things.
    //
    // This does not concern a node WITH a segment: `unwrap_inbound` strips the bit
    // (`unmasked[0] & 0x7F`), so its own traffic does not arrive here with the bit,
    // while a foreign one is dropped earlier, on a token mismatch.
    if crate::ifac::has_ifac_wrapped_bit(raw) {
        if let Some(diag) = crate::ifac::note_foreign_segment_frame() {
            warn!(first_byte = raw[0], len = raw.len(), "{diag}");
        }
        trace!(
            first_byte = raw[0],
            len = raw.len(),
            "frame of a foreign IFAC segment dropped"
        );
        return None;
    }
    // S6-A4c: pre-Link PQ handshake fragment. The discriminator is DOUBLE — the marker and
    // the structural header check, — because after the value change the marker
    // by itself is no longer impossible for `flags` (see PREAUTH_FRAG_MARKER).
    // The second half discards nothing legitimate: the high bytes of
    // `seq`/`total` of an accepted fragment are zero by the receiver's clamps.
    if raw[0] == PREAUTH_FRAG_MARKER && crate::preauth_frag::header_high_bytes_are_free(&raw[1..]) {
        return Some(IncomingPacket::PreauthFragment(raw[1..].to_vec()));
    }
    // TASK-687: a reserved `htype` (2 or 3) is exactly a flags byte with bit 7
    // set, so the IFAC gate above has already dropped and counted it.
    let Ok(flags) = PacketFlags::unpack(raw[0]) else {
        return None;
    };
    match (flags.packet_type, flags.destination_type) {
        (PacketType::Announce, PacketDestinationType::Single) => {
            match AnnouncePacket::from_bytes(raw) {
                Ok(a) => Some(IncomingPacket::Announce(a)),
                Err(e) => {
                    note_and_log(ParseFailure::Announce, &e);
                    None
                }
            }
        }
        (PacketType::Data, PacketDestinationType::Plain) => match PathRequest::from_bytes(raw) {
            Ok(p) => Some(IncomingPacket::PathRequest(p)),
            Err(e) => {
                note_and_log(ParseFailure::PathRequest, &e);
                None
            }
        },
        (PacketType::Data, _) => match DataPacket::from_bytes(raw) {
            Ok(d) => Some(IncomingPacket::Data(d)),
            Err(e) => {
                note_and_log(ParseFailure::Data, &e);
                None
            }
        },
        (PacketType::LinkRequest, PacketDestinationType::Single) => {
            match LinkRequest::from_bytes(raw) {
                Ok(lr) => Some(IncomingPacket::LinkRequest(lr)),
                Err(e) => {
                    note_and_log(ParseFailure::LinkRequest, &e);
                    None
                }
            }
        }
        (PacketType::Proof, PacketDestinationType::Link) => match LinkProof::from_bytes(raw) {
            Ok(lp) => Some(IncomingPacket::LinkProof(lp)),
            Err(e) => {
                note_and_log(ParseFailure::LinkProof, &e);
                None
            }
        },
        (PacketType::Proof, PacketDestinationType::Single) => {
            match min_packet::ProofPacket::from_bytes(raw) {
                Ok(p) => Some(IncomingPacket::Proof(p)),
                Err(e) => {
                    note_and_log(ParseFailure::Proof, &e);
                    None
                }
            }
        }
        (pt, dt) => {
            trace!(?pt, ?dt, "unknown packet type, skipping");
            None
        }
    }
}

/// Convenient one-shot: connect, send one announce, close cleanly.
pub async fn send_announce(addr: &str, packet: &AnnouncePacket) -> Result<(), ClientError> {
    let mut client = TcpAnnounceClient::connect(addr, None).await?;
    client.send_announce(packet).await?;
    client.close().await?;
    Ok(())
}

// ----- Persistent handle for node_loop (Step 4 Phase 2c) -----

/// Buffers outbound bytes between the caller and the writer task.
///
/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: it was 64 — see the analysis at
/// `tcp_server::OUTBOUND_PEER_CAPACITY`, where the number is also taken from. Here the queue
/// is one for the whole connection, so it is also the entire outbound budget of the client node.
const OUTBOUND_CAPACITY: usize = 512;
// TASK-791: the TCP kind declares this queue as its transmit queue.
const _: () = assert!(OUTBOUND_CAPACITY == crate::interface_kind::TCP_TX_QUEUE_DEPTH);
/// Buffers events between the reader task and the caller.
const CLIENT_EVENTS_CAPACITY: usize = 64;

/// An event of the persistent TCP client (for integration with `node_loop`).
#[derive(Debug)]
pub enum ClientEvent {
    /// Connection established (emitted before the handler is spawned).
    Connected {
        /// Address of the server we connected to.
        peer_addr: SocketAddr,
    },
    /// A parsed incoming packet.
    Packet {
        /// Address of the server the packet came from.
        from: SocketAddr,
        /// The parsed packet.
        packet: Box<IncomingPacket>,
    },
    /// Connection closed (the peer dropped it or we closed it).
    Disconnected {
        /// Address of the server we were connected to.
        peer_addr: SocketAddr,
    },
}

/// Cheap-clone sender of the persistent client. One peer — `broadcast` ≡ `send_to_peer`.
#[derive(Clone)]
pub struct TcpClientSender {
    peer_addr: SocketAddr,
    outbound: LaneTx<Vec<u8>>,
    /// `F12-BROADCAST-DROP-UNCOUNTED`: how many frames were dropped by the full
    /// queue. See `ServerSender::dropped`.
    dropped: Arc<AtomicU64>,
}

impl TcpClientSender {
    /// The address of the sole peer.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Send raw bytes (the HDLC framing is done by the writer task).
    ///
    /// The addressed path. Waits for room in the queue **no longer than**
    /// [`SEND_ENQUEUE_TIMEOUT`]: the writer task sits in `write_all` exactly
    /// as long as the peer does not read, and `node_loop` calls this directly from
    /// a `select!` arm — an unbounded wait here would hang the whole node
    /// (`F12-TX-STALL-UNBOUNDED-AWAIT`).
    pub async fn send(&self, bytes: Vec<u8>) -> Result<(), TcpClientSendError> {
        match tokio::time::timeout(
            SEND_ENQUEUE_TIMEOUT,
            self.outbound.send(Lane::Interactive, bytes),
        )
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(TcpClientSendError::PeerGone),
            Err(_) => Err(TcpClientSendError::EnqueueTimeout),
        }
    }

    /// Best-effort enqueue without waiting for the writer — the semantics
    /// of a broadcast (a mirror of `ServerSender::broadcast`, `tcp_server.rs`).
    /// `false` = the queue is full (the peer does not read) or the handler is gone: the frame
    /// is dropped, the caller is not blocked.
    pub fn try_send(&self, bytes: Vec<u8>) -> bool {
        self.try_send_in(bytes, Lane::Interactive)
    }

    /// TASK-737: [`Self::try_send`] in `lane` of the queue.
    pub fn try_send_in(&self, bytes: Vec<u8>, lane: Lane) -> bool {
        if self.outbound.try_send(lane, bytes).is_ok() {
            return true;
        }
        self.dropped.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(
            peer = %self.peer_addr,
            "outbound: peer queue full — frame dropped"
        );
        false
    }

    /// How many frames were dropped on the full queue over the lifetime
    /// of the connection. Grows monotonically.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Why [`TcpClientSender::send`] did not enqueue the bytes.
#[derive(Debug, Error)]
pub enum TcpClientSendError {
    /// The connection handler has ended, so nothing drains the queue.
    #[error("peer gone (handler task ended)")]
    PeerGone,
    /// The queue stayed full for [`SEND_ENQUEUE_TIMEOUT`].
    #[error("outbound queue full for {}s (peer not reading)", SEND_ENQUEUE_TIMEOUT.as_secs())]
    EnqueueTimeout,
}

/// Persistent TCP client with a background handler. An analogue of [`ServerHandle`] for
/// an outgoing connection: one peer, `events` arrive from the reader task,
/// `sender()` goes to the writer task via a select! loop.
///
/// [`ServerHandle`]: crate::tcp_server::ServerHandle
pub struct TcpClientHandle {
    peer_addr: SocketAddr,
    /// Events from the handler task. **Single-consumer** (mpsc receiver).
    pub events: mpsc::Receiver<ClientEvent>,
    sender: TcpClientSender,
    /// Index of the profile that connected last; [`NO_PROFILE`] before.
    working: Arc<AtomicUsize>,
}

/// TASK-776: which road to a node carried its last connection, readable
/// after the handle has gone into the node loop.
#[derive(Debug, Clone)]
pub struct WorkingProfile(Arc<AtomicUsize>);

impl WorkingProfile {
    /// Index of the profile, in the list given to
    /// [`connect_supervised_profiles`], that connected last; `None` before
    /// any did.
    pub fn get(&self) -> Option<usize> {
        Some(self.0.load(Ordering::Relaxed)).filter(|i| *i != NO_PROFILE)
    }
}

impl TcpClientHandle {
    /// The profile that carried the last connection to the node.
    pub fn working_profile(&self) -> WorkingProfile {
        WorkingProfile(self.working.clone())
    }

    /// The address of the peer that is connected.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Get a cheap-clone sender for outbound.
    pub fn sender(&self) -> TcpClientSender {
        self.sender.clone()
    }
}

/// Connect persistently: establish TCP, spawn the handler task and
/// return a [`TcpClientHandle`]. Emits `ClientEvent::Connected` right away.
pub async fn connect_persistent(
    addr: &str,
    ifac: Option<IfacContext>,
) -> Result<TcpClientHandle, ClientError> {
    let stream = connect_tcp(addr).await?;
    let peer_addr = stream.peer_addr()?;
    // TASK-464: one connection per call, so `info` cannot flood the journal;
    // `addr` is scrubbed there to `<ip4>:port`.
    info!(addr = %peer_addr, ifac = ifac.is_some(), "TCP client connected (persistent)");

    let (out_tx, mut out_rx) = lane_channel::<Vec<u8>>(OUTBOUND_CAPACITY);
    let (events_tx, events_rx) = mpsc::channel::<ClientEvent>(CLIENT_EVENTS_CAPACITY);

    // Capacity > 0 — sending will not block; the queue starts with Connected.
    events_tx
        .send(ClientEvent::Connected { peer_addr })
        .await
        .map_err(|_| ClientError::PeerClosed)?;

    let events_tx_for_handler = events_tx.clone();
    tokio::spawn(async move {
        let exit = handle_client(
            stream,
            Vec::new(),
            peer_addr,
            events_tx_for_handler.clone(),
            &mut out_rx,
            ifac,
        )
        .await;
        match exit {
            Err(e) => info!(addr = %peer_addr, error = %e, "client connection ended"),
            Ok(()) => info!(addr = %peer_addr, "client connection ended"),
        }
        let _ = events_tx_for_handler
            .send(ClientEvent::Disconnected { peer_addr })
            .await;
    });

    Ok(TcpClientHandle {
        peer_addr,
        events: events_rx,
        sender: TcpClientSender {
            peer_addr,
            outbound: out_tx,
            dropped: Arc::new(AtomicU64::new(0)),
        },
        working: Arc::new(AtomicUsize::new(0)),
    })
}

/// First pause before a supervised client retries its server.
const RECONNECT_BACKOFF_MIN: Duration = Duration::from_millis(500);
/// Ceiling of the doubling pause between reconnect attempts.
const RECONNECT_BACKOFF_MAX: Duration = Duration::from_secs(30);
/// A connection that lived this long resets the pause to
/// [`RECONNECT_BACKOFF_MIN`]; a shorter one is a failed attempt (edge-4: a
/// server that accepts and drops at once was retried every 500 ms for good).
const RECONNECT_STABLE_AFTER: Duration = RECONNECT_BACKOFF_MAX;

/// Connect to `addr` and keep reconnecting for as long as the handle lives.
///
/// Unlike [`connect_persistent`] this does not fail when the server is down:
/// only the address is resolved up front, the connection itself is made by a
/// background task that retries with a doubling pause and reports every
/// `Connected` / `Disconnected`. Frames queued while there is no connection
/// are dropped and counted in [`TcpClientSender::dropped_frames`], so a
/// reconnect never replays stale traffic (one dead server out of
/// several must not stop the node).
pub async fn connect_supervised(
    addr: &str,
    ifac: Option<IfacContext>,
) -> Result<TcpClientHandle, ClientError> {
    connect_supervised_obfs(addr, ifac, None).await
}

/// [`connect_supervised`], wrapped by the link's `w` profile when `obfs` is
/// given. `Connected` is reported only after the handshake; a failed
/// handshake is a failed connect and waits out the same backoff.
pub async fn connect_supervised_obfs(
    addr: &str,
    ifac: Option<IfacContext>,
    obfs: Option<ClientObfs>,
) -> Result<TcpClientHandle, ClientError> {
    let profile = ClientProfile {
        addr: addr.to_owned(),
        obfs,
    };
    connect_supervised_profiles(vec![profile], &[], ifac, None).await
}

/// TASK-776: one road to a node — an address and the wrapper to go through.
#[derive(Debug, Clone)]
pub struct ClientProfile {
    /// `host:port`.
    pub addr: String,
    /// The wrapper of this road; `None` is plain TCP.
    pub obfs: Option<ClientObfs>,
}

/// A connection already open to one profile, for the supervisor to keep
/// as its first one instead of opening another: the `id=` check of a node
/// link runs on it (TASK-778 AC#3).
pub struct OpenConnection {
    /// Index of the profile it is open to.
    pub profile: usize,
    /// The connection.
    pub client: TcpAnnounceClient,
}

/// [`connect_supervised_obfs`] over several roads to one node (TASK-776).
///
/// `try_order` lists the indices of `profiles` in the order to try them
/// (empty: as given; an index it leaves out is tried after it, in the
/// given order). A connection that fails, or ends before
/// [`RECONNECT_STABLE_AFTER`], moves on to the next profile; one that lived
/// past it is retried on the same profile first. A full round of failures
/// waits out the doubling pause. Whatever the profile, no more than
/// [`connect_budget::MAX_CONNECTS_PER_WINDOW`] connections reach the node
/// in [`connect_budget::CONNECT_WINDOW`].
///
/// The node is reported under one address for all its profiles — the first
/// one that resolves, in the given order — so the node loop sees one peer
/// whichever road carries it. [`TcpClientHandle::working_profile`] names
/// the road. A profile whose address does not resolve is left out; none
/// resolving is an error, as for one address.
pub async fn connect_supervised_profiles(
    profiles: Vec<ClientProfile>,
    try_order: &[usize],
    ifac: Option<IfacContext>,
    first: Option<OpenConnection>,
) -> Result<TcpClientHandle, ClientError> {
    let mut roads = Vec::with_capacity(profiles.len());
    let mut unresolved = None;
    for (index, profile) in profiles.into_iter().enumerate() {
        match tokio::net::lookup_host(profile.addr.as_str()).await {
            Ok(mut found) => match found.next() {
                Some(addr) => roads.push(Road {
                    index,
                    addr,
                    obfs: profile.obfs,
                }),
                None => {
                    unresolved = Some(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("{}: no address resolved", profile.addr),
                    ))
                }
            },
            Err(e) => {
                warn!(error = %e, "TCP node profile address unresolved, left out");
                unresolved = Some(e);
            }
        }
    }
    let Some(node) = roads.first().map(|road| road.addr) else {
        return Err(ClientError::Io(unresolved.unwrap_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "no profile given")
        })));
    };
    let mut order: Vec<usize> = Vec::with_capacity(roads.len());
    order.extend(
        try_order
            .iter()
            .filter_map(|i| roads.iter().position(|road| road.index == *i)),
    );
    for pos in 0..roads.len() {
        if !order.contains(&pos) {
            order.push(pos);
        }
    }
    let first = first.and_then(|open| {
        let pos = roads.iter().position(|road| road.index == open.profile)?;
        Some((order.iter().position(|p| *p == pos)?, open.client))
    });
    let (out_tx, out_rx) = lane_channel::<Vec<u8>>(OUTBOUND_CAPACITY);
    let (events_tx, events_rx) = mpsc::channel::<ClientEvent>(CLIENT_EVENTS_CAPACITY);
    let dropped = Arc::new(AtomicU64::new(0));
    let working = Arc::new(AtomicUsize::new(NO_PROFILE));
    let ordered: Vec<Road> = {
        let mut slots: Vec<Option<Road>> = roads.into_iter().map(Some).collect();
        order.iter().filter_map(|pos| slots[*pos].take()).collect()
    };
    tokio::spawn(supervise_client(
        node,
        ordered,
        first,
        events_tx,
        out_rx,
        ifac,
        dropped.clone(),
        working.clone(),
    ));
    Ok(TcpClientHandle {
        peer_addr: node,
        events: events_rx,
        sender: TcpClientSender {
            peer_addr: node,
            outbound: out_tx,
            dropped,
        },
        working,
    })
}

/// [`TcpClientHandle::working`] before any profile connected.
const NO_PROFILE: usize = usize::MAX;

/// A resolved profile.
struct Road {
    /// Index in the caller's list.
    index: usize,
    addr: SocketAddr,
    obfs: Option<ClientObfs>,
}

/// Wait `pause`, dropping the frames queued meanwhile. `false` when the
/// handle is gone.
async fn idle(pause: Duration, out_rx: &mut LaneRx<Vec<u8>>, dropped: &AtomicU64) -> bool {
    let pause = tokio::time::sleep(pause);
    tokio::pin!(pause);
    loop {
        tokio::select! {
            _ = &mut pause => return true,
            frame = out_rx.recv() => match frame {
                Some(_) => { dropped.fetch_add(1, Ordering::Relaxed); }
                None => return false,
            },
        }
    }
}

/// Reconnect loop behind [`connect_supervised_profiles`]; ends when the
/// handle is gone. `roads` are in the order to try; `node` is the address
/// the node is reported under.
#[allow(clippy::too_many_arguments)]
async fn supervise_client(
    node: SocketAddr,
    roads: Vec<Road>,
    mut first: Option<(usize, TcpAnnounceClient)>,
    events_tx: mpsc::Sender<ClientEvent>,
    mut out_rx: LaneRx<Vec<u8>>,
    ifac: Option<IfacContext>,
    dropped: Arc<AtomicU64>,
    working: Arc<AtomicUsize>,
) {
    let mut backoff = RECONNECT_BACKOFF_MIN;
    let mut pos = first.as_ref().map_or(0, |(pos, _)| *pos);
    // Failed attempts since the last connection that held or the last pause.
    let mut failed_in_round = 0usize;
    // TASK-464: the journal hears the transitions and a thinning of repeats.
    let mut attempts = AttemptLog::default();
    loop {
        // A connection already open has spent its handshake: it is kept at
        // once, the budget only gates the ones still to open.
        let wait = if first.is_some() {
            Duration::ZERO
        } else {
            connect_budget::wait_for(node)
        };
        if !wait.is_zero() {
            debug!(addr = %node, wait_ms = wait.as_millis() as u64, "TASK-778: connect budget spent, waiting");
            if !idle(wait, &mut out_rx, &dropped).await {
                return;
            }
        }
        let road = &roads[pos];
        let opened = match first.take() {
            Some((_, client)) => {
                connect_budget::note_connect(node);
                let (conn, rx) = client.into_conn();
                Ok((conn, rx))
            }
            None => open_conn_noting(road.addr, road.obfs.as_ref(), || {
                connect_budget::note_connect(node)
            })
            .await
            .map(|conn| (conn, Vec::new())),
        };
        let mut held = false;
        match opened {
            Ok((stream, initial)) => {
                let connected_at = tokio::time::Instant::now();
                working.store(road.index, Ordering::Relaxed);
                let (run, loud) = attempts.note(Attempt::Connected);
                if loud {
                    info!(addr = %node, via = %road.addr, profile = road.index, run, "TCP client connected");
                } else {
                    debug!(addr = %node, via = %road.addr, profile = road.index, run, "TCP client connected");
                }
                while out_rx.try_recv().is_some() {
                    dropped.fetch_add(1, Ordering::Relaxed);
                }
                if events_tx
                    .send(ClientEvent::Connected { peer_addr: node })
                    .await
                    .is_err()
                {
                    return;
                }
                let exit = handle_client(
                    stream,
                    initial,
                    node,
                    events_tx.clone(),
                    &mut out_rx,
                    ifac.clone(),
                )
                .await;
                let Err(e) = exit else { return };
                let lived_ms = connected_at.elapsed().as_millis() as u64;
                held = connected_at.elapsed() >= RECONNECT_STABLE_AFTER;
                // The end of a connection whose start was logged, or of one
                // that lived: either is a transition the reader needs.
                if loud || held {
                    info!(addr = %node, error = %e, lived_ms, run, "TCP client connection ended");
                } else {
                    debug!(addr = %node, error = %e, lived_ms, run, "TCP client connection ended");
                }
                if held {
                    backoff = RECONNECT_BACKOFF_MIN;
                    attempts.note_stable();
                }
                if events_tx
                    .send(ClientEvent::Disconnected { peer_addr: node })
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Err(e) => {
                let (run, loud) = attempts.note(Attempt::Failed);
                if loud {
                    info!(addr = %node, via = %road.addr, profile = road.index, error = %e, run, backoff_ms = backoff.as_millis() as u64, "TCP client connect failed");
                } else {
                    debug!(addr = %node, via = %road.addr, profile = road.index, error = %e, run, "TCP client connect failed");
                }
            }
        }
        if held {
            // The road held: it is tried again first, after the short pause.
            failed_in_round = 0;
        } else {
            failed_in_round += 1;
            pos = (pos + 1) % roads.len();
            if failed_in_round < roads.len() {
                // The next road at once; the budget still bounds the node.
                continue;
            }
            failed_in_round = 0;
        }
        if !idle(backoff, &mut out_rx, &dropped).await {
            return;
        }
        backoff = (backoff * 2).min(RECONNECT_BACKOFF_MAX);
    }
}

/// One long handler task for the persistent client. By analogy with
/// `tcp_server::handle_peer`: select! between reading from the stream and the outbound mpsc.
async fn handle_client<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    initial: Vec<u8>,
    peer_addr: SocketAddr,
    events_tx: mpsc::Sender<ClientEvent>,
    out_rx: &mut LaneRx<Vec<u8>>,
    ifac: Option<IfacContext>,
) -> Result<(), ClientError> {
    let mut rx_buf: Vec<u8> = initial;
    rx_buf.reserve(READ_CHUNK);
    let mut read_chunk = vec![0u8; READ_CHUNK];
    // AUDIT-4: the server's limits, kept on this side too. Without them a
    // server gone without a FIN (or one that stopped reading) parked this
    // task for good, and the supervisor never got to reconnect.
    let mut idle_deadline = tokio::time::Instant::now() + PEER_IDLE_TIMEOUT;

    loop {
        tokio::select! {
            read_res = stream.read(&mut read_chunk) => {
                idle_deadline = tokio::time::Instant::now() + PEER_IDLE_TIMEOUT;
                match read_res {
                    Ok(0) => return Err(ClientError::PeerClosed),
                    Ok(n) => {
                        rx_buf.extend_from_slice(&read_chunk[..n]);
                        if rx_buf.len() > MAX_PENDING_FRAME {
                            return Err(ClientError::FrameTooLarge {
                                limit: MAX_PENDING_FRAME,
                            });
                        }
                        drain_client_frames(&mut rx_buf, peer_addr, &events_tx, ifac.as_ref())
                            .await?;
                    }
                    Err(e) => return Err(ClientError::Io(e)),
                }
            }
            // TASK-489: only the server's bytes move the idle deadline, as on
            // the server side (`PEER_IDLE_TIMEOUT`): our announce every 240 s
            // kept moving it, so a server gone without a FIN never ended.
            out_res = out_rx.recv() => {
                match out_res {
                    Some(raw) => {
                        let Some(wrapped) = apply_outbound(ifac.as_ref(), &raw) else {
                            warn!(%peer_addr, bytes = raw.len(), "IFAC: packet too long to wrap, dropped");
                            continue;
                        };
                        let framed = hdlc_encode(&wrapped);
                        let write = async {
                            stream.write_all(&framed).await?;
                            stream.flush().await
                        };
                        match tokio::time::timeout(PEER_WRITE_TIMEOUT, write).await {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => return Err(ClientError::Io(e)),
                            Err(_) => {
                                debug!(%peer_addr, timeout = ?PEER_WRITE_TIMEOUT, "client write timeout");
                                return Err(ClientError::WriteTimeout { after: PEER_WRITE_TIMEOUT });
                            }
                        }
                        trace!(%peer_addr, bytes = framed.len(), "client sent outbound");
                    }
                    None => return Ok(()), // sender side dropped (handle is gone)
                }
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                debug!(%peer_addr, timeout = ?PEER_IDLE_TIMEOUT, "client idle timeout");
                return Err(ClientError::IdleTimeout { after: PEER_IDLE_TIMEOUT });
            }
        }
    }
}

/// Parse all completed HDLC frames from `rx_buf` into packets.
///
/// The pipeline `drain_hdlc_frames → hdlc_decode_frame → apply_inbound →
/// try_parse_packet` was written out THREE times (here, in `drain_client_frames` and in
/// `tcp_server::drain_frames`) and differed only in where the
/// result goes. The helpers already existed — only the gluing was duplicated.
///
/// Synchronous and pure: dispatch stays with the callers.
/// `peer` — for logs only; the announce client has no address, and previously its
/// lines went out with no context at all.
pub(crate) fn parse_frames(
    rx_buf: &mut Vec<u8>,
    peer: Option<SocketAddr>,
    ifac: Option<&IfacContext>,
) -> Vec<IncomingPacket> {
    parse_frames_gated(rx_buf, peer, ifac, false).0
}

/// [`parse_frames`], which with `stop_on_ifac_reject` stops at the first frame
/// that fails IFAC and reports it as `true`: the frames after it are left
/// undecoded and unverified. The server ends such a connection
/// (`TCP-SERVER-HARDENING`).
pub(crate) fn parse_frames_gated(
    rx_buf: &mut Vec<u8>,
    peer: Option<SocketAddr>,
    ifac: Option<&IfacContext>,
    stop_on_ifac_reject: bool,
) -> (Vec<IncomingPacket>, bool) {
    let frames = drain_hdlc_frames(rx_buf);
    let mut out = Vec::with_capacity(frames.len());
    for frame in frames {
        let decoded = match hdlc_decode_frame(&frame) {
            Ok(b) => b,
            Err(e) => {
                note_and_log(ParseFailure::Hdlc, &e);
                trace!(?peer, "broken HDLC frame, skipping");
                continue;
            }
        };
        // IFAC: strip the wrapper (None ⇒ foreign segment/forged/non-IFAC → drop).
        let Some(raw) = apply_inbound(ifac, decoded) else {
            if stop_on_ifac_reject {
                return (out, true);
            }
            trace!(?peer, "IFAC reject (not our segment), skipping");
            continue;
        };
        match try_parse_packet(&raw) {
            Some(p) => out.push(p),
            None => trace!(?peer, "unknown packet type, skipping"),
        }
    }
    (out, false)
}

async fn drain_client_frames(
    rx_buf: &mut Vec<u8>,
    peer_addr: SocketAddr,
    events_tx: &mpsc::Sender<ClientEvent>,
    ifac: Option<&IfacContext>,
) -> Result<(), ClientError> {
    for packet in parse_frames(rx_buf, Some(peer_addr), ifac) {
        if events_tx
            .send(ClientEvent::Packet {
                from: peer_addr,
                packet: Box::new(packet),
            })
            .await
            .is_err()
        {
            return Err(ClientError::PeerClosed);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AUDIT-4: a server that went away without a FIN (half-open TCP) leaves
    /// the client waiting for bytes that never come. The client gives up after
    /// the same idle limit the server keeps, and the supervisor reconnects.
    #[tokio::test(start_paused = true)]
    async fn a_silent_server_ends_the_client_connection_at_the_idle_limit() {
        let (client_side, _server_side) = tokio::io::duplex(1024);
        let (events_tx, _events_rx) = mpsc::channel(4);
        let (_out_tx, mut out_rx) = lane_channel::<Vec<u8>>(4);
        let peer: SocketAddr = "127.0.0.1:4242".parse().unwrap();
        let started = tokio::time::Instant::now();
        let exit = handle_client(client_side, Vec::new(), peer, events_tx, &mut out_rx, None).await;
        assert!(
            matches!(exit, Err(ClientError::IdleTimeout { .. })),
            "{exit:?}"
        );
        assert_eq!(started.elapsed(), PEER_IDLE_TIMEOUT);
    }

    /// TASK-489: a server gone without a FIN while the node keeps announcing
    /// (every 240 s, a frame that fits the kernel's buffer) ends the client
    /// at the idle limit. Our writes used to move the deadline, so the
    /// client never got there; the server side fixed the same thing before.
    #[tokio::test(start_paused = true)]
    async fn a_silent_server_ends_the_client_even_while_we_write() {
        const ANNOUNCE_EVERY: Duration = Duration::from_secs(240);
        let (client_side, _server_side) = tokio::io::duplex(64 * 1024);
        let (events_tx, _events_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = lane_channel::<Vec<u8>>(4);
        let sent = Arc::new(AtomicU64::new(0));
        let feeder_sent = sent.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(ANNOUNCE_EVERY).await;
                if out_tx
                    .send(Lane::Interactive, vec![0x5A; 200])
                    .await
                    .is_err()
                {
                    return;
                }
                feeder_sent.fetch_add(1, Ordering::Relaxed);
            }
        });
        let peer: SocketAddr = "127.0.0.1:4242".parse().unwrap();
        let started = tokio::time::Instant::now();
        let exit = tokio::time::timeout(
            PEER_IDLE_TIMEOUT * 3,
            handle_client(client_side, Vec::new(), peer, events_tx, &mut out_rx, None),
        )
        .await;
        let sent = sent.load(Ordering::Relaxed);
        assert!(
            sent >= 2,
            "control: the client wrote while waiting ({sent})"
        );
        assert!(
            matches!(exit, Ok(Err(ClientError::IdleTimeout { .. }))),
            "still connected to a silent server after {}s and {sent} writes: {exit:?}",
            started.elapsed().as_secs()
        );
        assert_eq!(started.elapsed(), PEER_IDLE_TIMEOUT);
    }

    /// TASK-489: a server that never answers the SYN costs a connect attempt
    /// at most [`CONNECT_TIMEOUT`], not the kernel's SYN retries (about two
    /// minutes) on top of the reconnect pause. The scene: a listener whose
    /// accept queue is full, so the kernel drops every further SYN.
    #[tokio::test]
    async fn a_connect_to_a_server_that_never_answers_gives_up() {
        let listener =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
        listener
            .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        listener.listen(0).unwrap();
        let addr = listener.local_addr().unwrap().as_socket().unwrap();
        let mut held = Vec::new();
        let dropped_syn = loop {
            match std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
                Ok(s) if held.len() < 16 => held.push(s),
                Ok(_) => break false,
                Err(e) => break e.kind() == std::io::ErrorKind::TimedOut,
            }
        };
        assert!(
            dropped_syn,
            "control: the scene did not stop answering SYNs"
        );

        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let exit = tokio::time::timeout(CONNECT_TIMEOUT * 4, open_conn(addr, None)).await;
        assert!(
            matches!(&exit, Ok(Err(ClientError::Io(e))) if e.kind() == std::io::ErrorKind::TimedOut),
            "connect still waiting after {}s: {:?}",
            started.elapsed().as_secs(),
            exit.as_ref()
                .map(|r| r.as_ref().err().map(ToString::to_string))
        );
        // The timer wheel rounds a deadline up to the next millisecond.
        let late = started.elapsed() - CONNECT_TIMEOUT;
        assert!(late < Duration::from_millis(10), "gave up {late:?} late");
    }

    /// TASK-489: data the server never acknowledges ends the connection in
    /// the kernel after [`PEER_WRITE_TIMEOUT`], the same bound the handler
    /// keeps on a write the server never takes, instead of the kernel's
    /// default of about fifteen minutes of retransmissions.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn a_client_socket_bounds_unacknowledged_data() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = connect_tcp(addr).await.unwrap();
        let bound = socket2::SockRef::from(&stream).tcp_user_timeout().unwrap();
        assert_eq!(bound, Some(PEER_WRITE_TIMEOUT));
    }

    /// TASK-737: the client's socket holds at most
    /// [`crate::lanes::TCP_UNSENT_MAX`] bytes unsent, so a window of parts
    /// waits in the bulk lane, where a text overtakes it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn a_client_socket_bounds_unsent_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = connect_tcp(addr).await.unwrap();
        let bound = socket2::SockRef::from(&stream).tcp_notsent_lowat().unwrap();
        assert_eq!(bound, crate::lanes::TCP_UNSENT_MAX);
    }

    /// AUDIT-4: a server that stopped reading holds the client's write for at
    /// most the write limit.
    #[tokio::test(start_paused = true)]
    async fn a_server_that_never_reads_ends_the_client_connection() {
        let (client_side, _server_side) = tokio::io::duplex(16);
        let (events_tx, _events_rx) = mpsc::channel(4);
        let (out_tx, mut out_rx) = lane_channel::<Vec<u8>>(4);
        out_tx
            .send(Lane::Interactive, vec![0x5A; 256])
            .await
            .unwrap();
        let peer: SocketAddr = "127.0.0.1:4242".parse().unwrap();
        let exit = handle_client(client_side, Vec::new(), peer, events_tx, &mut out_rx, None).await;
        assert!(
            matches!(exit, Err(ClientError::WriteTimeout { .. })),
            "{exit:?}"
        );
    }

    /// edge-4: a server that accepts and at once drops the connection does
    /// not hold the client at the first pause. The pause used to reset on
    /// every connect, so such a server got a connect every
    /// `RECONNECT_BACKOFF_MIN` for good: 7 in 3.2 s, against 4 when it
    /// keeps doubling (at 0, 0.5, 1.5 and 3.5 s).
    #[tokio::test]
    async fn a_server_that_drops_at_once_does_not_reset_the_reconnect_pause() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let accepted = Arc::new(AtomicU64::new(0));
        let counter = accepted.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::Relaxed);
                drop(stream);
            }
        });
        let mut handle = connect_supervised(&addr, None).await.unwrap();
        tokio::spawn(async move { while handle.events.recv().await.is_some() {} });
        tokio::time::sleep(Duration::from_millis(3200)).await;
        let connects = accepted.load(Ordering::Relaxed);
        assert!(connects <= 4, "{connects} connects in 3.2 s");
    }

    /// TASK-778: a connection already open — the one the `id=` check ran on
    /// — is kept at once, even when the node's connect budget is spent: its
    /// handshake has gone out already, and holding it idle would only delay
    /// the node by up to a window.
    #[tokio::test]
    async fn an_open_connection_is_kept_at_once_with_the_budget_spent() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let client = TcpAnnounceClient::connect(&addr.to_string(), None)
            .await
            .unwrap();
        for _ in 0..connect_budget::MAX_CONNECTS_PER_WINDOW {
            connect_budget::note_connect(addr);
        }
        let profile = ClientProfile {
            addr: addr.to_string(),
            obfs: None,
        };
        let first = OpenConnection { profile: 0, client };
        let mut handle = connect_supervised_profiles(vec![profile], &[], None, Some(first))
            .await
            .unwrap();
        let event = tokio::time::timeout(Duration::from_secs(5), handle.events.recv())
            .await
            .expect("the open connection waited for the budget");
        assert!(
            matches!(event, Some(ClientEvent::Connected { .. })),
            "{event:?}"
        );
    }

    /// S6-A4c: the marker is recognised as PreauthFragment, the marker stripped.
    ///
    /// The body must be a genuine fragment: the discriminator is double, and a frame of
    /// four arbitrary bytes no longer counts as a fragment.
    #[test]
    fn preauth_marker_recognized_and_stripped() {
        let body = real_fragment_body();
        let mut frag = vec![PREAUTH_FRAG_MARKER];
        frag.extend_from_slice(&body);
        match try_parse_packet(&frag) {
            Some(IncomingPacket::PreauthFragment(got)) => {
                assert_eq!(got, body, "marker removed, body kept");
            }
            other => panic!("expected PreauthFragment, got {other:?}"),
        }
    }

    /// A frame under the marker but with a set high byte of `total` is NOT
    /// counted as a fragment: this is the second half of the discriminator, and without it
    /// the marker `0x0A`
    /// would intercept foreign garbage.
    #[test]
    fn the_marker_alone_is_not_enough_to_be_a_preauth_fragment() {
        let mut body = real_fragment_body();
        body[crate::preauth_frag::HS_ID_LEN + 2] = 0x01; // total ≥ 256 > MAX_FRAGMENTS
        let mut frag = vec![PREAUTH_FRAG_MARKER];
        frag.extend_from_slice(&body);
        assert!(
            !matches!(
                try_parse_packet(&frag),
                Some(IncomingPacket::PreauthFragment(_))
            ),
            "the structural half of the discriminator does not work"
        );
    }

    /// The marker's pair `(packet_type, destination_type)` is not served by any
    /// parsing arm — a tripwire in case such an arm is ever added.
    ///
    /// Bound to the MECHANISM, not to the list of arms: if the pair becomes
    /// parseable, a frame under the marker without structural zeros will return `Some`, and
    /// the arm will turn red.
    #[test]
    fn the_marker_pair_is_parsed_by_no_arm() {
        let mut body = real_fragment_body();
        body[crate::preauth_frag::HS_ID_LEN + 2] = 0x01;
        let mut frag = vec![PREAUTH_FRAG_MARKER];
        frag.extend_from_slice(&body);
        assert!(
            try_parse_packet(&frag).is_none(),
            "someone started parsing the marker pair — the choice of value is no longer safe"
        );
    }

    /// The minimal valid fragment body: `[hs_id:16][seq:2][total:2][data]`,
    /// `seq = 0`, `total = 1`.
    fn real_fragment_body() -> Vec<u8> {
        let mut body = vec![0x11u8; crate::preauth_frag::HS_ID_LEN];
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(&1u16.to_be_bytes());
        body.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        body
    }

    /// The classic announce flags byte (0x01) is NOT intercepted by the marker.
    #[test]
    fn classical_flags_not_misparsed_as_preauth() {
        // 0x01 = announce-single; the parser goes into the AnnouncePacket branch (and
        // returns None on a short input) — but NOT into PreauthFragment.
        assert!(!matches!(
            try_parse_packet(&[0x01, 0x00]),
            Some(IncomingPacket::PreauthFragment(_))
        ));
    }
}
