// SPDX-License-Identifier: Apache-2.0
//! Data plane: unicast IPv6 UDP socket on port `DEFAULT_DATA_PORT (42671)`.
//!
//! Unlike the TCP transport (Step 3a), Reticulum packets here travel **without HDLC framing** —
//! UDP is message-oriented itself: the datagram boundary is the packet boundary.
//!
//! Reference: `RNS/Interfaces/AutoInterface.py:incoming_announce` and related unicast TX methods.

use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tracing::{trace, warn};

use crate::ifac::{apply_inbound, IfacContext, IfacVerifyBudget};
use crate::tcp_client::{try_parse_packet, IncomingPacket};

/// A PQ-hybrid announce (S8c: 2016B identity ‖ ML-DSA-65 sig) gives data packets
/// up to ~5.5 KB. A 4096 buffer truncated the UDP datagram on recv (UDP drops the
/// tail) → the announce parse failed with "buffer too short: 4096, minimum 5428".
/// We take 64 KB (= TCP `MAX_PENDING_FRAME`; UDP datagram max 65507) — no
/// valid packet is truncated.
const RECV_BUF: usize = 64 * 1024;

/// Why a frame did not reach the upper layer.
///
/// Distinguishing the causes is mandatory, and not for beauty: they **swap
/// places**. A neighbour with an IFAC segment, talking to a receiver WITHOUT a segment,
/// yields [`DataDrop::Unparseable`], not [`DataDrop::IfacMismatch`] — because
/// `ifac::apply_inbound` without a context passes the bytes through as is, and
/// the parse fails (the fifth case in
/// `udp_data_plane_delivers_only_inside_one_ifac_segment`). A single "per-IFAC" counter would
/// show zero in this configuration and thereby give a WRONG diagnosis:
/// "the segment is irrelevant", although the matter is exactly in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataDrop {
    /// The segment token did not match: we are in IFAC, and the frame is not ours.
    IfacMismatch,
    /// The bytes arrived, but were not a packet.
    Unparseable,
    /// `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED`: the source cannot be a neighbour at
    /// L2 — it is neither link-local nor loopback.
    ForeignSource,
    /// `AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE`: the source is neighbour-shaped, but it is
    /// not in the peer table, or it came from another interface.
    UnknownSource,
    /// `IFAC-AMPLIFIER`: the interface exhausted [`crate::ifac::IfacVerifyBudget`]
    /// (failed or passed frames) within the window — the frame was dropped BEFORE
    /// HKDF+Ed25519, without a token decision.
    IfacBudgetExhausted,
}

/// Accounting of silent drops of the data path.
///
/// **The instrument here is `warn!`, not a number.** The field symptom "neighbours are visible, but
/// traffic does not flow" is read by a human in the log; a counter nobody
/// exports does not help them (cf. `tcp_server::dropped_frames` — it exists, and outside
/// the crate nothing reads it). The numbers live here so that the one-shot nature of the warning
/// and its CAUSE can be checked by a test.
/// They are not telemetry: do not present them as such.
#[derive(Debug, Default)]
pub struct DataDropCounts {
    ifac_mismatch: AtomicU64,
    unparseable: AtomicU64,
    foreign_source: AtomicU64,
    unknown_source: AtomicU64,
    ifac_budget_exhausted: AtomicU64,
    ifac_mismatch_spoken: AtomicU64,
    unparseable_spoken: AtomicU64,
    foreign_source_spoken: AtomicU64,
    unknown_source_spoken: AtomicU64,
    ifac_budget_exhausted_spoken: AtomicU64,
}

impl DataDropCounts {
    /// Count the drop and decide whether to speak aloud. `Some(text)` — say it,
    /// `None` — stay silent, the case is not the first one.
    ///
    /// The decision lives HERE and nowhere else — the only place where it is made
    /// deliberately. A one-shot warning has two halves: "said it on the
    /// first" and "stayed silent on the second", and the second turns green by itself if measured
    /// by the growth of the counter (it grows in both cases). Only the fact that the decision
    /// can be called directly and its `Some`s counted tells them apart.
    ///
    /// `ifac_configured` changes the TEXT, not the decision: for [`DataDrop::Unparseable`]
    /// the diagnosis is opposite depending on whether we have a segment.
    fn diagnose(&self, kind: DataDrop, ifac_configured: bool) -> Option<&'static str> {
        let (seen, spoken) = match kind {
            DataDrop::IfacMismatch => (&self.ifac_mismatch, &self.ifac_mismatch_spoken),
            DataDrop::Unparseable => (&self.unparseable, &self.unparseable_spoken),
            DataDrop::ForeignSource => (&self.foreign_source, &self.foreign_source_spoken),
            DataDrop::UnknownSource => (&self.unknown_source, &self.unknown_source_spoken),
            DataDrop::IfacBudgetExhausted => (
                &self.ifac_budget_exhausted,
                &self.ifac_budget_exhausted_spoken,
            ),
        };
        if seen.fetch_add(1, Ordering::Relaxed) != 0 {
            return None;
        }
        spoken.fetch_add(1, Ordering::Relaxed);
        Some(match (kind, ifac_configured) {
            (DataDrop::ForeignSource, _) => {
                "auto_iface: datagram arrived from an address that an L2 neighbour cannot have \
                 (not link-local and not loopback) — the data socket listens on [::], so \
                 it is reachable via a VPN/tun/tethering/docker bridge, and with routable \
                 IPv6 the external network. The frame is dropped at the boundary, before parsing"
            }
            (DataDrop::UnknownSource, _) => {
                "auto_iface: datagram from an address not in the peer table (or it \
                 arrived on a different interface from the one it was discovered on). Before this gate \
                 any sender could inject frames straight into the routing layer, bypassing \
                 discovery. If this is a real neighbour, it will appear by itself as soon as its \
                 peering announcement is accepted"
            }
            (DataDrop::IfacMismatch, _) => {
                "auto_iface: the neighbour's frame did not pass the IFAC segment — it is in another network \
                 segment, or we are in another segment. The neighbour remains VISIBLE \
                 (the peering leg is not closed by the segment), but its data will be \
                 dropped, every one of them"
            }
            (DataDrop::Unparseable, true) => {
                "auto_iface: frame passed the IFAC segment but is not a packet — likely \
                 corruption or a foreign format version"
            }
            // The asymmetry is not cosmetic: without its own segment `apply_inbound`
            // passes the bytes through as is, so a neighbour WITH a segment lands
            // HERE, not in the `IfacMismatch` branch.
            //
            // `IFAC-NO-SEGMENT-RELAYS-FOREIGN-FRAMES` (cured): previously the `flags`
            // byte of a foreign frame arrived at the parse masked, 6.93%
            // of frames were parsed as garbage packets and, with `transport.mode = on`,
            // went on into their own network. Now the gate
            // `ifac::has_ifac_wrapped_bit` in `try_parse_packet` drops them before
            // parsing, and everything except one case in 128 arrives here:
            // the masked first byte matched `PREAUTH_FRAG_MARKER`, and the
            // frame went up as a fragment (it is unavailable to relays —
            // `node.rs` does nothing on `IncomingPacket::PreauthFragment`).
            // The former text promised the operator "not one will get through" — this was
            // wrong and remains wrong, and the tripwire
            // `the_operator_is_not_told_that_nothing_gets_through` keeps the phrase
            // dead by its literal.
            (DataDrop::Unparseable, false) => {
                "auto_iface: the neighbour's frame did not parse, and our IFAC segment is not \
                 configured — most likely the segment is configured at the NEIGHBOUR. The neighbour \
                 will stay VISIBLE, but its messages will not arrive; configure the segment \
                 the same way it is at the neighbour, or remove it from both. This counter \
                 is UNDERCOUNTED by about one frame in 128: a foreign frame's \
                 first byte is masked, and when it matches the marker \
                 of a preauth fragment, the frame goes up as a fragment and is counted \
                 not here. Such a frame does not go further into the network"
            }
            (DataDrop::IfacBudgetExhausted, _) => {
                "auto_iface: the interface exhausted its budget of unverified IFAC frames for the window \
                 (`IFAC_VERIFY_BUDGET_CAPACITY`/`IFAC_VERIFY_BUDGET_WINDOW`) — the frame is dropped \
                 BEFORE the expensive check (HKDF+Ed25519), without a token decision. This protects against \
                 CPU amplification (`IFAC-AMPLIFIER`): on an active honest segment the budget \
                 is sized not to trigger; persistent triggering signals a flood on this \
                 interface, not corrupted traffic from the neighbour"
            }
        })
    }

    /// How many drops of this cause happened.
    pub fn count(&self, kind: DataDrop) -> u64 {
        match kind {
            DataDrop::IfacMismatch => self.ifac_mismatch.load(Ordering::Relaxed),
            DataDrop::Unparseable => self.unparseable.load(Ordering::Relaxed),
            DataDrop::ForeignSource => self.foreign_source.load(Ordering::Relaxed),
            DataDrop::UnknownSource => self.unknown_source.load(Ordering::Relaxed),
            DataDrop::IfacBudgetExhausted => self.ifac_budget_exhausted.load(Ordering::Relaxed),
        }
    }

    /// How many TIMES this cause was said aloud. A pair to [`Self::count`]:
    /// the discrepancy between them is "warned once, but N happened".
    pub fn spoken(&self, kind: DataDrop) -> u64 {
        match kind {
            DataDrop::IfacMismatch => self.ifac_mismatch_spoken.load(Ordering::Relaxed),
            DataDrop::Unparseable => self.unparseable_spoken.load(Ordering::Relaxed),
            DataDrop::ForeignSource => self.foreign_source_spoken.load(Ordering::Relaxed),
            DataDrop::UnknownSource => self.unknown_source_spoken.load(Ordering::Relaxed),
            DataDrop::IfacBudgetExhausted => {
                self.ifac_budget_exhausted_spoken.load(Ordering::Relaxed)
            }
        }
    }
}

/// Build a unicast IPv6 UDP socket on `port` for receiving data packets.
///
/// Unlike the discovery socket: there is NO multicast join, NO MULTICAST_IF (unicast sends
/// use the scope_id inside `SocketAddrV6` instead of the global default iface). SO_REUSEPORT
/// is kept — two Min instances on one machine must be able to bind the same
/// data port (receiving by dest-IP tells them apart).
///
/// # `port == 0` does NOT get the reuse options
///
/// `DATA-TEST-UDP-SEGMENT-FLAKE-CAUSE-UNKNOWN`: reuse was set unconditionally, and two
/// processes which the kernel had given ONE ephemeral port formed a reuseport
/// group — datagrams were split between them. A measurement on 200 frames: `RA=1 RP=1`
/// gives the listener/thief **105/95**, `RA=1 RP=0` — **0/200**, `RA=0 RP=0` —
/// an `EADDRINUSE` refusal. Collisions of ephemeral ports are common (8 processes ×
/// 2000 sockets gave 3137 ports where more than one socket sat), and
/// the positive arm of the test sends exactly one datagram ⇒ roughly
/// every second one was lost, but only when other processes were running alongside;
/// alone it was "0 failures out of 5".
///
/// The request about "two Min on one machine" concerns an EXPLICIT port: there reuse
/// is needed and kept. An ephemeral port by definition is assigned to nobody, there is no one
/// to share it with, and it is shared only by chance.
pub fn build_data_socket(port: u16) -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(true)?;
    if port != 0 {
        sock.set_reuse_address(true)?;
        #[cfg(unix)]
        sock.set_reuse_port(true)?;
    }
    sock.set_nonblocking(true)?;

    let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
    sock.bind(&bind_addr.into())?;

    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

/// The decision of the data-plane receive gate for a single source.
///
/// `None` — the source is accepted; `Some(kind)` — the frame is dropped with this cause.
///
/// A pure function, because real UDP cannot present half of
/// the scene: an address outside link-local and outside loopback cannot be taken on a loopback
/// testbed, and that is exactly the mechanism of `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED`.
/// So that the mapping without the call does not read as coverage
/// (`TRANSPORT-LOG-SEAM-UNOBSERVED`), next to it stands an arm on a real socket:
/// it presents the half that can be presented (a mismatch of
/// `scope_id`), and thereby proves that the loop calls this function.
///
/// - `AUTOIFACE-SOCKETS-BIND-UNSPECIFIED` — the address form
///   ([`super::group::is_link_neighbour_source`]).
/// - `AUTOIFACE-DATA-ACCEPTS-ANY-SOURCE` — membership in the peer table, a mirror of
///   `AutoInterface.py:592-594` (`spawned_interfaces`), plus a check of the scope:
///   the same `fe80::` address arriving from another interface (docker bridge,
///   tun) — is not that neighbour.
pub(crate) fn source_verdict(
    sender: Ipv6Addr,
    scope_id: u32,
    known_scope: Option<u32>,
) -> Option<DataDrop> {
    if !super::group::is_link_neighbour_source(sender) {
        return Some(DataDrop::ForeignSource);
    }
    if known_scope != Some(scope_id) {
        return Some(DataDrop::UnknownSource);
    }
    None
}

/// Loop: recv UDP, drop self-echo, strip IFAC, parse via `try_parse_packet`,
/// emit upward.
///
/// A self-echo on the data port is possible if someone by mistake sends us our own
/// address (for example, in a multi-instance dev workflow). We filter it explicitly. Read it
/// from `watch` (`IFACE-AUTO-LIMITS` item 3) — with a value frozen at startup,
/// after an address change the filter would stop firing. `own_addrs` — one per
/// adopted interface (`IFACE-AUTO-SINGLE-INTERFACE-ONLY`): the socket is
/// shared, and any of our addresses is ours.
///
/// `ifac` (`IFACE-AUTO-LIMITS` item 1): `None` — bytes as is, the wire behaviour
/// does not change; `Some` — a frame without a valid segment token is dropped
/// silently, as in the reference (`Transport.py:1390-1420`).
///
/// `IFAC-AMPLIFIER`: when `ifac` is configured, entry into the expensive check
/// (`apply_inbound` with `Some`, HKDF+Ed25519) is limited by `ifac_budget` — one per
/// interface, lives in this loop's stack, is shared with nothing. The budget,
/// like `drops`, is constructed by the caller (production — `IfacVerifyBudget::
/// default()`, tests — tight capacities: real UDP does not guarantee delivery
/// at a rate above what the receiver manages to read, and a thousand frames in
/// a check of large capacity lost them already at the socket level, before any
/// budget). The budget is charged ONLY on frames that actually reach the expensive
/// path: the cheap source gate (`source_verdict`) stands earlier and does not
/// touch it. A frame is charged to its outcome: failed frames have the tight
/// budget, passed ones a wide one (`AUTO-IFAC-BUDGET-CAPS-HONEST-THROUGHPUT`).
///
/// `confirmations` (`TASK-204`): every frame that passed all the gates above
/// and parsed reports its `(sender, scope_id)` to the supervisor, which then
/// stops letting newcomers displace that peer. `try_send`, never `.await`: a
/// full channel must not stall the data plane, and the peer's next frame
/// repeats a lost report.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn recv_loop(
    sock: Arc<UdpSocket>,
    own_addrs: Vec<watch::Receiver<Ipv6Addr>>,
    live_peers: super::LivePeers,
    ifac: Option<IfacContext>,
    mut ifac_budget: IfacVerifyBudget,
    tx: mpsc::Sender<(Ipv6Addr, u32, IncomingPacket)>,
    drops: Arc<DataDropCounts>,
    confirmations: mpsc::Sender<(Ipv6Addr, u32)>,
) {
    let ifac_configured = ifac.is_some();
    let mut buf = vec![0u8; RECV_BUF];
    loop {
        let (n, src) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                warn!(error=?e, "data recv failed");
                continue;
            }
        };

        let SocketAddr::V6(src_v6) = src else {
            continue;
        };
        let sender = *src_v6.ip();
        // BUG-2: take scope_id directly from the source address (the exact ifindex of the datagram)
        // and put it into the tuple — the consumer does not make a second .await on the live_peers
        // lookup, recv() becomes genuinely cancel-safe.
        let scope_id = src_v6.scope_id();
        if own_addrs.iter().any(|own| *own.borrow() == sender) {
            trace!("data: self-echo dropped");
            continue;
        }

        // The source gate stands BEFORE `apply_inbound` deliberately: it does not read
        // keys or the HKDF stream, while the IFAC parse reads both.
        let known_scope = {
            // We ask the table only about a source that passed the cheap
            // shape check — otherwise a flood from routable addresses would take the
            // lock on every datagram.
            if super::group::is_link_neighbour_source(sender) {
                live_peers.read().await.get(&sender).copied()
            } else {
                None
            }
        };
        if let Some(kind) = source_verdict(sender, scope_id, known_scope) {
            if let Some(diag) = drops.diagnose(kind, ifac_configured) {
                warn!(%sender, scope_id, len = n, "{diag}");
            }
            trace!(%sender, scope_id, len = n, ?kind, "data: source rejected by the gate");
            continue;
        }

        // `IFAC-AMPLIFIER`: the budget — the last cheap gate before HKDF+Ed25519.
        // The token is not verified yet (that is what the expensive path below pays for), but
        // the RIGHT to enter the expensive path at all — the source already passed link-locality
        // and the peer table, yet a foreign segment can be put into it as cheaply
        // as one's own (`IFAC-AMPLIFIER`).
        if ifac_configured && !ifac_budget.try_admit(Instant::now()) {
            if let Some(diag) = drops.diagnose(DataDrop::IfacBudgetExhausted, ifac_configured) {
                warn!(%sender, scope_id, len = n, "{diag}");
            }
            trace!(%sender, scope_id, len = n, "data: IFAC verification budget exhausted");
            continue;
        }

        let verified = apply_inbound(ifac.as_ref(), buf[..n].to_vec());
        if ifac_configured {
            // `AUTO-IFAC-BUDGET-CAPS-HONEST-THROUGHPUT`: the outcome picks the
            // counter, so honest frames do not spend a stranger's budget.
            ifac_budget.settle(verified.is_some());
        }
        let Some(raw) = verified else {
            if let Some(diag) = drops.diagnose(DataDrop::IfacMismatch, ifac_configured) {
                warn!(%sender, len = n, "{diag}");
            }
            trace!(%sender, len = n, "data: IFAC token mismatch, frame is not ours");
            continue;
        };

        match try_parse_packet(&raw) {
            Some(packet) => {
                let _ = confirmations.try_send((sender, scope_id));
                if tx.send((sender, scope_id, packet)).await.is_err() {
                    return;
                }
            }
            None => {
                if let Some(diag) = drops.diagnose(DataDrop::Unparseable, ifac_configured) {
                    warn!(%sender, len = n, "{diag}");
                }
                trace!(%sender, len = n, "data: unparseable packet dropped");
            }
        }
    }
}

/// Send a ready frame by unicast to one peer.
///
/// `bytes` — already passed through `ifac::apply_outbound` (`IFACE-AUTO-LIMITS` item 1).
/// The wrapper is deliberately NOT here: for the same bytes and key it is
/// deterministic, and `broadcast` calls this function once per peer — computing
/// the same signature N times is pointless.
pub(crate) async fn send_to(
    sock: &UdpSocket,
    addr: Ipv6Addr,
    scope_id: u32,
    port: u16,
    bytes: &[u8],
) -> io::Result<()> {
    let dest = SocketAddr::V6(SocketAddrV6::new(addr, port, 0, scope_id));
    let n = sock.send_to(bytes, dest).await?;
    if n == bytes.len() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            format!("short data send: {n} of {}", bytes.len()),
        ))
    }
}

#[cfg(test)]
mod tests;
