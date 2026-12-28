// SPDX-License-Identifier: Apache-2.0
//! Link session state machine: keepalive + STALE + teardown + GC.
//!
//! Pure logic — no sockets, no I/O, no tokio. The caller calls `apply_inbound`
//! when a packet arrives on the link and `tick(now)` every `WATCHDOG_MAX_SLEEP`,
//! applies the returned [`TickAction`] (send keepalive/teardown packets,
//! clean up resources).
//!
//! **RNS-2 (wired):** node_loop sends the initiator probe `0xFF` via `TickAction::
//! SendKeepalive` (+`note_keepalive_sent`), the responder answers with an echo `0xFE`
//! (`LinkDataOutcome::keepalive_reply` → `build_keepalive_reply_packet`).
//!
//! Reference: `RNS/Link.py::__watchdog_job` (lines ~750-810).
//!
//! States (mirror of RNS):
//! - `Active`: the link works, the exchange goes on.
//! - `Stale`: silence longer than `STALE_TIME`. An intermediate state; the next
//!   tick after `STALE_GRACE` → teardown.
//! - `Closed`: the link is closed for good. It is removed from the registry on the next tick.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use min_packet::identify::{IdentifyProof, LINKIDENTIFY_CONTEXT, LINK_ID_LEN};
use min_packet::{encode_rtt, DataPacket, CONTEXT_KEEPALIVE, CONTEXT_LINKCLOSE, LRRTT_CONTEXT};
use min_transport::TransportAddr;
use zeroize::Zeroizing;

use super::route::LinkRoutes;

/// Default keepalive interval. Reference: `Link.py::KEEPALIVE_MAX = 360`.
pub const KEEPALIVE: Duration = Duration::from_secs(360);
/// The shortest keepalive interval. `Link.py::KEEPALIVE_MIN = 5`.
pub const KEEPALIVE_MIN: Duration = Duration::from_secs(5);
/// The RTT at which the keepalive reaches `KEEPALIVE`.
/// `Link.py::KEEPALIVE_MAX_RTT = 1.75`.
pub const KEEPALIVE_MAX_RTT: f64 = 1.75;
/// Payload of a keepalive request (initiator → responder).
/// Reference: `Link.py:849` `RNS.Packet(self, bytes([0xFF]), context=KEEPALIVE)`.
pub const KEEPALIVE_PROBE: u8 = 0xFF;
/// Payload of a keepalive response (responder → initiator, echo).
/// Reference: `Link.py:1151` `RNS.Packet(self, bytes([0xFE]), context=KEEPALIVE)`.
pub const KEEPALIVE_REPLY: u8 = 0xFE;
/// `Link.py::STALE_FACTOR = 2`.
pub const STALE_FACTOR: u32 = 2;
/// `STALE_TIME = STALE_FACTOR * KEEPALIVE` = 720 s.
pub const STALE_TIME: Duration = Duration::from_secs(KEEPALIVE.as_secs() * STALE_FACTOR as u64);
/// `Link.py::STALE_GRACE = 5`.
pub const STALE_GRACE: Duration = Duration::from_secs(5);
/// `Link.py::WATCHDOG_MAX_SLEEP = 5`.
pub const WATCHDOG_MAX_SLEEP: Duration = Duration::from_secs(5);

/// `LINK-COUNT-UNCAPPED`: how many UNSOLICITED (responder-role) Link sessions the node
/// holds at the same time.
///
/// **Why a cap is needed at all.** A session on this side is opened by the remote
/// peer with a single `LinkRequest` packet, and only the watchdog removes it, after
/// `STALE_TIME + STALE_GRACE` = 725 s of silence. So the steady-state size
/// of the map equals `LR rate × 725 s` and is limited by nothing: a node that is sent
/// LRs grows not only this map but also its companions in `node_loop`
/// (`resource_links`, `bundle_served`), created for EVERY established Link.
///
/// **Where the number comes from: a measurement, not taste.** 20 000 responder
/// sessions raised by the real `handle_incoming_link_request`, by RSS delta:
///
/// ```text
/// the registry itself (LinkSession, 240 B struct)          471 B/session
/// resource_links + bundle_served (368 B struct)            965 B/session
/// TOTAL                                                    1436 B/session
/// ```
///
/// (More than `size_of`: the table slot and the `HashMap` doubling on
/// growth are part of the cost; this is resident memory, so that is what we count.)
///
/// Hence the danger: a `LinkRequest` weighs 94 B on the wire and buys the
/// sender ~1.4 KB of someone else's memory for 725 s — an amplification of ~15× by bytes and
/// unbounded in time. Without a cap, 100 MB fills with ~70 000 sessions, that
/// is, a flow of ~96 LR/s (~9 KB/s of traffic) — a cost available to anyone.
///
/// 256 sessions are ~0.36 MB at the measured cost: a cap invisible even on a
/// phone, and yet 8× larger than the largest MEASURED legitimate group
/// (~32 members, `GROUP-WIRE-RESOURCE-CUT`) and 4× larger than the recipient cap of
/// `QUEUE-3`. Only responder sessions are counted: outgoing Links are opened by our
/// own code, and their number is already bounded by its own queues.
pub const MAX_RESPONDER_LINKS: usize = 256;

/// Liveness of a Link session, advanced by [`LinkRegistry::tick`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinkState {
    /// The Link works; any inbound packet returns a `Stale` session here.
    Active,
    /// Silent for longer than the stale time; torn down after `STALE_GRACE`
    /// more of silence.
    Stale,
    /// Closed for good; the next `tick` removes the session.
    Closed,
}

/// The role of our node in this Link session. Mirror of RNS `initiator: bool`.
/// **Initiator** actively sends the `KEEPALIVE` probe (`0xFF`); **Responder** does not
/// initiate, but answers each probe with an echo (`0xFE`) (RNS-2, mirror
/// `Link.py:1149-1153`). The STALE/teardown watchdog works on both sides
/// identically.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinkRole {
    /// We sent the LinkRequest; we send the keepalive probes.
    Initiator,
    /// We answered a peer's LinkRequest; we echo its probes.
    Responder,
}

impl LinkRole {
    /// `dir` byte of the AAD for a packet that WE send (WIRE-CRYPTO-2 S4
    /// anti-reflection). See `min_crypto::seal_link`.
    pub fn tx_dir(self) -> u8 {
        match self {
            LinkRole::Initiator => min_crypto::LINK_DIR_INITIATOR,
            LinkRole::Responder => min_crypto::LINK_DIR_RESPONDER,
        }
    }

    /// The expected `dir` byte of an INCOMING packet (= the peer's role, opposite to ours).
    /// Our own packet reflected back carries our `tx_dir` → it will not match this.
    pub fn rx_dir(self) -> u8 {
        match self {
            LinkRole::Initiator => min_crypto::LINK_DIR_RESPONDER,
            LinkRole::Responder => min_crypto::LINK_DIR_INITIATOR,
        }
    }
}

/// Purpose of the Link session (Step 4.5). The responder tags it on LR receipt by
/// which of our destinations the LinkRequest is addressed to; the dispatch of
/// link data routes the `CONTEXT_NONE` payload: `Delivery` → decrypt
/// + emit LxmfReceived; `Propagation` → parse the `0xC0` batch + ingest into the queue.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub enum LinkTargetKind {
    /// A Link to our LXMF delivery destination: payload is decrypted and
    /// emitted as a received message.
    #[default]
    Delivery,
    /// A Link to our `lxmf.propagation` destination: payload is a `0xC0`
    /// batch ingested into the propagation queue.
    Propagation,
    /// `CHANNEL-S1`: a Link to a hosted `min.channel` address, or
    /// one we opened to fetch its card. Carries the address, since the
    /// channel key, not the node identity, answers for it.
    Channel {
        /// The channel address the Link is bound to.
        dest: [u8; min_identity::ADDRESS_LEN],
    },
    /// TASK-657: a Link to the temporary address of this node's visible
    /// window, answered with the window's key. Its upgrade is refused
    /// until the request it will carry is built: the node's own identity
    /// must not sign on it.
    Visible {
        /// The temporary address.
        dest: [u8; min_identity::ADDRESS_LEN],
    },
}

/// `LINK-PQ-UPGRADE` §3.6: the stage of an upgrade in flight. The I stages
/// and the R stages are disjoint; the role of the session tells which side
/// it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpgradeStage {
    /// I: `ANNOUNCE` sent, waiting for its `ANNOUNCE_ACK`.
    AwaitAck,
    /// R: `ANNOUNCE` admitted, waiting for M1.
    AwaitInit,
    /// I: M1 sent, waiting for M2.
    AwaitResp,
    /// R: M2 sent, waiting for M3.
    AwaitFin,
    /// I: M3 sent, waiting for M4 under the pending `base'`.
    AwaitDone,
}

/// `LINK-PQ-UPGRADE` §3.6 `LinkSecurity`. `Failed` of the design is not a
/// value here: a failed upgrade closes the Link in the same step, so no
/// session is left to carry it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum LinkSecurity {
    /// The classical handshake only; an upgrade may still start.
    #[default]
    Classical,
    /// In quarantine (§3.6 I2).
    Upgrading(UpgradeStage),
    /// The key is `base'`; the peer is proved by both signatures (I4).
    /// Boxed: the identity is ~2 KB, and every session carries this enum.
    Upgraded(Box<min_ratchet::link_upgrade::VerifiedPeer>),
}

/// A row of [`LinkRegistry::pair_links_unscheduled`]: the Link, the period of
/// its address, the contact this node dialled.
pub type UnscheduledPairLink = (
    [u8; LINK_ID_LEN],
    u64,
    Option<[u8; min_identity::ADDRESS_LEN]>,
);

/// The contact pair a Link serves: it was opened on one of the pair's
/// rendezvous addresses (TASK-599). Its upgrade seals the responder's
/// signature under `secret`, so that only the pair's other half reads it.
#[derive(Clone)]
pub struct PairLink {
    /// The contact at the other end, by its identity address. `None` on
    /// the address of an own card nobody has used yet (TASK-595): whoever
    /// the Link's upgrade proves becomes that contact.
    pub peer: Option<[u8; min_identity::ADDRESS_LEN]>,
    /// The pair's rendezvous secret the address was derived from.
    pub secret: Zeroizing<[u8; min_ratchet::link_upgrade::PAIR_SECRET_LEN]>,
    /// TASK-849: the rendezvous period of the address; the Link closes
    /// before it ends.
    pub period: u64,
}

impl std::fmt::Debug for PairLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairLink")
            .field("peer", &self.peer.map(hex::encode))
            .field("period", &self.period)
            .finish_non_exhaustive()
    }
}

/// The upgrade's part of a [`LinkSession`] (§3.6: the state lives in the
/// session). The heavy per-stage crypto state lives in the node's upgrade
/// engine, keyed by `link_id`.
#[derive(Clone, Debug, Default)]
pub struct LinkPq {
    /// Where the upgrade stands: classical, in quarantine, or upgraded.
    pub security: LinkSecurity,
    /// `TB` of the classical handshake (§3.3). `None` where the session was
    /// not built by it (pre-auth PQ Link, tests).
    pub tb: Option<min_ratchet::link_upgrade::Tb>,
    /// Payload arrived on this Link — any context but keepalive, `LRRTT`,
    /// `LINKCLOSE` and `0x13`, a `LINKIDENTIFY` included (§3.2 item 2). An
    /// `ANNOUNCE` is not admitted after it.
    pub carried_payload: bool,
    /// Rule E (§5.4): the core bound by a classical `LINKIDENTIFY` equals the
    /// core of a configured peer. Evaluated when it is bound; while it holds,
    /// `allow_unstamped` does not apply to uploads on this Link.
    pub classic_peer_core: bool,
    /// R, §16.6 D6: the peer a restore marker on this Link's request named.
    /// The session is resumed on `Upgraded` only if the upgrade proved this
    /// address; it goes with the Link, so a failed upgrade leaves nothing.
    pub restore_peer: Option<[u8; min_identity::ADDRESS_LEN]>,
    /// The contact pair whose rendezvous address this Link was opened on;
    /// `None` on a Link to a permanent address.
    pub pair: Option<PairLink>,
}

/// One established Link: its key, role, purpose and liveness timers.
#[derive(Clone)]
pub struct LinkSession {
    /// The Link id, the registry key.
    pub link_id: [u8; 16],
    /// SEC-4: the session key is zeroed when the session is dropped (HashMap evict in `tick`/
    /// `close`, or the registry drop). Dereferenced to `&[u8; 64]` / `[u8; 64]` via
    /// `*session.derived_key` for transient use (Link AEAD sealing, teardown
    /// packet).
    pub derived_key: Zeroizing<[u8; 64]>,
    /// Which side of the handshake we were on.
    pub role: LinkRole,
    /// Purpose of the session (delivery vs propagation). Default `Delivery`.
    pub target_kind: LinkTargetKind,
    /// Liveness, advanced by [`LinkRegistry::tick`].
    pub state: LinkState,
    /// When the state became `Active`.
    pub activated_at: Instant,
    /// The last incoming packet (of any type, incl. keepalive).
    pub last_inbound: Instant,
    /// The last keepalive sent by us (initiator only).
    pub last_keepalive_sent: Option<Instant>,
    /// TASK-233: since when we wait for the peer to answer something we
    /// sent on this Link; cleared by any inbound packet.
    pub awaiting_reply_since: Option<Instant>,
    /// G7 LINK_IDENTIFY: pubkey64 = X25519_pub(32) ‖ Ed25519_pub(32)
    /// of the initiator, after successful verification of the incoming IDENTIFY packet
    /// (`handle_incoming_link_data` arm `LINKIDENTIFY_CONTEXT`).
    /// `None` until the initiator has identified (this is an optional RNS feature;
    /// the Link works without identify too). Mirror python-rns `Link.set_remote_
    /// identity()` (`Link.py:1020-1024`).
    pub verified_identity: Option<[u8; 64]>,
    /// RNS-C2-S3b: the measured round-trip time of the link, in seconds.
    /// The initiator measures the handshake RTT (`now - LR_sent`) and sends it to the peer
    /// in an LRRTT packet (`Link.py:440`); the responder fills it from the incoming LRRTT.
    /// `None` until measured. Consumed by Resource retransmission
    /// (`PART_TIMEOUT_FACTOR * rtt` instead of the `ASSUMED_RTT` constant).
    pub rtt: Option<f64>,
    /// SIM-FIND-4: the wire bytes of the LinkProof we sent as responder.
    /// A duplicate LR with the same link_id (flood in a loop topology) does NOT re-key
    /// the session: instead we re-send the byte-identical LP (idempotence;
    /// it also heals a lost LP). `None` for initiator sessions. LP = public
    /// wire data, zeroize is not required.
    pub responder_lp_wire: Option<Vec<u8>>,
    /// `LINK-CAP-PER-SOURCE`: the transport address from which the LR arrived,
    /// that spawned this responder session. `None` for initiator sessions (the Link
    /// was raised by us: it is not evicted by someone else's will via `responder_victim` and so
    /// it never will, `role` filters earlier) and where the source does not matter.
    /// The only consumer is [`LinkRegistry::responder_victim`]: it does not
    /// let one source evict OTHER sessions while it still has something of its own to evict
    /// in the same tier (Unproven/Proven).
    pub source: Option<TransportAddr>,
    /// `LINK-PQ-UPGRADE`: where this Link stands in the PQ upgrade.
    pub pq: LinkPq,
    /// TASK-354: the MTU the Link was negotiated at: the responder's signed
    /// answer in the `LinkProof`, never under `min_packet::RNS_MTU`. The
    /// Resource part of this Link is `min_packet::mtu::link_mdu_for(mtu)`.
    pub mtu: u32,
    /// TASK-709: the `hops` of the packet that established this Link as it
    /// reached us: the LinkRequest on the responder's side, the LinkProof
    /// on the initiator's. A fact about this Link when it was made, not
    /// about the peer's path now. `None` where no such packet was read (a
    /// pre-auth PQ Link, tests).
    pub established_hops: Option<u8>,
}

/// TASK-302: everything but the key, as [`TickAction`] does.
impl std::fmt::Debug for LinkSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkSession")
            .field("link_id", &hex::encode(self.link_id))
            .field("role", &self.role)
            .field("target_kind", &self.target_kind)
            .field("state", &self.state)
            .field("activated_at", &self.activated_at)
            .field("last_inbound", &self.last_inbound)
            .field("last_keepalive_sent", &self.last_keepalive_sent)
            .field("awaiting_reply_since", &self.awaiting_reply_since)
            .field(
                "verified_identity",
                &self.verified_identity.map(hex::encode),
            )
            .field("rtt", &self.rtt)
            .field(
                "responder_lp_wire",
                &self.responder_lp_wire.as_ref().map(Vec::len),
            )
            .field("source", &self.source)
            .field("pq", &self.pq)
            .field("mtu", &self.mtu)
            .field("established_hops", &self.established_hops)
            .finish_non_exhaustive()
    }
}

impl LinkSession {
    /// TASK-233, `Link.py::__update_keepalive`: the probe interval of a Link
    /// awaiting a reply, `rtt × KEEPALIVE / KEEPALIVE_MAX_RTT` within
    /// `KEEPALIVE_MIN`..`KEEPALIVE`. An RTT that is not a number (a
    /// responder takes it from the peer's `LRRTT`) keeps `KEEPALIVE`.
    pub fn waiting_keepalive(&self) -> Duration {
        match self.rtt {
            Some(rtt) if rtt.is_finite() => Duration::from_secs_f64(
                (rtt * KEEPALIVE.as_secs_f64() / KEEPALIVE_MAX_RTT)
                    .clamp(KEEPALIVE_MIN.as_secs_f64(), KEEPALIVE.as_secs_f64()),
            ),
            _ => KEEPALIVE,
        }
    }
}

/// Actions the caller must perform after `tick`.
#[derive(Clone, PartialEq, Eq)]
pub enum TickAction {
    /// Send a KEEPALIVE packet (DataPacket context=0xFA, payload=`encrypt([0xFF])`).
    SendKeepalive {
        /// The Link to probe.
        link_id: [u8; 16],
    },
    /// Send a LINKCLOSE packet (DataPacket context=0xFC, payload=encrypt(link_id)).
    /// The session is removed from the registry — the caller must SEND the packet before live_links
    /// mapping drops it. `dir` = `tx_dir` of our role (S4 anti-reflection): we snapshot it
    /// here, since the session has already been evicted from the registry by the time of send.
    SendTeardown {
        /// The Link being closed.
        link_id: [u8; 16],
        /// The Link key to seal the LINKCLOSE with, copied from the evicted session.
        derived_key: Zeroizing<[u8; 64]>,
        /// AAD `dir` byte of our role, see [`LinkRole::tx_dir`].
        dir: u8,
    },
}

/// By hand, so that the teardown's Link key stays out of logs.
impl std::fmt::Debug for TickAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SendKeepalive { link_id } => f
                .debug_struct("SendKeepalive")
                .field("link_id", &hex::encode(link_id))
                .finish(),
            Self::SendTeardown { link_id, dir, .. } => f
                .debug_struct("SendTeardown")
                .field("link_id", &hex::encode(link_id))
                .field("dir", dir)
                .finish_non_exhaustive(),
        }
    }
}

/// `RESPONDER-EVICTION-PROOF-IS-ONE-PACKET`: the rank of an eviction candidate.
/// The smaller goes first; the order of variants is part of the contract, so `Ord`
/// is derived, not written by hand.
///
/// WE set both rank quantities: `activated_at` is written by our clock on insertion
/// of the session. `last_inbound` is deliberately NOT part of the rank — it is the peer's
/// behaviour, and
/// for a responder session it is chosen by whoever opened it. The analysis is in the doc
/// [`LinkRegistry::responder_victim`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum VictimRank {
    ///     Nothing arrived on the session after establishment. It goes first; among those
    ///     — the oldest.
    Unproven(Instant),
    ///     Something arrived on the session. It goes last; among those the most
    ///     recently established (`Reverse` = "the fresh before the old").
    Proven(Reverse<Instant>),
}

impl VictimRank {
    fn of(session: &LinkSession) -> Self {
        if session.last_inbound == session.activated_at {
            VictimRank::Unproven(session.activated_at)
        } else {
            VictimRank::Proven(Reverse(session.activated_at))
        }
    }
}

/// TASK-692: how long a Link's peer must be heard over a narrower hop, with
/// no wide hop left, before the path counts as moved.
///
/// The watch starts only when the neighbour the peer was last heard through
/// over a wide hop has left (the transport reported it gone), or the Link
/// never heard its peer over a wide hop; so a copy over a side path while
/// the wire still stands never starts it, whatever its timing, and a packet
/// over a wide hop ends it. The window lets a wire that flaps and comes
/// back keep its Link; a path that really moved costs this long of
/// oversized parts on the narrow hop, about 175 KB of BLE air.
pub const NARROW_CONFIRM: Duration = Duration::from_secs(2);

/// TASK-692: the first pause before a peer's Link is raised again for a
/// narrowed path a second time. A path that flaps between a wire and BLE
/// would otherwise cost a PQ handshake on the narrow hop at every flap; a
/// Link kept on the narrow hop meanwhile is only slower, not lost.
pub const NARROW_BACKOFF_MIN: Duration = Duration::from_secs(60);

/// TASK-692: the longest such pause; a peer quiet this long past its pause
/// starts again from [`NARROW_BACKOFF_MIN`].
pub const NARROW_BACKOFF_MAX: Duration = Duration::from_secs(15 * 60);

/// TASK-692: how many departed neighbours [`LinkRegistry`] remembers; the
/// oldest goes first (a BLE label never comes back).
const DEPARTED_KEPT: usize = 64;

/// TASK-692: when a peer's Link may next be raised again for a narrowed
/// path, and the step that set it.
#[derive(Debug, Clone, Copy)]
struct NarrowBackoff {
    next: Instant,
    step: Duration,
}

/// All live Link sessions of the node, keyed by `link_id`.
#[derive(Default)]
pub struct LinkRegistry {
    /// Key — `link_id` (not the address): 16 bytes.
    sessions: HashMap<[u8; LINK_ID_LEN], LinkSession>,
    /// TASK-345: the source of the inbound packet being handled, between
    /// [`Self::begin_inbound`] and [`Self::end_inbound`].
    inbound_from: Option<TransportAddr>,
    /// TASK-692: the Link MTU of the hop the inbound packet being handled
    /// came by, beside [`Self::inbound_from`].
    inbound_hop_mtu: Option<u32>,
    /// TASK-692: per Link, the neighbour its peer was last heard through
    /// over a hop as wide as the Link's MTU, while that neighbour is
    /// connected ([`Self::forget_peer`] drops it).
    wide_hop: HashMap<[u8; LINK_ID_LEN], TransportAddr>,
    /// TASK-692: neighbours the transport reported gone and not back since,
    /// newest last, at most [`DEPARTED_KEPT`]. A packet still in flight
    /// from one is no word from a live wide hop.
    departed: Vec<TransportAddr>,
    /// TASK-709: per departed neighbour, the Links bound to it when it left,
    /// until it is back ([`Self::take_stranded`]); at most [`DEPARTED_KEPT`]
    /// neighbours, the oldest goes first.
    stranded: Vec<(TransportAddr, Vec<[u8; LINK_ID_LEN]>)>,
    /// TASK-692: Links of ours heard over a narrower hop with no wide one
    /// left, by when the first such packet came ([`Self::note_inbound`]).
    narrow_since: HashMap<[u8; LINK_ID_LEN], Instant>,
    /// TASK-692: Links of ours confirmed narrowed, until the node takes them
    /// ([`Self::take_narrowed`]).
    narrowed: Vec<[u8; LINK_ID_LEN]>,
    /// TASK-914: Links whose peer answered a probe from another address,
    /// until the node takes them ([`Self::take_moved`]).
    moved: Vec<[u8; LINK_ID_LEN]>,
    /// TASK-692: per peer, when its Link may next be raised again for a
    /// narrowed path, and the step that set it.
    narrow_backoff: HashMap<[u8; min_identity::ADDRESS_LEN], NarrowBackoff>,
    /// TASK-345: where each session's traffic goes; read by the node's
    /// transport, kept in step with the sessions here.
    routes: LinkRoutes,
    /// TASK-600: Links on a pair's rendezvous address, with the end of the
    /// period they were raised in. A Link kept past it would tie the pair's
    /// periods together by its id; [`Self::period_ended`] names them.
    period_ends: HashMap<[u8; LINK_ID_LEN], Instant>,
    /// TASK-22: the Channel each side opened on a live session. Removed
    /// wherever a session is, so a Channel cannot outlive its Link.
    pub(super) channels: HashMap<[u8; LINK_ID_LEN], super::channel::LinkChannel>,
}

impl LinkRegistry {
    /// Empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a new session (after a successful LR/LP handshake).
    ///
    /// `LINK-COUNT-UNCAPPED`: if the new session is in the **responder** role and
    /// unsolicited sessions are already at [`MAX_RESPONDER_LINKS`], one is evicted, and
    /// is returned here. The caller MUST remove its companions (`resource_links`,
    /// `bundle_served`, `sync_links`, the ratchet binding) — otherwise the cap on the registry
    /// achieves nothing: the `node_loop` maps will keep growing.
    ///
    /// A `Some` return is possible ONLY on a responder insertion: outgoing Links
    /// are opened by our own code, and evicting them on the strength of a foreign LR would mean
    /// handing our sessions to whoever sends the loudest.
    ///
    /// `#[must_use]` is not for beauty: a swallowed return = a leak of companions
    /// that nothing will pick up any more. Let the compiler enumerate the new call sites
    /// rather than review — exactly how the PQ-preauth door was missed.
    #[must_use = "the caller must clear the evicted session (forget_link_satellites)"]
    pub fn insert(&mut self, session: LinkSession) -> Option<LinkSession> {
        let evicted = self
            .responder_victim(&session)
            .and_then(|victim| self.sessions.remove(&victim));
        if let Some(gone) = &evicted {
            self.routes.forget(&gone.link_id);
            self.channels.remove(&gone.link_id);
        }
        // TASK-22: a session raised again under the same id is a new
        // handshake; the peer's Channel starts from sequence 0 too.
        self.channels.remove(&session.link_id);
        if let Some(from) = self.inbound_from {
            self.routes.bind(session.link_id, from);
            if self.inbound_hop_mtu.is_some_and(|hop| hop >= session.mtu) {
                self.wide_hop.insert(session.link_id, from);
            }
        }
        self.sessions.insert(session.link_id, session);
        evicted
    }

    /// TASK-345: the route table the node's transport reads.
    pub fn routes(&self) -> LinkRoutes {
        self.routes.clone()
    }

    /// TASK-345: the node loop hands over one inbound packet from `from`.
    /// Until [`Self::end_inbound`], a session the packet establishes
    /// ([`Self::insert`]) or confirms ([`Self::note_inbound`], called only
    /// once the packet opened under the Link key) is bound there at once, so
    /// what the handler sends in answer already goes there. The route
    /// follows the path the peer's packets take.
    ///
    /// TASK-692: `hop_mtu` is the Link MTU of the hop `from` names
    /// (`Transport::link_mtu_to`); see [`Self::note_inbound`] for what a
    /// Link of ours with a larger MTU makes of it.
    pub fn begin_inbound(&mut self, from: TransportAddr, hop_mtu: u32) {
        let departed = self
            .departed
            .iter()
            .any(|gone| super::route::same_peer(&from, gone));
        self.inbound_from = Some(from);
        // A straggler from a neighbour that left carries no more.
        self.inbound_hop_mtu = Some(if departed { 0 } else { hop_mtu });
    }

    /// TASK-692: `peer` is connected (again): packets from it count by its
    /// hop's MTU once more.
    pub fn note_peer_connected(&mut self, peer: &TransportAddr) {
        self.departed
            .retain(|gone| !super::route::same_peer(peer, gone));
    }

    /// TASK-345: the inbound packet is handled; see [`Self::begin_inbound`].
    pub fn end_inbound(&mut self) {
        self.inbound_from = None;
        self.inbound_hop_mtu = None;
    }

    /// TASK-692: the Links of ours whose path moved onto a hop narrower than
    /// the MTU they settled at, to be raised again now.
    ///
    /// The MTU is settled on the path the LinkRequest took and both ends
    /// slice Resources by it, so a Link whose route moved onto a narrower
    /// hop (the wire's neighbour left, the peer is heard over BLE) keeps
    /// putting parts too long for that hop on it until it is raised again.
    /// When a path counts as moved: [`NARROW_CONFIRM`].
    ///
    /// Only a Link whose upgrade proved its peer is named, and per peer no
    /// sooner than its backoff allows: the first time at once, then after
    /// [`NARROW_BACKOFF_MIN`], doubling to [`NARROW_BACKOFF_MAX`] while the
    /// peer keeps narrowing within a step of the last time. A Link held
    /// back stays confirmed and is named at a packet after the backoff.
    pub fn take_narrowed(&mut self, now: Instant) -> Vec<[u8; LINK_ID_LEN]> {
        let sessions = &self.sessions;
        self.narrow_since
            .retain(|link_id, _| sessions.contains_key(link_id));
        self.wide_hop
            .retain(|link_id, _| sessions.contains_key(link_id));
        self.narrow_backoff
            .retain(|_, b| now.saturating_duration_since(b.next) <= NARROW_BACKOFF_MAX);
        let mut raise = Vec::new();
        for link_id in std::mem::take(&mut self.narrowed) {
            let Some(peer) = self.verified_peer(&link_id).map(|p| p.address) else {
                continue;
            };
            let step = match self.narrow_backoff.get(&peer) {
                Some(b) if now < b.next => continue,
                Some(b) if now.saturating_duration_since(b.next) < b.step => {
                    (b.step * 2).min(NARROW_BACKOFF_MAX)
                }
                _ => NARROW_BACKOFF_MIN,
            };
            self.narrow_backoff.insert(
                peer,
                NarrowBackoff {
                    next: now + step,
                    step,
                },
            );
            self.narrow_since.remove(&link_id);
            raise.push(link_id);
        }
        raise
    }

    /// TASK-709: `peer` is back; the Links still live here that were bound
    /// to it when it left ([`Self::forget_peer`]). Each is named once.
    /// None for BLE: a label names one connection and never comes back, so
    /// one met again (the simulator names nodes, not connections) says
    /// nothing of the Links under it (TASK-894).
    pub fn take_stranded(&mut self, peer: &TransportAddr) -> Vec<[u8; LINK_ID_LEN]> {
        if matches!(peer, TransportAddr::Ble(_)) {
            return Vec::new();
        }
        let Some(at) = self
            .stranded
            .iter()
            .position(|(gone, _)| super::route::same_peer(gone, peer))
        else {
            return Vec::new();
        };
        let (_, mut links) = self.stranded.remove(at);
        links.retain(|link_id| self.sessions.contains_key(link_id));
        links
    }

    /// TASK-914: the Links whose peer answered from another address than the
    /// one their packets went to before the probe; told once.
    pub fn take_moved(&mut self) -> Vec<[u8; LINK_ID_LEN]> {
        std::mem::take(&mut self.moved)
    }

    /// TASK-643: the neighbour `link_id` was bound to left and nothing has
    /// come over the Link since: no packet bound it again
    /// ([`Self::note_inbound`]) and the neighbour is not back
    /// ([`Self::take_stranded`]). What goes on it goes to every neighbour,
    /// and one that never relayed it drops it.
    pub fn lost_its_neighbour(&self, link_id: &[u8; LINK_ID_LEN]) -> bool {
        self.sessions.contains_key(link_id)
            && self.routes.get(link_id).is_none()
            && self
                .stranded
                .iter()
                .any(|(_, links)| links.contains(link_id))
    }

    /// TASK-345: `peer` is gone; the sessions bound to it go to every
    /// neighbour until a packet binds them again.
    pub fn forget_peer(&mut self, peer: &TransportAddr) {
        // TASK-709: what ran through it, for when it is back.
        let bound = self.routes.bound_to(peer);
        self.stranded
            .retain(|(gone, _)| !super::route::same_peer(gone, peer));
        if !bound.is_empty() {
            if self.stranded.len() >= DEPARTED_KEPT {
                self.stranded.remove(0);
            }
            self.stranded.push((*peer, bound));
        }
        self.routes.forget_peer(peer);
        // TASK-692: the wide hop through it is gone too.
        self.wide_hop
            .retain(|_, hop| !super::route::same_peer(hop, peer));
        self.note_peer_connected(peer);
        if self.departed.len() >= DEPARTED_KEPT {
            self.departed.remove(0);
        }
        self.departed.push(*peer);
    }

    /// `LINK-COUNT-UNCAPPED`: whom to evict for `incoming` if unsolicited
    /// sessions are already at [`MAX_RESPONDER_LINKS`]. `None` — there is room, or the insertion
    /// does not increase their count at all.
    ///
    /// **We evict, we do not refuse.** A refusal of a `LinkRequest` on overflow
    /// would make a flood a way to SQUEEZE OUT others' sessions: by taking all slots, the attacker
    /// would close the node to everyone else for the same 725 s. Eviction keeps
    /// the node reachable at all times, and the cost of a mistake is bounded: the evicted
    /// peer learns of its Link's death from its own watchdog and brings it up again.
    ///
    /// **The victim is first the UNCONFIRMED one; among them, the oldest.**
    ///
    /// The first revision simply took `min last_inbound` ("the most silent"), and
    /// the premise under it was FALSE — review, not measurement, removed it, so it is
    /// recorded here in full. The reasoning was: a live Link refreshes
    /// `last_inbound` at least as often as `KEEPALIVE` (360 s), while an abandoned session only
    /// ages. But during a flood everything is the other way round: the attacker's sessions
    /// are created right now and are therefore the FRESHEST in the table, while a legitimate
    /// session between keepalives stays silent for up to 360 s. At 96 LR/s (the cost computed at
    /// session between keepalives stays silent for up to 360 s. At 96 LR/s (the cost computed at
    /// [`MAX_RESPONDER_LINKS`]) the whole age of the flood sessions fits into ~2.7 s,
    /// so by "the most silent" the first to go would be exactly the LEGITIMATE peers.
    /// Eviction would then protect availability no better than a refusal.
    ///
    /// The discriminator of the first tier: **did anything arrive on the session
    /// after establishment** (`last_inbound != activated_at`). A legitimate Link
    /// is raised so that it can be used, and the first incoming packet on it —
    /// the initiator's LRRTT right after the handshake (`RNS-C2-S3b`, `Link.py:440`) —
    /// moves the session to "confirmed" within one RTT.
    ///
    /// **`RESPONDER-EVICTION-PROOF-IS-ONE-PACKET`: the second revision stood on a
    /// second unverified premise, and a measurement removed it.** The premise was
    /// "a flood session sends NOTHING and remains unconfirmed
    /// forever". It is false: the attacker holds the key of each of its own responder sessions
    /// itself (it ran the handshake), so a single keepalive probe or
    /// LRRTT per session marks it confirmed — and **the entry into the tier is chosen
    /// by him, not by us**. The second tier ranked the confirmed ones by silence, while
    /// the flood sessions are the freshest in the table ⇒ the victim again became
    /// the legitimate peer, silent between keepalives for up to 360 s. One extra
    /// packet per session brought back exactly the defect against which the
    /// first revision was written.
    ///
    /// Therefore the second tier no longer looks at `last_inbound` at all:
    /// the peer's behaviour is the quantity the attacker forges for free.
    /// It looks at `activated_at`, which WE set with our own clock at the moment
    /// of insertion, and it cannot be forged by anything but time. Result:
    ///
    /// 1. if there are unconfirmed ones, the oldest of them leaves (it had the most
    ///    time to show itself, and it did not use it);
    /// 2. if all are confirmed, the **most recently established** one leaves.
    ///
    /// Under a flood both branches force the attacker to evict its OWN
    /// sessions: they are both the youngest and (if it is silent) the freshest
    /// unconfirmed ones. An established session survives a storm of any length
    /// regardless of whether traffic is flowing on it right now.
    ///
    /// **The cost is named, not glossed over.** The price of the second tier is "first in,
    /// first out": while the table is full, a new legitimate peer takes
    /// a slot but also leaves it first, and a dead-but-confirmed session
    /// is now removed not by eviction but by the watchdog (`STALE_TIME + STALE_GRACE`
    /// = 725 s). This is a deliberate trade: an established state (ratchet,
    /// Resource, queue) is worth more than a new handshake, which the peer will repeat
    /// on its own. The legitimate cap of 256 unsolicited sessions is an order of magnitude above
    /// the measured one (~32 members, `GROUP-WIRE-RESOURCE-CUT`), so in
    /// benign operation the second tier is not reachable at all.
    ///
    /// **We evict, we do not refuse** (see above) — thereby the node stays
    /// reachable, and is not locked out for 725 s by the first one to take all slots.
    ///
    /// A tie is broken by `link_id`, NOT by the `HashMap` iteration order: the iteration
    /// is non-deterministic (`SIM-FIND-2` — the node's OsRng changes it between runs),
    /// and eviction by it would not be reproducible.
    /// `LINK-CAP-PER-SOURCE`: within a tier (Unproven/Proven — which of them
    /// is evicted is decided by the same rule as before), the victim
    /// is preferably taken from THE SAME source as `incoming`, not
    /// the globally worst one in the tier. The source recognises itself first:
    /// under a flood from one address the attacker evicts its OWN older
    /// sessions, while a foreign (legitimate, other-address) source does not touch this tier
    /// as long as the attacker has something of its own to evict in it. Exactly the
    /// same principle by which the second tier is already protected from "the attacker evicts
    /// the legitimate one" — here it is applied per source, not only per rank.
    /// The global rule is the fallback exactly for the first session of a new
    /// source, when it has nothing of its own to evict yet.
    fn responder_victim(&self, incoming: &LinkSession) -> Option<[u8; LINK_ID_LEN]> {
        // Re-insertion of an already known link_id (an idempotent duplicate LR) does not
        // grow the session count — there is nothing to evict.
        if incoming.role != LinkRole::Responder || self.sessions.contains_key(&incoming.link_id) {
            return None;
        }
        // One pass: both the unsolicited count and the victim search (global AND
        // "own source"). A separate cached counter would have to be
        // synchronised also in `tick` and `close` — one more source of
        // drift, while `n` here is bounded by the cap itself.
        let mut live = 0usize;
        let mut victim: Option<([u8; LINK_ID_LEN], VictimRank)> = None;
        let mut own_source_victim: Option<([u8; LINK_ID_LEN], VictimRank)> = None;
        for (link_id, s) in self.sessions.iter() {
            if s.role != LinkRole::Responder {
                continue;
            }
            live += 1;
            let rank = VictimRank::of(s);
            let better = victim.is_none_or(|(vid, vrank)| (rank, *link_id) < (vrank, vid));
            if better {
                victim = Some((*link_id, rank));
            }
            if s.source == incoming.source {
                let own_better =
                    own_source_victim.is_none_or(|(vid, vrank)| (rank, *link_id) < (vrank, vid));
                if own_better {
                    own_source_victim = Some((*link_id, rank));
                }
            }
        }
        if live < MAX_RESPONDER_LINKS {
            return None;
        }
        // "Own source" beats the global victim only if it was found in
        // THE SAME tier — otherwise one would have to evict Proven for the sake of Unproven-
        // flood (or vice versa), which breaks the already accepted tier order.
        match (victim, own_source_victim) {
            (Some((_, vrank)), Some((oid, orank)))
                if std::mem::discriminant(&orank) == std::mem::discriminant(&vrank) =>
            {
                Some(oid)
            }
            _ => victim.map(|(link_id, _)| link_id),
        }
    }

    /// `LINK-COUNT-UNCAPPED`: how many unsolicited (responder) sessions there are now.
    /// Separate from [`Self::len`]: only they are subject to the cap.
    pub fn responder_len(&self) -> usize {
        self.sessions
            .values()
            .filter(|s| s.role == LinkRole::Responder)
            .count()
    }

    /// The session of `link_id`, if registered.
    pub fn get(&self, link_id: &[u8; 16]) -> Option<&LinkSession> {
        self.sessions.get(link_id)
    }

    /// Get the session key for decrypting an incoming packet.
    pub fn derived_key(&self, link_id: &[u8; 16]) -> Option<Zeroizing<[u8; 64]>> {
        self.sessions.get(link_id).map(|s| s.derived_key.clone())
    }

    /// G7: set the verified identity (pubkey64) after a successful verify of the
    /// LINK_IDENTIFY proof. Idempotent: a repeated identify with the same
    /// pubkey64 = no-op; with a different one = overwrite (the caller must decide whether
    /// to log the change).
    ///
    /// Returns whether the core was bound (`LINK-PQ-UPGRADE` §5.4): `false`
    /// for an unknown Link and for a Link in `Upgrading` or `Upgraded` — a
    /// classical core never overwrites a PQ-proved one, and the quarantine
    /// does not let one in mid-upgrade. `LinkIdentified` is emitted from this
    /// result, so the event means "the core is bound".
    pub fn note_identified(&mut self, link_id: &[u8; 16], pubkey64: [u8; 64]) -> bool {
        let Some(s) = self.sessions.get_mut(link_id) else {
            return false;
        };
        if s.pq.security != LinkSecurity::Classical {
            return false;
        }
        s.verified_identity = Some(pubkey64);
        true
    }

    /// `LINK-PQ-UPGRADE` §3.6 I4: the peer an upgrade proved — `Some` only in
    /// `Upgraded`. Peer rights are read from here and nowhere else.
    pub fn verified_peer(
        &self,
        link_id: &[u8; 16],
    ) -> Option<&min_ratchet::link_upgrade::VerifiedPeer> {
        match &self.sessions.get(link_id)?.pq.security {
            LinkSecurity::Upgraded(peer) => Some(peer.as_ref()),
            _ => None,
        }
    }

    /// TASK-869: the peer proved on `link_id` has come back with a
    /// restore-Link of its own since it was last heard on this one. A peer
    /// raises one when it has lost the Links it had, as after a restart.
    pub fn is_superseded(&self, link_id: &[u8; 16]) -> bool {
        let (Some(peer), Some(kept)) = (self.verified_peer(link_id), self.get(link_id)) else {
            return false;
        };
        self.sessions.values().any(|s| {
            s.pq.restore_peer == Some(peer.address)
                && s.activated_at > kept.last_inbound
                && self
                    .verified_peer(&s.link_id)
                    .is_some_and(|p| p.address == peer.address)
        })
    }

    /// TASK-365: the hybrid identity a live Link's upgrade proved for
    /// `address`. A first contact can finish its upgrade before the sender's
    /// announce, and a stranger gets no `known_dest` row from M3; the proof
    /// then lives here, for as long as the Link does, and nowhere else.
    pub fn proved_identity(
        &self,
        address: &[u8; min_identity::ADDRESS_LEN],
    ) -> Option<&min_identity::PublicIdentity> {
        self.sessions.values().find_map(|s| match &s.pq.security {
            LinkSecurity::Upgraded(peer) if peer.address == *address => Some(&peer.identity),
            _ => None,
        })
    }

    /// `LINK-PQ-UPGRADE`: the upgrade state of a Link.
    pub fn security(&self, link_id: &[u8; 16]) -> Option<&LinkSecurity> {
        self.sessions.get(link_id).map(|s| &s.pq.security)
    }

    /// `LINK-PQ-UPGRADE` §3.6: the Link is in quarantine at `stage`. Refused on
    /// an upgraded Link (I1: one upgrade per Link); `false` also for an
    /// unknown one.
    pub fn set_upgrading(&mut self, link_id: &[u8; 16], stage: UpgradeStage) -> bool {
        let Some(s) = self.sessions.get_mut(link_id) else {
            return false;
        };
        if matches!(s.pq.security, LinkSecurity::Upgraded(_)) {
            return false;
        }
        s.pq.security = LinkSecurity::Upgrading(stage);
        true
    }

    /// `LINK-PQ-UPGRADE` §5.3 item 2, the registry's half of the switch: the
    /// key becomes `base'`, `verified_identity` the PQ-proved core (§5.4),
    /// and the state `Upgraded`. The old key is zeroized as its `Zeroizing`
    /// is dropped. `false` if the Link is gone or not upgrading.
    pub fn upgrade(
        &mut self,
        link_id: &[u8; 16],
        base: &[u8; 64],
        peer: min_ratchet::link_upgrade::VerifiedPeer,
    ) -> bool {
        let Some(s) = self.sessions.get_mut(link_id) else {
            return false;
        };
        if !matches!(s.pq.security, LinkSecurity::Upgrading(_)) {
            return false;
        }
        s.derived_key = Zeroizing::new(*base);
        s.verified_identity = Some(peer.identity.to_bytes());
        s.pq.classic_peer_core = false;
        s.pq.security = LinkSecurity::Upgraded(Box::new(peer));
        true
    }

    /// §16.6 D6: hold the restore of `peer` until this Link is upgraded.
    /// `false` for an unknown Link.
    pub fn defer_restore(
        &mut self,
        link_id: &[u8; 16],
        peer: [u8; min_identity::ADDRESS_LEN],
    ) -> bool {
        let Some(s) = self.sessions.get_mut(link_id) else {
            return false;
        };
        s.pq.restore_peer = Some(peer);
        true
    }

    /// TASK-599: this Link was opened on a rendezvous address of `pair`.
    /// `false` for an unknown Link.
    pub fn set_pair(&mut self, link_id: &[u8; 16], pair: PairLink) -> bool {
        let Some(s) = self.sessions.get_mut(link_id) else {
            return false;
        };
        s.pq.pair = Some(pair);
        true
    }

    /// `LINK-PQ-UPGRADE` §3.2 item 2: payload arrived on this Link.
    pub fn note_payload(&mut self, link_id: &[u8; 16]) {
        if let Some(s) = self.sessions.get_mut(link_id) {
            s.pq.carried_payload = true;
        }
    }

    /// Rule E (§5.4): the classically bound core of this Link is a configured
    /// peer's core.
    pub fn note_classic_peer_core(&mut self, link_id: &[u8; 16]) {
        if let Some(s) = self.sessions.get_mut(link_id) {
            s.pq.classic_peer_core = true;
        }
    }

    /// Rule E (§5.4): whether the stamp exception is withheld on this Link.
    /// Only a classical binding counts; an upgraded Link's core is PQ-proved.
    pub fn classic_peer_core(&self, link_id: &[u8; 16]) -> bool {
        self.sessions.get(link_id).is_some_and(|s| {
            s.pq.classic_peer_core && !matches!(s.pq.security, LinkSecurity::Upgraded(_))
        })
    }

    /// G7: fetch the verified pubkey64 of the initiator by link_id (`None` if it did not
    /// identify OR the link was not found).
    pub fn verified_identity(&self, link_id: &[u8; 16]) -> Option<[u8; 64]> {
        self.sessions.get(link_id).and_then(|s| s.verified_identity)
    }

    /// RNS-C2-S3b: record the measured RTT (s) for the link. Returns `true`
    /// if the session is found. Idempotent (the last value wins —
    /// LRRTT is sent once after establish, mirror `Link.py:440`).
    pub fn note_rtt(&mut self, link_id: &[u8; 16], rtt: f64) -> bool {
        if let Some(s) = self.sessions.get_mut(link_id) {
            s.rtt = Some(rtt);
            true
        } else {
            false
        }
    }

    /// RNS-C2-S3b: the measured RTT (s) of the link (`None` if not measured OR
    /// the link is not found). Consumed by Resource retransmission.
    pub fn rtt(&self, link_id: &[u8; 16]) -> Option<f64> {
        self.sessions.get(link_id).and_then(|s| s.rtt)
    }

    /// TASK-354: the negotiated MTU of the link; the Reticulum floor if the
    /// link is not found, so a Resource on it is sliced as before negotiation.
    pub fn mtu(&self, link_id: &[u8; 16]) -> u32 {
        self.sessions
            .get(link_id)
            .map_or(min_packet::RNS_MTU, |s| s.mtu)
    }

    /// Mark that we received a valid packet on this link (any context: data, keepalive).
    /// Updates `last_inbound`; returns a `Stale` session to `Active` (mirror
    /// `Link.py:983-984` — any inbound revives a STALE link). `Closed` does not
    /// revive it. Returns `true` if the session is found.
    pub fn note_inbound(&mut self, link_id: &[u8; 16], at: Instant) -> bool {
        if let Some(s) = self.sessions.get_mut(link_id) {
            if let Some(from) = self.inbound_from {
                if self.routes.bind(*link_id, from) && !self.moved.contains(link_id) {
                    self.moved.push(*link_id);
                }
            }
            if let (LinkRole::Initiator, Some(from)) = (s.role, self.inbound_from) {
                match self.inbound_hop_mtu {
                    Some(hop) if hop >= s.mtu => {
                        self.wide_hop.insert(*link_id, from);
                        self.narrow_since.remove(link_id);
                    }
                    // A copy over a side path while the wide hop stands.
                    Some(_) if self.wide_hop.contains_key(link_id) => {}
                    Some(_) => match self.narrow_since.get(link_id) {
                        None => {
                            self.narrow_since.insert(*link_id, at);
                        }
                        Some(since)
                            if at.saturating_duration_since(*since) >= NARROW_CONFIRM
                                && !self.narrowed.contains(link_id) =>
                        {
                            self.narrowed.push(*link_id);
                        }
                        _ => {}
                    },
                    None => {}
                }
            }
            s.last_inbound = at;
            s.awaiting_reply_since = None;
            if s.state == LinkState::Stale {
                s.state = LinkState::Active;
            }
            true
        } else {
            false
        }
    }

    /// TASK-233: we sent on this Link something the peer answers (a 1-1
    /// message waits for its delivery ACK). Until a packet comes back, an
    /// initiator probes on the scale of the Link's RTT, so a peer that
    /// restarted and forgot the Link is found out in seconds, not in 725 s.
    /// An idle Link keeps the long keepalive: probes on a Link that carries
    /// nothing cost the narrow channel more than they save (measured in the
    /// task file). The first send of a wait sets the mark; later ones keep it.
    pub fn note_awaiting_reply(&mut self, link_id: &[u8; 16], at: Instant) {
        if let Some(s) = self.sessions.get_mut(link_id) {
            s.awaiting_reply_since.get_or_insert(at);
        }
    }

    /// Whether nothing has come on this Link since the send that
    /// [`Self::note_awaiting_reply`] noted; a Link that is gone counts.
    pub fn is_unanswered(&self, link_id: &[u8; 16]) -> bool {
        self.sessions
            .get(link_id)
            .is_none_or(|s| s.awaiting_reply_since.is_some())
    }

    /// TASK-917: how long the peer has owed an answer on this Link, `None`
    /// when it owes none.
    pub fn unanswered_for(&self, link_id: &[u8; 16], now: Instant) -> Option<Duration> {
        self.sessions
            .get(link_id)?
            .awaiting_reply_since
            .map(|since| now.saturating_duration_since(since))
    }

    /// Mark that we sent a keepalive (call after a real send).
    pub fn note_keepalive_sent(&mut self, link_id: &[u8; 16], at: Instant) {
        if let Some(s) = self.sessions.get_mut(link_id) {
            s.last_keepalive_sent = Some(at);
        }
    }

    /// Force-close the link (an explicit teardown by the user / a LINKCLOSE received
    /// from the peer). Removes it from the registry and returns the session for the final send.
    pub fn close(&mut self, link_id: &[u8; 16]) -> Option<LinkSession> {
        self.routes.forget(link_id);
        self.period_ends.remove(link_id);
        self.channels.remove(link_id);
        self.sessions.remove(link_id)
    }

    /// TASK-600: the Link `link_id` was raised on a pair's rendezvous
    /// address; its period ends `at`.
    pub fn ends_with_period(&mut self, link_id: [u8; LINK_ID_LEN], at: Instant) {
        if self.sessions.contains_key(&link_id) {
            self.period_ends.insert(link_id, at);
        }
    }

    /// TASK-657: the Links whose target is `kind`.
    pub fn ids_of_kind(&self, kind: LinkTargetKind) -> Vec<[u8; LINK_ID_LEN]> {
        self.sessions
            .iter()
            .filter(|(_, s)| s.target_kind == kind)
            .map(|(id, _)| *id)
            .collect()
    }

    /// TASK-600: Links on a pair's rendezvous address with no period end
    /// noted yet, the period of each one's address (TASK-849), and, when this
    /// node dialled it, the contact whose address it is (TASK-871).
    pub fn pair_links_unscheduled(&self) -> Vec<UnscheduledPairLink> {
        self.sessions
            .iter()
            .filter(|(id, _)| !self.period_ends.contains_key(*id))
            .filter_map(|(id, s)| {
                let pair = s.pq.pair.as_ref()?;
                let dialled = pair.peer.filter(|_| s.role == LinkRole::Initiator);
                Some((*id, pair.period, dialled))
            })
            .collect()
    }

    /// TASK-600: the Links whose period ended by `now`. The caller closes
    /// each once nothing is under way on it. Forgets the ends of Links that
    /// are gone.
    pub fn period_ended(&mut self, now: Instant) -> Vec<[u8; LINK_ID_LEN]> {
        let sessions = &self.sessions;
        self.period_ends.retain(|id, _| sessions.contains_key(id));
        self.period_ends
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|(id, _)| *id)
            .collect()
    }

    /// One watchdog tick. Call every `WATCHDOG_MAX_SLEEP`.
    ///
    /// Logic:
    /// 1. **Active**, silence ≥ `STALE_TIME` → `Stale`.
    /// 2. **Active**, initiator + silence ≥ `KEEPALIVE` + no keepalive sent for a long time
    ///    → `SendKeepalive`.
    /// 3. **Stale**, silence ≥ `STALE_TIME + STALE_GRACE` → `SendTeardown` + remove.
    ///
    /// TASK-233: an initiator awaiting a reply uses
    /// [`LinkSession::waiting_keepalive`] for `KEEPALIVE` and twice it for
    /// `STALE_TIME`, and counts the quiet from the later of its last inbound
    /// packet and the send it waits on.
    pub fn tick(&mut self, now: Instant) -> Vec<TickAction> {
        let mut actions = Vec::new();
        let mut to_remove: Vec<[u8; LINK_ID_LEN]> = Vec::new();

        for (link_id, s) in self.sessions.iter_mut() {
            let waiting = s
                .awaiting_reply_since
                .filter(|_| s.role == LinkRole::Initiator);
            let (keepalive, quiet_from) = match waiting {
                Some(sent) => (s.waiting_keepalive(), sent.max(s.last_inbound)),
                None => (KEEPALIVE, s.last_inbound),
            };
            let stale_time = keepalive * STALE_FACTOR;
            let since_inbound = now.saturating_duration_since(quiet_from);

            match s.state {
                LinkState::Active => {
                    // Initiator: actively send keepalive when it has been quiet for a long time
                    // and we have not sent our own keepalive for a long time.
                    if s.role == LinkRole::Initiator && since_inbound >= keepalive {
                        let last_ka = s.last_keepalive_sent.unwrap_or(s.activated_at);
                        if now.saturating_duration_since(last_ka.max(quiet_from)) >= keepalive {
                            // TASK-345: the quiet may be a path that died
                            // without a word; the probe goes everywhere, and
                            // the answer binds a path that works.
                            self.routes.loosen(link_id);
                            actions.push(TickAction::SendKeepalive { link_id: *link_id });
                        }
                    }

                    if since_inbound >= stale_time {
                        s.state = LinkState::Stale;
                    }
                }
                LinkState::Stale => {
                    if since_inbound >= stale_time + STALE_GRACE {
                        actions.push(TickAction::SendTeardown {
                            link_id: *link_id,
                            derived_key: s.derived_key.clone(),
                            dir: s.role.tx_dir(),
                        });
                        to_remove.push(*link_id);
                    }
                }
                LinkState::Closed => {
                    to_remove.push(*link_id);
                }
            }
        }

        for link_id in to_remove {
            self.sessions.remove(&link_id);
            self.routes.forget(&link_id);
            self.channels.remove(&link_id);
        }

        actions
    }

    /// Number of registered sessions, both roles.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// `true` when no session is registered.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

/// Build a KEEPALIVE packet: DataPacket(LINK, context=0xFA, payload=`wrap(encrypt([0xFF]))`).
/// SEC-11: type-enforced 256 — the Link session key is always 64 bytes (X25519+HKDF).
/// The payload is sealed with `seal_link` (Link AEAD, anti-downgrade via the suite tag).
pub fn build_keepalive_packet(link_id: [u8; 16], derived_key: &[u8; 64]) -> DataPacket {
    // Probe (0xFF) is sent ONLY by the initiator ⇒ dir=Initiator.
    build_keepalive_with(
        link_id,
        derived_key,
        min_crypto::LINK_DIR_INITIATOR,
        KEEPALIVE_PROBE,
    )
}

/// Build a keepalive RESPONSE (echo, payload `0xFE`): the responder sends it
/// to the initiator for every probe `0xFF` — otherwise the initiator's `last_inbound`
/// is not refreshed and a live link goes STALE. Mirror `Link.py:1149-1153`.
pub fn build_keepalive_reply_packet(link_id: [u8; 16], derived_key: &[u8; 64]) -> DataPacket {
    // The echo reply (0xFE) is sent ONLY by the responder ⇒ dir=Responder.
    build_keepalive_with(
        link_id,
        derived_key,
        min_crypto::LINK_DIR_RESPONDER,
        KEEPALIVE_REPLY,
    )
}

/// WIRE-CRYPTO-2 S4: keepalive payload via `seal_link` (flags=0, no ratchet).
/// `dir` = the role of the sender of this payload.
fn build_keepalive_with(
    link_id: [u8; 16],
    derived_key: &[u8; 64],
    dir: u8,
    payload: u8,
) -> DataPacket {
    let cipher =
        min_crypto::seal_link(derived_key, &link_id, dir, CONTEXT_KEEPALIVE, 0, &[payload]);
    DataPacket::new_for_link(link_id, cipher, CONTEXT_KEEPALIVE)
}

/// RNS-C2-S3b: build an LRRTT packet (initiator → responder, `Link.py:440`).
/// Payload = msgpack-f64 of the measured handshake RTT (s), encrypted via
/// `seal_link` (dir=Initiator — only the initiator sends LRRTT), context=0xFE.
pub fn build_lrrtt_packet(link_id: [u8; 16], derived_key: &[u8; 64], rtt: f64) -> DataPacket {
    let cipher = min_crypto::seal_link(
        derived_key,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        LRRTT_CONTEXT,
        0,
        &encode_rtt(rtt),
    );
    DataPacket::new_for_link(link_id, cipher, LRRTT_CONTEXT)
}

/// `PKT-F10d` G1: build a REQUEST packet over a live Link.
///
/// Mirror `RNS.Link.request` (`Link.py:489-497`): payload = umsgpack
/// `[time, path_hash16, data]`, context `0x09`. Returns `(packet,
/// `request_id)`; `request_id = truncated_hash(packed)` — the same hash that
/// the responder computes over these same bytes, so matching the response needs
/// no agreement beyond the format.
///
/// `dir` — the sender's `tx_dir`: either side may send a request
/// (client → node), so the role is a parameter here, not a constant as in
/// keepalive-probe.
pub fn build_request_packet(
    link_id: [u8; 16],
    derived_key: &[u8; 64],
    dir: u8,
    time_s: f64,
    path_hash: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    data: Option<Vec<u8>>,
) -> (DataPacket, [u8; min_packet::request::TRUNCATED_HASH_LEN]) {
    let packed = min_packet::request::Request {
        time_s,
        path_hash,
        data,
    }
    .pack();
    let request_id = min_packet::request::truncated_hash(&packed);
    // Named once: the TASK-438 census counts the places that name it.
    let context = min_packet::request::REQUEST_CONTEXT;
    let cipher = min_crypto::seal_link(derived_key, &link_id, dir, context, 0, &packed);
    (
        DataPacket::new_for_link(link_id, cipher, context),
        request_id,
    )
}

/// `PKT-F10d` G1: build a RESPONSE packet (`Link.py:897-899`, context `0x0A`).
pub fn build_response_packet(
    link_id: [u8; 16],
    derived_key: &[u8; 64],
    dir: u8,
    request_id: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    response: Option<Vec<u8>>,
) -> DataPacket {
    let packed = min_packet::request::Response {
        request_id,
        response,
    }
    .pack();
    let cipher = min_crypto::seal_link(
        derived_key,
        &link_id,
        dir,
        min_packet::request::RESPONSE_CONTEXT,
        0,
        &packed,
    );
    DataPacket::new_for_link(link_id, cipher, min_packet::request::RESPONSE_CONTEXT)
}

/// G7 initiator-side helper: build a LINKIDENTIFY packet.
///
/// Mirror python-rns `Link.identify()` (`Link.py:459-475`):
/// ```text
/// signed_data = link_id ‖ pubkey64
/// signature   = Ed25519(sign_key, signed_data)
/// proof_data  = pubkey64 ‖ signature                  // 128 bytes plaintext
/// packet      = DataPacket(LINK, context=LINKIDENTIFY=0xFB,
///                          payload=wrap(encrypt(proof_data)))
/// ```
///
/// `me.public_bytes()` = `X25519_pub(32) ‖ Ed25519_pub(32)` (mirror
/// `Identity.py:730-734`). We sign `link_id ‖ pubkey64` with the Ed25519 key of the
/// initiator, and seal it with the Link AEAD (`min_crypto::link::seal_link`).
///
/// The receiver calls `IdentifyProof::unpack(plaintext).verify(&link_id)` and
/// on success, `note_identified(link_id, pubkey64)`.
pub fn build_identify_packet(
    link_id: [u8; LINK_ID_LEN],
    derived_key: &[u8; 64],
    me: &min_identity::PrivateIdentity,
) -> DataPacket {
    let pubkey64 = me.public_bytes();
    let mut signed = [0u8; LINK_ID_LEN + 64];
    signed[..LINK_ID_LEN].copy_from_slice(&link_id);
    signed[LINK_ID_LEN..].copy_from_slice(&pubkey64);
    let signature = me.sign(&signed);
    let proof = IdentifyProof {
        pubkey64,
        signature,
    };
    let plain = proof.pack();
    // IDENTIFY is sent ONLY by the initiator ⇒ dir=Initiator.
    let cipher = min_crypto::seal_link(
        derived_key,
        &link_id,
        min_crypto::LINK_DIR_INITIATOR,
        LINKIDENTIFY_CONTEXT,
        0,
        &plain,
    );
    DataPacket::new_for_link(link_id, cipher, LINKIDENTIFY_CONTEXT)
}

/// Build a LINKCLOSE packet: DataPacket(LINK, context=0xFC, payload=wrap(encrypt(link_id))).
/// The receiver unwraps + decrypts and checks `plaintext == link_id`
/// (proof of session-key ownership).
/// SEC-11: type-enforced 256 — the Link session key is always 64 bytes (X25519+HKDF).
/// The payload is sealed with `seal_link` (Link AEAD).
pub fn build_linkclose_packet(link_id: [u8; 16], derived_key: &[u8; 64], dir: u8) -> DataPacket {
    // Either side may close the link ⇒ `dir` = tx_dir of OUR role (the caller).
    let cipher = min_crypto::seal_link(derived_key, &link_id, dir, CONTEXT_LINKCLOSE, 0, &link_id);
    DataPacket::new_for_link(link_id, cipher, CONTEXT_LINKCLOSE)
}

#[cfg(test)]
mod tests;
