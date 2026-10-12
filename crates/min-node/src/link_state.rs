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

/// All live Link sessions of the node, keyed by `link_id`.
#[derive(Default)]
pub struct LinkRegistry {
    /// Key — `link_id` (not the address): 16 bytes.
    sessions: HashMap<[u8; LINK_ID_LEN], LinkSession>,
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
        self.sessions.insert(session.link_id, session);
        evicted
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

    /// Mark that we received a valid packet on this link (any context: data, keepalive).
    /// Updates `last_inbound`; returns a `Stale` session to `Active` (mirror
    /// `Link.py:983-984` — any inbound revives a STALE link). `Closed` does not
    /// revive it. Returns `true` if the session is found.
    pub fn note_inbound(&mut self, link_id: &[u8; 16], at: Instant) -> bool {
        if let Some(s) = self.sessions.get_mut(link_id) {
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

    /// Mark that we sent a keepalive (call after a real send).
    pub fn note_keepalive_sent(&mut self, link_id: &[u8; 16], at: Instant) {
        if let Some(s) = self.sessions.get_mut(link_id) {
            s.last_keepalive_sent = Some(at);
        }
    }

    /// Force-close the link (an explicit teardown by the user / a LINKCLOSE received
    /// from the peer). Removes it from the registry and returns the session for the final send.
    pub fn close(&mut self, link_id: &[u8; 16]) -> Option<LinkSession> {
        self.sessions.remove(link_id)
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
    let cipher = min_crypto::seal_link(derived_key, &link_id, dir, 0, &[payload]);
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
    let cipher = min_crypto::seal_link(derived_key, &link_id, dir, 0, &packed);
    (
        DataPacket::new_for_link(link_id, cipher, min_packet::request::REQUEST_CONTEXT),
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
    let cipher = min_crypto::seal_link(derived_key, &link_id, dir, 0, &packed);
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
    let cipher = min_crypto::seal_link(derived_key, &link_id, dir, 0, &link_id);
    DataPacket::new_for_link(link_id, cipher, CONTEXT_LINKCLOSE)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `link_id` from the ordinal: the 16 sessions of one batch must be
    /// distinguishable, and the byte order predictable (the cap's tie is broken by
    /// `link_id`, and the test must know the expected winner).
    fn link_id_of(n: u16) -> [u8; LINK_ID_LEN] {
        let mut link_id = [0u8; LINK_ID_LEN];
        link_id[..2].copy_from_slice(&n.to_be_bytes());
        link_id
    }

    fn session_of(n: u16, role: LinkRole, last_inbound: Instant) -> LinkSession {
        session_of_source(n, role, last_inbound, None)
    }

    /// `LINK-CAP-PER-SOURCE`: the same, but with an explicit source — only
    /// it is what tells flood sessions of one source apart from another's in the tests.
    fn session_of_source(
        n: u16,
        role: LinkRole,
        last_inbound: Instant,
        source: Option<TransportAddr>,
    ) -> LinkSession {
        LinkSession {
            link_id: link_id_of(n),
            derived_key: Zeroizing::new([0xCD; 64]),
            role,
            target_kind: LinkTargetKind::Delivery,
            state: LinkState::Active,
            activated_at: last_inbound,
            last_inbound,
            last_keepalive_sent: None,
            awaiting_reply_since: None,
            verified_identity: None,
            rtt: None,
            responder_lp_wire: None,
            source,
            pq: Default::default(),
        }
    }

    /// A registry filled with responder sessions exactly to the cap. The `n`-th one is silent
    /// longer the smaller `n` is (the zeroth has `last_inbound == t0`).
    fn registry_at_cap(t0: Instant) -> LinkRegistry {
        let mut reg = LinkRegistry::new();
        for n in 0..MAX_RESPONDER_LINKS as u16 {
            let _ = reg.insert(session_of(
                n,
                LinkRole::Responder,
                t0 + Duration::from_secs(n as u64),
            ));
        }
        reg
    }

    fn make_session(role: LinkRole, at: Instant) -> LinkSession {
        LinkSession {
            link_id: [0xAB; 16],
            derived_key: Zeroizing::new([0xCD; 64]),
            role,
            target_kind: LinkTargetKind::Delivery,
            state: LinkState::Active,
            activated_at: at,
            last_inbound: at,
            last_keepalive_sent: None,
            awaiting_reply_since: None,
            verified_identity: None,
            rtt: None,
            responder_lp_wire: None,
            source: None,
            pq: Default::default(),
        }
    }

    #[test]
    fn a_session_debug_does_not_print_its_key() {
        let printed = format!("{:?}", make_session(LinkRole::Initiator, Instant::now()));
        assert!(printed.contains("Initiator"), "control: the role prints");
        // 0xCD is the key byte, printed as 205 by a derived `Debug`.
        assert!(!printed.contains("205"), "the Link key printed: {printed}");
    }

    /// An initiator's session of RTT 0.1 s: its probe interval while it
    /// waits is 0.1 × 360 / 1.75 ≈ 20.6 s.
    fn fast_session(role: LinkRole, at: Instant) -> (LinkSession, Duration) {
        let mut session = make_session(role, at);
        session.rtt = Some(0.1);
        (session, Duration::from_secs_f64(0.1 * 360.0 / 1.75))
    }

    fn has_keepalive(actions: &[TickAction]) -> bool {
        actions
            .iter()
            .any(|a| matches!(a, TickAction::SendKeepalive { .. }))
    }

    fn has_teardown(actions: &[TickAction]) -> bool {
        actions
            .iter()
            .any(|a| matches!(a, TickAction::SendTeardown { .. }))
    }

    /// TASK-233: a Link that carries nothing keeps the 360 s keepalive
    /// however fast it is — probes on an idle Link cost the narrow channel.
    #[test]
    fn an_idle_fast_link_keeps_the_long_keepalive() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let (session, fast) = fast_session(LinkRole::Initiator, t0);
        let _ = reg.insert(session);
        assert!(!has_keepalive(&reg.tick(t0 + fast * 3)));
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);
        assert!(has_keepalive(&reg.tick(t0 + KEEPALIVE)));
    }

    /// TASK-233: an initiator that sent something after 300 s of quiet and
    /// hears nothing probes one RTT-scaled interval after the send, goes
    /// stale at two and tears down `STALE_GRACE` later — counted from the
    /// send, not from the old quiet.
    #[test]
    fn a_link_awaiting_a_reply_probes_on_the_scale_of_its_rtt() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let (session, fast) = fast_session(LinkRole::Initiator, t0);
        let _ = reg.insert(session);
        let sent = t0 + Duration::from_secs(300);
        reg.note_awaiting_reply(&[0xAB; 16], sent);

        assert!(reg.tick(sent + Duration::from_millis(1)).is_empty());
        assert!(!has_keepalive(
            &reg.tick(sent + fast - Duration::from_millis(1))
        ));
        assert!(has_keepalive(&reg.tick(sent + fast)));
        reg.note_keepalive_sent(&[0xAB; 16], sent + fast);
        let _ = reg.tick(sent + fast * 2);
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);
        assert!(has_teardown(&reg.tick(sent + fast * 2 + STALE_GRACE)));
        assert!(reg.is_empty());
    }

    /// TASK-233: any packet back ends the wait; the Link returns to the
    /// long keepalive.
    #[test]
    fn an_inbound_packet_ends_the_wait() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let (session, fast) = fast_session(LinkRole::Initiator, t0);
        let _ = reg.insert(session);
        reg.note_awaiting_reply(&[0xAB; 16], t0);
        reg.note_inbound(&[0xAB; 16], t0 + Duration::from_secs(1));
        assert!(!has_keepalive(&reg.tick(t0 + fast * 3)));
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);
    }

    /// TASK-233: a responder does not probe (as in `Link.py`), so its wait
    /// changes nothing: a lost answer must not tear a healthy Link down.
    #[test]
    fn a_responder_awaiting_a_reply_keeps_the_long_timers() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let (session, fast) = fast_session(LinkRole::Responder, t0);
        let _ = reg.insert(session);
        reg.note_awaiting_reply(&[0xAB; 16], t0);
        assert!(reg.tick(t0 + fast * 3).is_empty());
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);
    }

    /// The probe interval stays between `KEEPALIVE_MIN` and `KEEPALIVE`; an
    /// RTT that is not a number keeps the long one.
    #[test]
    fn the_waiting_interval_stays_between_its_floor_and_its_ceiling() {
        let t0 = Instant::now();
        let with = |rtt| LinkSession {
            rtt,
            ..make_session(LinkRole::Initiator, t0)
        };
        assert_eq!(with(Some(0.001)).waiting_keepalive(), KEEPALIVE_MIN);
        assert_eq!(with(Some(-1.0)).waiting_keepalive(), KEEPALIVE_MIN);
        assert_eq!(with(Some(1.75)).waiting_keepalive(), KEEPALIVE);
        assert_eq!(with(Some(1e300)).waiting_keepalive(), KEEPALIVE);
        for rtt in [None, Some(f64::NAN), Some(f64::INFINITY)] {
            assert_eq!(with(rtt).waiting_keepalive(), KEEPALIVE, "{rtt:?}");
        }
    }

    fn upgraded_peer() -> min_ratchet::link_upgrade::VerifiedPeer {
        let id = min_identity::PrivateIdentity::generate();
        min_ratchet::link_upgrade::VerifiedPeer {
            address: [0x5E; min_identity::ADDRESS_LEN],
            identity: id.public(),
        }
    }

    /// `LINK-PQ-UPGRADE` §5.4: a classical `LINKIDENTIFY` binds on a classical
    /// Link, and is refused in `Upgrading` and `Upgraded` — the refusal leaves
    /// `verified_identity` as it was. Counterfactual 9 (binding in `Upgraded`)
    /// turns the last two arms red.
    #[test]
    fn note_identified_binds_only_on_a_classical_link() {
        let t0 = Instant::now();
        let core = [0x77; 64];
        let mut reg = LinkRegistry::new();
        let link_id = [0xAB; 16];

        let _ = reg.insert(make_session(LinkRole::Responder, t0));
        assert!(reg.note_identified(&link_id, core), "classical: bound");
        assert_eq!(reg.verified_identity(&link_id), Some(core));

        for security in [
            LinkSecurity::Upgrading(UpgradeStage::AwaitInit),
            LinkSecurity::Upgraded(Box::new(upgraded_peer())),
        ] {
            let mut session = make_session(LinkRole::Responder, t0);
            session.verified_identity = Some([0x11; 64]);
            session.pq.security = security.clone();
            let _ = reg.insert(session);
            assert!(
                !reg.note_identified(&link_id, core),
                "{security:?}: refused"
            );
            assert_eq!(
                reg.verified_identity(&link_id),
                Some([0x11; 64]),
                "{security:?}: the bound core is untouched"
            );
        }
        assert!(!reg.note_identified(&[0xEE; 16], core), "unknown Link");
    }

    /// §3.6 I4: `verified_peer` is `Some` only in `Upgraded`; rule E reads a
    /// classical binding only.
    #[test]
    fn verified_peer_and_rule_e_follow_the_link_security() {
        let t0 = Instant::now();
        let link_id = [0xAB; 16];
        let peer = upgraded_peer();
        for (security, want_peer) in [
            (LinkSecurity::Classical, None),
            (LinkSecurity::Upgrading(UpgradeStage::AwaitFin), None),
            (
                LinkSecurity::Upgraded(Box::new(peer.clone())),
                Some(peer.clone()),
            ),
        ] {
            let mut reg = LinkRegistry::new();
            let mut session = make_session(LinkRole::Responder, t0);
            session.pq.security = security.clone();
            let _ = reg.insert(session);
            reg.note_classic_peer_core(&link_id);
            assert_eq!(
                reg.verified_peer(&link_id).cloned(),
                want_peer,
                "{security:?}"
            );
            assert_eq!(
                reg.classic_peer_core(&link_id),
                want_peer.is_none(),
                "{security:?}: rule E applies to a classical binding only"
            );
        }
    }

    #[test]
    fn fresh_active_session_no_actions_in_first_tick() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Initiator, t0));

        let actions = reg.tick(t0);
        assert!(actions.is_empty());
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);
    }

    #[test]
    fn initiator_emits_keepalive_after_silence() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Initiator, t0));

        // After KEEPALIVE (360s) of silence → a keepalive must be sent.
        let t1 = t0 + KEEPALIVE;
        let actions = reg.tick(t1);
        assert_eq!(
            actions,
            vec![TickAction::SendKeepalive {
                link_id: [0xAB; 16]
            }]
        );
    }

    #[test]
    fn responder_never_emits_keepalive() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Responder, t0));

        // After KEEPALIVE — the responder does NOT send a keepalive (only the initiator).
        let actions = reg.tick(t0 + KEEPALIVE);
        assert!(actions.is_empty());
    }

    #[test]
    fn note_inbound_resets_silence_window() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Initiator, t0));

        // t0 + 200s — a packet arrives, reset.
        let t_msg = t0 + Duration::from_secs(200);
        assert!(reg.note_inbound(&[0xAB; 16], t_msg));

        // t0 + 500s — there would be no keepalive (because last_inbound = t0+200,
        // not t0; 500 - 200 = 300 < 360 = KEEPALIVE).
        let actions = reg.tick(t0 + Duration::from_secs(500));
        assert!(actions.is_empty());
    }

    #[test]
    fn after_stale_time_transitions_to_stale_no_action_yet() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Initiator, t0));

        // t0 + STALE_TIME (720s) — STALE state, but no teardown yet.
        let t_stale = t0 + STALE_TIME;
        let actions = reg.tick(t_stale);
        // The initiator still gets one more keepalive try before stale (both branches run).
        // Main point: the state became Stale.
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);
        // No SendTeardown yet (grace has not passed).
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, TickAction::SendTeardown { .. })),
            "{actions:?}"
        );
    }

    #[test]
    fn after_stale_grace_emits_teardown_and_removes() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Responder, t0));

        // First, we go through STALE.
        reg.tick(t0 + STALE_TIME);
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);

        // Then through STALE_GRACE → teardown.
        let actions = reg.tick(t0 + STALE_TIME + STALE_GRACE);
        let teardowns: Vec<_> = actions
            .iter()
            .filter_map(|a| match a {
                TickAction::SendTeardown { link_id, .. } => Some(*link_id),
                _ => None,
            })
            .collect();
        assert_eq!(teardowns, vec![[0xAB; 16]]);
        // The session is removed.
        assert!(reg.is_empty());
    }

    #[test]
    fn note_inbound_revives_stale_session() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Responder, t0));

        // Silence of STALE_TIME → Stale.
        reg.tick(t0 + STALE_TIME);
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);

        // Any inbound before teardown → back to Active (Link.py:983-984).
        assert!(reg.note_inbound(&[0xAB; 16], t0 + STALE_TIME + Duration::from_secs(1)));
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Active);

        // And the teardown by the old timer no longer happens.
        let actions = reg.tick(t0 + STALE_TIME + STALE_GRACE);
        assert!(actions.is_empty(), "{actions:?}");
    }

    #[test]
    fn explicit_close_removes_session() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Initiator, t0));
        assert_eq!(reg.len(), 1);

        let removed = reg.close(&[0xAB; 16]);
        assert!(removed.is_some());
        assert!(reg.is_empty());
    }

    #[test]
    fn note_keepalive_sent_postpones_next_keepalive() {
        let mut reg = LinkRegistry::new();
        let t0 = Instant::now();
        let _ = reg.insert(make_session(LinkRole::Initiator, t0));

        // t0 + KEEPALIVE → we send a keepalive
        let t1 = t0 + KEEPALIVE;
        let actions = reg.tick(t1);
        assert_eq!(actions.len(), 1);
        reg.note_keepalive_sent(&[0xAB; 16], t1);

        // t0 + KEEPALIVE + 100s — too early for the next one (last_keepalive_sent = t1,
        // 360s have not yet passed).
        let actions = reg.tick(t1 + Duration::from_secs(100));
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, TickAction::SendKeepalive { .. })),
            "{actions:?}"
        );

        // t0 + 2 * KEEPALIVE — time again. But! By now since_inbound = 720s = STALE_TIME,
        // so we fall into STALE without emitting a keepalive. Check that the state became Stale.
        let _ = reg.tick(t0 + KEEPALIVE * 2);
        assert_eq!(reg.get(&[0xAB; 16]).unwrap().state, LinkState::Stale);
    }

    // --- `LINK-COUNT-UNCAPPED`: cap on unsolicited sessions ---

    #[test]
    fn responder_sessions_stop_at_the_cap_instead_of_growing_without_bound() {
        let t0 = Instant::now();
        let mut reg = registry_at_cap(t0);
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);

        // Ten more LRs in a row: each evicts exactly one session, and the size
        // of the registry does not change BY ONE. Before the cap it grew linearly here.
        for n in 0..10u16 {
            let evicted = reg.insert(session_of(
                1000 + n,
                LinkRole::Responder,
                t0 + Duration::from_secs(10_000 + n as u64),
            ));
            assert!(
                evicted.is_some(),
                "on a full registry the insert must evict (n={n})"
            );
            assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);
        }
        assert_eq!(reg.len(), MAX_RESPONDER_LINKS);
    }

    #[test]
    fn the_evicted_responder_is_the_oldest_unproven_one_not_an_arbitrary_one() {
        let t0 = Instant::now();
        let mut reg = registry_at_cap(t0);

        let evicted = reg
            .insert(session_of(
                9999,
                LinkRole::Responder,
                t0 + Duration::from_secs(99_999),
            ))
            .expect("registry full ⇒ cap triggered");

        // The zeroth is silent the longest (last_inbound == t0) — it is the one that leaves.
        assert_eq!(evicted.link_id, link_id_of(0));
        assert!(
            reg.get(&link_id_of(0)).is_none(),
            "victim removed from the registry"
        );
        assert!(
            reg.get(&link_id_of(1)).is_some(),
            "the second-quietest must remain — we evict ONE, not a batch"
        );
        assert!(reg.get(&link_id_of(9999)).is_some(), "new session accepted");
    }

    #[test]
    fn a_tie_on_silence_is_broken_by_link_id_not_by_hashmap_traversal_order() {
        // All sessions with ONE `last_inbound`: resolving the tie by the iteration order
        // `HashMap` is not allowed — it is non-deterministic (`SIM-FIND-2`), and the victim
        // would change from run to run. Five independent registries must
        // name the same one.
        let victims: Vec<[u8; LINK_ID_LEN]> = (0..5)
            .map(|_| {
                let t0 = Instant::now();
                let mut reg = LinkRegistry::new();
                for n in 1..=MAX_RESPONDER_LINKS as u16 {
                    let _ = reg.insert(session_of(n, LinkRole::Responder, t0));
                }
                reg.insert(session_of(9999, LinkRole::Responder, t0))
                    .expect("cap triggered")
                    .link_id
            })
            .collect();

        assert_eq!(
            victims
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            1,
            "the victim must be reproducible: {victims:?}"
        );
        assert_eq!(
            victims[0],
            link_id_of(1),
            "on a tie the smaller link_id goes"
        );
    }

    #[test]
    fn a_session_that_carried_traffic_outlives_a_flood_of_fresher_silent_ones() {
        // Regression for the FALSE premise of the first revision: the victim was chosen by
        // `min last_inbound`, but during a flood the attacker's sessions are the
        // FRESHEST, and exactly the legitimate peer was evicted. Here the legitimate session
        // is old (last_inbound long ago), but confirmed: traffic had arrived on it
        // Flood sessions are hours younger than it — and they must be the ones that leave.
        let t0 = Instant::now();
        let mut reg = LinkRegistry::new();

        // Legitimate: established at t0, the incoming packet came a second later
        // (the initiator's LRRTT) ⇒ last_inbound != activated_at.
        let mut proven = session_of(1, LinkRole::Responder, t0);
        proven.last_inbound = t0 + Duration::from_secs(1);
        let _ = reg.insert(proven);

        // We fill up the cap with "quiet" sessions, each FRESHER than the legitimate one.
        let flood_base = t0 + Duration::from_secs(3600);
        for n in 2..=MAX_RESPONDER_LINKS as u16 {
            let _ = reg.insert(session_of(
                n,
                LinkRole::Responder,
                flood_base + Duration::from_secs(n as u64),
            ));
        }
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);

        let evicted = reg
            .insert(session_of(
                9999,
                LinkRole::Responder,
                flood_base + Duration::from_secs(99_999),
            ))
            .expect("registry full ⇒ cap triggered");

        // The oldest UNCONFIRMED one left (n=2), not the most silent (n=1).
        assert_eq!(evicted.link_id, link_id_of(2));
        assert!(
            reg.get(&link_id_of(1)).is_some(),
            "the session carrying traffic must survive the flood"
        );
    }

    #[test]
    fn with_every_session_proven_the_victim_is_the_latest_established_one() {
        // Second policy branch: there are no unconfirmed ones — the victim is chosen by
        // the MOMENT OF ESTABLISHMENT, not by silence.
        //
        // The scene separates the two axes in OPPOSITE directions, otherwise the test would pass
        // under both policies: the `n`-th is established the later, the larger `n` is,
        // and is silent the longer, the SMALLER `n` is. The previous order ("the most
        // silent") would have named `n=0` as the victim, the current one `n=MAX-1`.
        let t0 = Instant::now();
        let mut reg = LinkRegistry::new();
        for n in 0..MAX_RESPONDER_LINKS as u16 {
            let activated = t0 + Duration::from_secs(n as u64);
            let mut s = session_of(n, LinkRole::Responder, activated);
            // Each one received something ⇒ confirmed.
            s.last_inbound = activated + Duration::from_secs(1 + n as u64);
            let _ = reg.insert(s);
        }

        let evicted = reg
            .insert(session_of(
                9999,
                LinkRole::Responder,
                t0 + Duration::from_secs(99_999),
            ))
            .expect("cap triggered");

        assert_eq!(
            evicted.link_id,
            link_id_of(MAX_RESPONDER_LINKS as u16 - 1),
            "the latest-established goes, not the quietest"
        );
        assert!(
            reg.get(&link_id_of(0)).is_some(),
            "the quietest — which is also the oldest — must remain"
        );
    }

    #[test]
    fn one_extra_packet_per_session_no_longer_picks_the_victim() {
        // `RESPONDER-EVICTION-PROOF-IS-ONE-PACKET`: the scene from the analysis above.
        // The eviction order was driven from outside — the attacker marked its own
        // sessions as "confirmed" with ONE extra packet per session, after which
        // the second tier ranked by silence, and the most silent one turned out to be
        // the legitimate session, silent between keepalives for up to 360 s.
        //
        // The direct discriminator: the two arms differ EXACTLY by whether the flood sent
        // one packet each. The silent arm is in the neighbouring test
        // `a_session_that_carried_traffic_outlives_a_flood_of_fresher_silent_ones`.
        let t0 = Instant::now();
        let mut reg = LinkRegistry::new();

        // Legitimate: established at t0, the initiator's LRRTT arrived after
        // one second ⇒ confirmed, then silent.
        let mut legit = session_of(1, LinkRole::Responder, t0);
        legit.last_inbound = t0 + Duration::from_secs(1);
        let _ = reg.insert(legit);

        // The flood an hour later: each session sends EXACTLY ONE packet right after
        // the handshake — the attacker has its own session key, so `note_inbound`
        // is reachable normally.
        let flood_base = t0 + Duration::from_secs(3600);
        for n in 2..=MAX_RESPONDER_LINKS as u16 {
            let activated = flood_base + Duration::from_millis(n as u64);
            let mut s = session_of(n, LinkRole::Responder, activated);
            s.last_inbound = activated + Duration::from_millis(1);
            let _ = reg.insert(s);
        }
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);

        let newest = MAX_RESPONDER_LINKS as u16;
        let evicted = reg
            .insert(session_of(
                9999,
                LinkRole::Responder,
                flood_base + Duration::from_secs(1),
            ))
            .expect("registry full ⇒ cap triggered");

        assert_eq!(
            evicted.link_id,
            link_id_of(newest),
            "the victim must be the latest flood session, not a legitimate one"
        );
        assert!(
            reg.get(&link_id_of(1)).is_some(),
            "a legitimate session cannot be evicted by an attacker's extra packet"
        );
    }

    #[test]
    fn a_flood_from_one_source_evicts_its_own_sessions_not_a_quiet_stranger() {
        // `LINK-CAP-PER-SOURCE`: a counterfactual for "slot reservation". Without source-aware
        // preference, the global victim in the Unproven tier is the oldest
        // unconfirmed session AT ALL, and the legitimate silent peer (B),
        // established before the flood, would be evicted first, although it had done nothing
        // wrong. With the preference, source A evicts its OWN older
        // unconfirmed sessions, while it has them.
        let addr_a = TransportAddr::Tcp("10.0.0.1:4242".parse().unwrap());
        let addr_b = TransportAddr::Tcp("10.0.0.2:4242".parse().unwrap());
        let t0 = Instant::now();
        let mut reg = LinkRegistry::new();

        // B: the single session of the legitimate, other source — the oldest
        // unconfirmed one in the table (last_inbound == activated_at).
        let _ = reg.insert(session_of_source(1, LinkRole::Responder, t0, Some(addr_b)));

        // Flood from A: all Unproven, all younger than B; fill up to the cap minus 1.
        let flood_base = t0 + Duration::from_secs(3600);
        for n in 2..=MAX_RESPONDER_LINKS as u16 {
            let activated = flood_base + Duration::from_secs(n as u64);
            let _ = reg.insert(session_of_source(
                n,
                LinkRole::Responder,
                activated,
                Some(addr_a),
            ));
        }
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);

        // The registry is full ⇒ another session of the same A evicts.
        let evicted = reg
            .insert(session_of_source(
                9999,
                LinkRole::Responder,
                flood_base + Duration::from_secs(99_999),
                Some(addr_a),
            ))
            .expect("cap triggered");

        assert_eq!(
            evicted.source,
            Some(addr_a),
            "the victim must come from the SAME source as the flood, not B"
        );
        assert!(
            reg.get(&link_id_of(1)).is_some(),
            "a quiet peer from another source must not suffer from someone else's flood"
        );
    }

    #[test]
    fn our_own_initiator_links_are_never_evicted_by_a_stranger_link_request() {
        let t0 = Instant::now();
        let mut reg = LinkRegistry::new();
        // Three of OUR outgoing Links, silent longer than all others in the registry.
        for n in 0..3u16 {
            let _ = reg.insert(session_of(n, LinkRole::Initiator, t0));
        }
        for n in 100..(100 + MAX_RESPONDER_LINKS as u16) {
            let _ = reg.insert(session_of(
                n,
                LinkRole::Responder,
                t0 + Duration::from_secs(1 + n as u64),
            ));
        }

        let evicted = reg
            .insert(session_of(
                9999,
                LinkRole::Responder,
                t0 + Duration::from_secs(99_999),
            ))
            .expect("unsolicited exactly at the ceiling ⇒ cap triggered");

        // The victim is a responder, ALTHOUGH our initiators are silent longer: otherwise
        // a foreign flood would squeeze out our own sessions.
        assert_eq!(evicted.role, LinkRole::Responder);
        for n in 0..3u16 {
            assert!(
                reg.get(&link_id_of(n)).is_some(),
                "our outgoing Link {n} must survive a foreign LR"
            );
        }
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);
        assert_eq!(reg.len(), MAX_RESPONDER_LINKS + 3);
    }

    #[test]
    fn an_initiator_link_evicts_nobody_even_with_responders_at_the_cap() {
        let t0 = Instant::now();
        let mut reg = registry_at_cap(t0);

        let evicted = reg.insert(session_of(9999, LinkRole::Initiator, t0));

        // The cap counts ONLY unsolicited sessions — our outgoing Link
        // goes over it and touches no one.
        assert!(evicted.is_none());
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);
        assert_eq!(reg.len(), MAX_RESPONDER_LINKS + 1);
    }

    #[test]
    fn re_inserting_a_known_link_id_at_the_cap_evicts_nobody() {
        let t0 = Instant::now();
        let mut reg = registry_at_cap(t0);

        // An idempotent duplicate LR (`SIM-FIND-4`) does not grow the session count —
        // there is nothing to evict.
        let evicted = reg.insert(session_of(
            5,
            LinkRole::Responder,
            t0 + Duration::from_secs(50_000),
        ));

        assert!(evicted.is_none());
        assert_eq!(reg.responder_len(), MAX_RESPONDER_LINKS);
        assert!(reg.get(&link_id_of(0)).is_some(), "the quietest is intact");
    }

    /// TASK-213: a teardown action carries the Link key; its `Debug` must
    /// not print it.
    #[test]
    fn teardown_debug_does_not_print_the_link_key() {
        let action = TickAction::SendTeardown {
            link_id: [1; 16],
            derived_key: [0xAB; 64].into(),
            dir: 0,
        };
        let shown = format!("{action:?}");
        assert!(!shown.contains("171"), "key bytes in Debug: {shown}");
        assert!(shown.contains("SendTeardown"));
    }
}
