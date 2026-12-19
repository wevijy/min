// SPDX-License-Identifier: Apache-2.0
//! `LINK-PQ-UPGRADE`: the node's side of the post-quantum upgrade inside an
//! established Link. The protocol itself — codec,
//! transcript, checks — is `min_ratchet::link_upgrade`; this module holds what
//! the node adds around it: outcomes and their counters, and the engine state
//! — stage crypto, pending requests, budgets — that the node glue
//! (`node/pq_upgrade.rs`) drives.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::time::{Duration, Instant};

use min_identity::{Destination, ADDRESS_LEN};
use min_ratchet::link_upgrade::{
    ClaimVerdict, InitiatorAwaitDone, InitiatorAwaitResp, ResponderAwaitFin, ResponderKey,
    UpgradeError, VersionSet, LANE_TICKETS_MAX, LANE_TICKET_LEN, LANE_TICKET_TTL,
    LINK_PQ_ANON_BUDGET_PER_WINDOW, LINK_PQ_ANON_BUDGET_WINDOW, LINK_PQ_ANON_GLOBAL_PER_WINDOW,
    LINK_PQ_DONE_RESENDS, LINK_PQ_DONE_RESEND_FLOOR, LINK_PQ_KNOWN_BUDGET_PER_WINDOW,
    LINK_PQ_KNOWN_BUDGET_WINDOW, LINK_PQ_KNOWN_GLOBAL_PER_WINDOW, LINK_PQ_PEER_BUDGET_PER_WINDOW,
    LINK_PQ_PEER_BUDGET_WINDOW, LINK_PQ_UPGRADE_DEADLINE, LINK_PQ_UPGRADE_HARD_CAP,
};
use min_transport::TransportAddr;

use crate::anon_key::AnonKey;

/// Why an upgrade failed (§3.5, §6.2). One variant per `link_pq_failed_*`
/// counter of §9, plus [`Self::PeerUnknown`]: I has no key of the responder
/// and never sends a `LinkRequest` (§4.1), which is counted as
/// `link_pq_peer_unknown`, not as a failure of an upgrade that never started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkPqFailure {
    /// I in `AwaitAck` ran out of time: R never answered or did not admit.
    AnnounceUnacked,
    /// I in `AwaitAck` got an `ANNOUNCE_ACK` echoing another `m1_len`.
    AckMismatch,
    /// Any other stage ran out of time, or the `LinkProof` never came.
    Timeout,
    /// Reception of the expected upgrade message failed.
    ResourceRx,
    /// TASK-378: the sender of this side's upgrade message gave up before
    /// the peer answered it.
    ResourceTx,
    /// A recognised upgrade message did not parse.
    Codec,
    /// No version is in both the local `accepted_versions` and the peer's set.
    NoCommonVersion,
    /// R: the initiator's address is not the peer address it claimed.
    ClaimMismatch,
    /// I: R's signature `σ_R` does not verify.
    BadResponderSig,
    /// I: R's identity does not recompute to the Link's destination.
    ResponderAddrMismatch,
    /// R: I's signature `σ_I` does not verify.
    BadInitiatorSig,
    /// R: M3 does not open under `k_hs`.
    Aead,
    /// An X25519 half of the exchange is degenerate.
    DegenerateX25519,
    /// R: the anonymous budget of the previous hop is spent.
    BudgetAnon,
    /// R: the budget of the claimed peer is spent.
    BudgetPeer,
    /// R: the budget of the initiator a lane ticket named is spent (§17.3).
    BudgetKnown,
    /// R: the previous hop had budget left, the node-wide anonymous ceiling
    /// did not (§17.3).
    BudgetAnonGlobal,
    /// R: the named initiator had budget left, the node-wide ceiling of
    /// known lanes did not (§17.3).
    BudgetKnownGlobal,
    /// The Link died under the upgrade — the peer's `LINKCLOSE`, the
    /// watchdog, or an eviction. §6.2 names no counter for it; without one
    /// I would learn of R's refusal only at its own deadline.
    LinkClosed,
    /// I: no key of the responder at all; no Link was attempted.
    PeerUnknown,
}

impl LinkPqFailure {
    /// The failure a check of the sans-io module decided.
    ///
    /// `WrongLocalDestination` is a caller error, never a wire outcome: the
    /// node passes its own identity with its own destination, and R upgrades
    /// only on its `lxmf.propagation`, which is the Link's `dest_R`. It has no
    /// counter in §9; it is reported as `Codec` and logged as an error.
    pub fn of(err: &UpgradeError) -> Self {
        match err {
            UpgradeError::Codec(_) => Self::Codec,
            UpgradeError::NoCommonVersion => Self::NoCommonVersion,
            UpgradeError::WrongLocalDestination => {
                tracing::error!("link upgrade: local destination mismatch (caller bug)");
                Self::Codec
            }
            UpgradeError::ClaimMismatch => Self::ClaimMismatch,
            // A pair Link's M2 that does not open proves the responder as
            // little as a signature that does not verify.
            UpgradeError::BadResponderSig | UpgradeError::ResponderSeal => Self::BadResponderSig,
            UpgradeError::ResponderAddrMismatch => Self::ResponderAddrMismatch,
            UpgradeError::BadInitiatorSig => Self::BadInitiatorSig,
            UpgradeError::Aead => Self::Aead,
            UpgradeError::DegenerateX25519 => Self::DegenerateX25519,
            UpgradeError::AckMismatch { .. } => Self::AckMismatch,
        }
    }
}

/// A counter of §9. Each has one reason; the metric it feeds is named after
/// that reason (`EventSink::note_link_pq`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkPqCounter {
    /// I sent its first `ANNOUNCE`; R admitted one.
    UpgradeStarted,
    /// The Link switched to `base'`.
    UpgradeOk,
    /// R: an `ANNOUNCE` that §3.2 item 2 does not admit.
    AnnounceNotAdmitted,
    /// I: an `ANNOUNCE` sent again, freshly sealed.
    AnnounceResent,
    /// An upgrade failed, or I could not start one (`PeerUnknown`).
    Failed(LinkPqFailure),
    /// I asked R for its part A: R's identity was core-only (§4.1).
    ResponderKeyInline,
    /// R: a peer claim with no proved identity of the claimed address.
    ClaimUnverifiable,
    /// R: a peer claim the proved identity did not sign (revision 6).
    ClaimBad,
    /// R: a lane ticket it did not issue, or one past its lifetime (§17.2);
    /// the M1 falls to the anonymous budget.
    TicketUnknown,
    /// R: a lane ticket it issued; the M1 spends the known budget (§17.2).
    TicketKnown,
    /// A packet the quarantine refused (§3.6 I2).
    QuarantineDrop,
    /// A packet on an upgraded Link that `base'` does not open (§5.3 item 4).
    UnopenedAfterSwitch,
    /// A PQXDH→MLS frame on a Link that is not upgraded (§16.5 D5): no
    /// ratchet session binds to a classical Link.
    ClassicRatchetDrop,
    /// A plain LXMF Resource on a Link that is not upgraded (TASK-281): its
    /// signature is Ed25519 only, so it is not delivered.
    ClassicLxmfDrop,
    /// R: a restore marker named one peer and the upgrade proved another
    /// (§16.6 D6); the session is not resumed and the Link is closed.
    RestorePeerMismatch,
    /// R: a Link on a pair's rendezvous address proved a peer the pair does
    /// not name, or one on a card's address came after the card was spent
    /// (TASK-595); the Link is closed.
    PairPeerMismatch,
    /// Rule E withheld `allow_unstamped` from a classically bound peer core.
    IdentifyPeerCoreClassic,
    /// An honest late copy of a stage already passed (§3.2 item 2).
    StaleDuplicate,
    /// `ANNOUNCE` or `ACK` with another `m1_len` where it decides nothing.
    M1LenConflict,
}

// ─────────────────────────────── the engine ──────────────────────────────────

/// Which destination I acts for on an upgraded Link, and which of R's it goes
/// to (§8, §16.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqLeg {
    /// From I's own `lxmf.propagation`, with a peer claim (§6.4), to R's
    /// `lxmf.propagation`.
    Peer,
    /// From I's `lxmf.delivery`, without a claim, to R's `lxmf.propagation`.
    Client,
    /// From I's `lxmf.delivery`, without a claim, to R's `lxmf.delivery`: a
    /// node delivering to its recipient, a chat, a restore (§16, D3).
    Delivery,
}

impl PqLeg {
    /// The aspect R's address is recomputed with from its proved key.
    pub fn responder_aspect(self) -> &'static str {
        match self {
            Self::Peer | Self::Client => crate::propagation::peer::PROPAGATION_ASPECT,
            Self::Delivery => crate::propagation::peer::DELIVERY_ASPECT,
        }
    }
}

/// The `[link_pq]` config as the engine reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkPqSettings {
    /// `accepted_versions` at R, `supported_versions` at I. Empty turns the
    /// upgrade off.
    pub accepted: VersionSet,
    /// A verified claim spends the peer's own budget (§6.4).
    pub separate_peer_budget: bool,
    /// R: the client's own propagation node (`propagation.node_dest_hex`),
    /// one of the relations a lane ticket needs (TASK-153).
    pub own_node: Option<[u8; ADDRESS_LEN]>,
    /// TASK-594, I: this node collects its mail under a throwaway identity
    /// made for the one Link, so the storage node is not shown who came. Set
    /// for a node that does not answer on its permanent address
    /// (`announce.answers_permanent`): one that hides from its neighbours
    /// hides from its storage node too.
    pub collects_unnamed: bool,
}

impl LinkPqSettings {
    /// The upgrade settings this node's config sets.
    pub fn from_config(config: &crate::config::Config) -> Self {
        Self {
            accepted: config.link_pq.versions(),
            separate_peer_budget: config.link_pq.separate_peer_budget,
            own_node: config.propagation.node_dest(),
            collects_unnamed: !config.announce.answers_permanent,
        }
    }
}

/// A sliding-window count per key: at most `per_window` takes in any
/// `window`. The anonymous budget is kept per previous hop and the peer
/// budget per claimed address (§6.4), so one flooder spends only its own.
#[derive(Debug)]
pub struct SlidingBudget<K> {
    per_window: u32,
    window: Duration,
    spent: HashMap<K, VecDeque<Instant>>,
}

/// Keys kept before the idle ones are swept. A key costs at most
/// `per_window` instants and lives one window after its last take.
const BUDGET_SWEEP_AT: usize = 1024;

impl<K: Hash + Eq + Clone> SlidingBudget<K> {
    /// An empty budget allowing `per_window` takes in any `window`.
    pub fn new(per_window: u32, window: Duration) -> Self {
        Self {
            per_window,
            window,
            spent: HashMap::new(),
        }
    }

    /// Take one unit for `key` at `now`; `false` when its window is full.
    pub fn try_take(&mut self, key: &K, now: Instant) -> bool {
        let window = self.window;
        if self.spent.len() >= BUDGET_SWEEP_AT {
            self.spent.retain(|_, taken| {
                taken
                    .back()
                    .is_some_and(|t| now.saturating_duration_since(*t) < window)
            });
        }
        let taken = self.spent.entry(key.clone()).or_default();
        while taken
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= window)
        {
            taken.pop_front();
        }
        if taken.len() >= self.per_window as usize {
            return false;
        }
        taken.push_back(now);
        true
    }
}

/// Which budget an M1 spends (§6.4, revision 6, §17.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Budget {
    /// No claim, an unverifiable one or a bad one: the previous hop's, then
    /// the node-wide ceiling.
    Anon,
    /// A claim the proved identity of this address signed.
    Peer([u8; ADDRESS_LEN]),
    /// A lane ticket this node issued to the initiator at this address.
    Known([u8; ADDRESS_LEN]),
}

/// A map whose entries live `LANE_TICKET_TTL` and at most `LANE_TICKETS_MAX`
/// of them at once; memory only, so a restart forgets it (§17.2).
#[derive(Debug)]
pub struct ExpiringMap<K, V> {
    entries: HashMap<K, (V, Instant)>,
}

impl<K: Hash + Eq + Clone, V> Default for ExpiringMap<K, V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }
}

impl<K: Hash + Eq + Clone, V> ExpiringMap<K, V> {
    /// Keep `value` under `key` until `now + LANE_TICKET_TTL`. At the ceiling
    /// the expired entries go first, then the one closest to expiry.
    pub fn insert(&mut self, key: K, value: V, now: Instant) {
        if self.entries.len() >= LANE_TICKETS_MAX && !self.entries.contains_key(&key) {
            self.entries.retain(|_, (_, until)| *until > now);
            if self.entries.len() >= LANE_TICKETS_MAX {
                let oldest = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (_, until))| *until)
                    .map(|(k, _)| k.clone());
                if let Some(oldest) = oldest {
                    self.entries.remove(&oldest);
                }
            }
        }
        self.entries.insert(key, (value, now + LANE_TICKET_TTL));
    }

    /// The live value under `key`; an expired one is dropped.
    pub fn get(&mut self, key: &K, now: Instant) -> Option<&V> {
        if self
            .entries
            .get(key)
            .is_some_and(|(_, until)| *until <= now)
        {
            self.entries.remove(key);
        }
        self.entries.get(key).map(|(value, _)| value)
    }

    /// Entries held, expired ones not yet dropped included.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no entry is held, expired ones included.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// R1.2: the budget a claim leads to. `Unverifiable` and `Bad` both stay
/// anonymous — from outside they look the same (revision 6).
pub fn budget_of(
    claim: Option<(ClaimVerdict, [u8; ADDRESS_LEN])>,
    separate_peer_budget: bool,
) -> Budget {
    match claim {
        Some((ClaimVerdict::Verified, addr)) if separate_peer_budget => Budget::Peer(addr),
        _ => Budget::Anon,
    }
}

/// What §3.2 item 2 reads about a Link when an `ANNOUNCE` arrives.
#[derive(Clone, Copy, Debug)]
pub struct AdmissionFacts {
    /// This node is R on the Link.
    pub responder: bool,
    /// The Link's destination is on the upgrade list: in the first slice the
    /// node's own `lxmf.propagation`.
    pub upgrade_destination: bool,
    /// `accepted_versions` is not empty.
    pub enabled: bool,
    /// The session was built by the classical handshake, so `TB` exists.
    pub has_tb: bool,
    /// The Link's security is still `Classical`: no upgrade has switched it.
    pub classical: bool,
    /// Payload already arrived on the Link (`LinkPq::carried_payload`).
    pub carried_payload: bool,
    /// `verified_identity` is set (a `LINKIDENTIFY` was bound).
    pub identified: bool,
    /// A Resource is incoming or outgoing on the Link.
    pub resources_in_flight: bool,
    /// `m1_len` the `ANNOUNCE` announced.
    pub m1_len: u16,
}

/// Why an `ANNOUNCE` was not admitted; for the log — the counter is one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAdmitted {
    /// This node is not R on the Link.
    NotResponder,
    /// The Link's destination is not on the upgrade list.
    NotUpgradeDestination,
    /// `accepted_versions` is empty.
    Disabled,
    /// The session has no `TB`: the classical handshake did not build it.
    NoTb,
    /// The Link is not `Classical` any more.
    NotClassical,
    /// Payload already arrived on the Link.
    CarriedPayload,
    /// A `LINKIDENTIFY` is already bound on the Link.
    Identified,
    /// A Resource is in flight on the Link.
    ResourcesInFlight,
    /// The announced `m1_len` is not one of the M1 lengths.
    BadM1Len,
}

/// §3.2 item 2: every condition holds, or the first one that fails.
pub fn admission(f: &AdmissionFacts) -> Result<(), NotAdmitted> {
    let checks = [
        (f.responder, NotAdmitted::NotResponder),
        (f.upgrade_destination, NotAdmitted::NotUpgradeDestination),
        (f.enabled, NotAdmitted::Disabled),
        (f.has_tb, NotAdmitted::NoTb),
        (f.classical, NotAdmitted::NotClassical),
        (!f.carried_payload, NotAdmitted::CarriedPayload),
        (!f.identified, NotAdmitted::Identified),
        (!f.resources_in_flight, NotAdmitted::ResourcesInFlight),
        (
            min_ratchet::link_upgrade::is_m1_len(f.m1_len),
            NotAdmitted::BadM1Len,
        ),
    ];
    match checks.into_iter().find(|(ok, _)| !ok) {
        Some((_, why)) => Err(why),
        None => Ok(()),
    }
}

/// `max(2·rtt, floor)`: the resend period of `ANNOUNCE` and M4 (§6.2).
/// The RTT is the peer's word (LRRTT), so one past `Duration`'s range
/// saturates instead of panicking (TASK-206); the period is only compared,
/// and the flight still expires on its own deadline.
pub fn resend_period(rtt: Option<f64>, floor: Duration) -> Duration {
    let twice = rtt
        .filter(|r| r.is_finite() && *r >= 0.0)
        .map(|r| Duration::try_from_secs_f64(2.0 * r).unwrap_or(Duration::MAX))
        .unwrap_or_default();
    twice.max(floor)
}

/// TASK-601: the wait before R's next M4 resend while `resends_left` remain
/// of [`LINK_PQ_DONE_RESENDS`]: [`resend_period`], doubled for each resend
/// already sent, so the resends outlast a break of the Link's path.
pub fn done_resend_period(rtt: Option<f64>, resends_left: u32) -> Duration {
    let sent = LINK_PQ_DONE_RESENDS.saturating_sub(resends_left);
    resend_period(rtt, LINK_PQ_DONE_RESEND_FLOOR).saturating_mul(2u32.saturating_pow(sent))
}

/// The crypto state of one upgrade stage. The session's `LinkSecurity`
/// names the stage for the rest of the node; this holds what only the
/// upgrade reads.
pub enum Stage {
    /// I: `ANNOUNCE` out, M1 built and held until the `ACK`.
    AwaitAck {
        /// The initiator state M1 was built with.
        resp: InitiatorAwaitResp,
        /// When the `ANNOUNCE` was last sent; its resends run from it.
        last_announce: Instant,
    },
    /// I: M1 out.
    AwaitResp {
        /// The initiator state that reads M2.
        resp: InitiatorAwaitResp,
    },
    /// I: M3 out, `base'` pending.
    AwaitDone {
        /// The initiator state that reads M4 and switches to `base'`.
        done: InitiatorAwaitDone,
    },
    /// R: `ANNOUNCE` admitted.
    AwaitInit,
    /// R: M2 out. Boxed: `ResponderAwaitFin` holds the ML-KEM decapsulation
    /// key, and inline it would make every `Stage` 3.5 KB.
    AwaitFin {
        /// The responder state that reads M3.
        fin: Box<ResponderAwaitFin>,
    },
    /// R after the switch: M4 is resent until I's first packet under
    /// `base'` (§6.2).
    Done {
        /// The upgrade version M4 names.
        version: u8,
        /// M4 resends still allowed.
        resends_left: u32,
        /// When M4 was last sent; the next resend runs from it.
        last_sent: Instant,
    },
}

/// One Link's upgrade in the node's map, keyed by `link_id`.
pub struct Flight {
    /// I: the first `ANNOUNCE`; R: the admission. The hard cap runs from it.
    pub started: Instant,
    /// TASK-375: the last authenticated step forward ([`Flight::note_progress`]);
    /// the silence deadline runs from it.
    pub last_progress: Instant,
    /// `m1_len` fixed on this Link by the first `ANNOUNCE`.
    pub m1_len: u16,
    /// I: the destination upgraded to; its failure event names it. `None`
    /// at R.
    pub dest: Option<[u8; ADDRESS_LEN]>,
    /// I: R's key was core-only, so M2 carries R's part A.
    pub needs_bundle: bool,
    /// R: the previous hop whose anonymous budget M1 spends.
    pub neighbour: Option<TransportAddr>,
    /// The stage's crypto state.
    pub stage: Stage,
}

impl Flight {
    /// The upgrade already switched the Link; only M4 resends are left.
    pub fn is_done(&self) -> bool {
        matches!(self.stage, Stage::Done { .. })
    }

    /// TASK-375: an authenticated step forward at `now` — a stage entered
    /// after its check, or a new part of an upgrade transfer taken under the
    /// Link key. A copy or a resent part is not one; the caller decides.
    pub fn note_progress(&mut self, now: Instant) {
        self.last_progress = self.last_progress.max(now);
    }

    /// The failure a deadline decides at `now`, if it has run out (§6.2):
    /// [`LINK_PQ_UPGRADE_DEADLINE`] of silence, or [`LINK_PQ_UPGRADE_HARD_CAP`]
    /// in all.
    pub fn expired(&self, now: Instant) -> Option<LinkPqFailure> {
        let silent = now.saturating_duration_since(self.last_progress) >= LINK_PQ_UPGRADE_DEADLINE;
        let capped = now.saturating_duration_since(self.started) >= LINK_PQ_UPGRADE_HARD_CAP;
        if self.is_done() || !(silent || capped) {
            return None;
        }
        Some(match self.stage {
            Stage::AwaitAck { .. } => LinkPqFailure::AnnounceUnacked,
            _ => LinkPqFailure::Timeout,
        })
    }
}

/// I: a `LinkRequest` sent for an upgrade, waiting for its `LinkProof`.
pub struct PendingPqLink {
    /// The `LinkRequest` the `LinkProof` is matched against.
    pub link: crate::link::initiator::PendingLink,
    /// What I knows of R's key; it decides whether M2 must carry R's part A.
    pub key: ResponderKey,
    /// The destination I acts for (§8).
    pub my_dest: Destination,
    /// The peer leg: M1 claims `my_dest` as a peer address (§6.4).
    pub claim: bool,
    /// When the `LinkRequest` was sent; the RTT of the upgrade starts from it.
    pub sent_at: Instant,
    /// No `LinkProof` within it ⇒ `failed_timeout`.
    pub lp_wait: Duration,
    /// TASK-592: the contact pair when the Link was asked on its rendezvous
    /// address; the upgrade then runs under the pair's secret, as the chat
    /// Link's does.
    pub pair: Option<crate::link::state::PairLink>,
}

/// TASK-595: a pair secret this node offered on `link_id`.
pub struct PairRekeyOffer {
    /// The Link the offer went on.
    pub link_id: [u8; 16],
    /// The offered secret.
    pub next: min_crypto::rendezvous::RendezvousSecret,
}

/// The node's upgrade state that does not live in a `LinkSession`: the
/// initiator's pending requests, each Link's stage crypto, and R's budgets.
/// `forget_link_satellites` clears a Link's flight (§5.3 item 6).
pub struct LinkPqEngine {
    /// The settings the engine was built with.
    pub settings: LinkPqSettings,
    /// I: upgrade `LinkRequest`s awaiting their `LinkProof`, by expected `link_id`.
    pub pending: HashMap<[u8; 16], PendingPqLink>,
    /// Each Link's upgrade in progress or in its M4 resends, by `link_id`.
    pub flights: HashMap<[u8; 16], Flight>,
    /// TASK-594, I: the Links this node upgrades under a throwaway identity
    /// instead of its own, by `link_id`. Such a Link shows no lane ticket
    /// and keeps none: a ticket would tie it to the Links this node opened
    /// under its own name.
    pub masks: HashMap<[u8; 16], std::sync::Arc<min_identity::PrivateIdentity>>,
    /// TASK-595, I: the pair secrets it offered and has no answer for yet,
    /// by contact. Gone with the Link the offer went on.
    pub rekeys: HashMap<[u8; ADDRESS_LEN], PairRekeyOffer>,
    anon: SlidingBudget<AnonKey>,
    anon_global: SlidingBudget<()>,
    peer: SlidingBudget<[u8; ADDRESS_LEN]>,
    known: SlidingBudget<[u8; ADDRESS_LEN]>,
    known_global: SlidingBudget<()>,
    /// R: tickets it issued, to the proved address of the initiator (§17.2).
    pub issued: ExpiringMap<[u8; LANE_TICKET_LEN], [u8; ADDRESS_LEN]>,
    /// I: the ticket each responder issued to it, by the responder's address.
    pub held: ExpiringMap<[u8; ADDRESS_LEN], [u8; LANE_TICKET_LEN]>,
}

impl LinkPqEngine {
    /// An engine with no upgrade in flight and every budget full.
    pub fn new(settings: LinkPqSettings) -> Self {
        Self {
            settings,
            pending: HashMap::new(),
            flights: HashMap::new(),
            masks: HashMap::new(),
            rekeys: HashMap::new(),
            anon: SlidingBudget::new(LINK_PQ_ANON_BUDGET_PER_WINDOW, LINK_PQ_ANON_BUDGET_WINDOW),
            anon_global: SlidingBudget::new(
                LINK_PQ_ANON_GLOBAL_PER_WINDOW,
                LINK_PQ_ANON_BUDGET_WINDOW,
            ),
            peer: SlidingBudget::new(LINK_PQ_PEER_BUDGET_PER_WINDOW, LINK_PQ_PEER_BUDGET_WINDOW),
            known: SlidingBudget::new(LINK_PQ_KNOWN_BUDGET_PER_WINDOW, LINK_PQ_KNOWN_BUDGET_WINDOW),
            known_global: SlidingBudget::new(
                LINK_PQ_KNOWN_GLOBAL_PER_WINDOW,
                LINK_PQ_KNOWN_BUDGET_WINDOW,
            ),
            issued: ExpiringMap::default(),
            held: ExpiringMap::default(),
        }
    }

    /// Whether this node upgrades at all: `accepted_versions` is not empty.
    pub fn enabled(&self) -> bool {
        self.settings.accepted != VersionSet::EMPTY
    }

    /// Spend one M1 of `budget`, or name the budget that refused it.
    /// `neighbour` keys the anonymous one, a TCP neighbour by its host
    /// ([`AnonKey`]); a take it grants then spends the node-wide ceiling, so
    /// one flooding hop spends at most its own quota of that too (§17.3).
    /// A known initiator spends its own quota, then the known lanes' ceiling.
    pub fn take_budget(
        &mut self,
        budget: Budget,
        neighbour: Option<TransportAddr>,
        now: Instant,
    ) -> Result<(), LinkPqFailure> {
        let (taken, refusal) = match budget {
            Budget::Anon => {
                if !self.anon.try_take(&AnonKey::of(neighbour), now) {
                    return Err(LinkPqFailure::BudgetAnon);
                }
                (
                    self.anon_global.try_take(&(), now),
                    LinkPqFailure::BudgetAnonGlobal,
                )
            }
            Budget::Peer(addr) => (self.peer.try_take(&addr, now), LinkPqFailure::BudgetPeer),
            Budget::Known(addr) => {
                if !self.known.try_take(&addr, now) {
                    return Err(LinkPqFailure::BudgetKnown);
                }
                (
                    self.known_global.try_take(&(), now),
                    LinkPqFailure::BudgetKnownGlobal,
                )
            }
        };
        if taken {
            Ok(())
        } else {
            Err(refusal)
        }
    }

    /// Both ends after a switch to `base` (§17.2): R keeps the ticket it
    /// issued to the initiator at `peer`, I keeps the one responder `peer`
    /// issued to it.
    pub fn note_lane_ticket(
        &mut self,
        role: crate::link::state::LinkRole,
        base: &[u8; 64],
        peer: [u8; ADDRESS_LEN],
        now: Instant,
    ) {
        let ticket = min_ratchet::link_upgrade::lane_ticket(base);
        match role {
            crate::link::state::LinkRole::Responder => self.issued.insert(ticket, peer, now),
            crate::link::state::LinkRole::Initiator => self.held.insert(peer, ticket, now),
        }
    }
}

impl Default for LinkPqEngine {
    /// The engine of the default `[link_pq]` config.
    fn default() -> Self {
        Self::new(LinkPqSettings::from_config(
            &crate::config::Config::default(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn hop(last: u16) -> Option<TransportAddr> {
        Some(TransportAddr::Udp {
            addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last),
            scope_id: 1,
        })
    }

    fn engine() -> LinkPqEngine {
        LinkPqEngine::new(LinkPqSettings {
            accepted: min_ratchet::link_upgrade::LINK_PQ_KNOWN_VERSIONS,
            separate_peer_budget: true,
            own_node: None,
            collects_unnamed: false,
        })
    }

    fn admissible() -> AdmissionFacts {
        AdmissionFacts {
            responder: true,
            upgrade_destination: true,
            enabled: true,
            has_tb: true,
            classical: true,
            carried_payload: false,
            identified: false,
            resources_in_flight: false,
            m1_len: min_ratchet::link_upgrade::M1_LEN as u16,
        }
    }

    /// §3.2 item 2, one condition at a time; the control admits.
    #[test]
    fn admission_needs_every_condition() {
        /// One row of the table below: the knob that turns a fact off and the
        /// verdict it must produce.
        type AdmissionCase = (fn(&mut AdmissionFacts), NotAdmitted);

        assert_eq!(admission(&admissible()), Ok(()));
        let with_claim = AdmissionFacts {
            m1_len: min_ratchet::link_upgrade::M1_WITH_CLAIM_LEN as u16,
            ..admissible()
        };
        assert_eq!(admission(&with_claim), Ok(()));
        let cases: [AdmissionCase; 9] = [
            (|f| f.responder = false, NotAdmitted::NotResponder),
            (
                |f| f.upgrade_destination = false,
                NotAdmitted::NotUpgradeDestination,
            ),
            (|f| f.enabled = false, NotAdmitted::Disabled),
            (|f| f.has_tb = false, NotAdmitted::NoTb),
            (|f| f.classical = false, NotAdmitted::NotClassical),
            (|f| f.carried_payload = true, NotAdmitted::CarriedPayload),
            (|f| f.identified = true, NotAdmitted::Identified),
            // Counterfactual 2 of the notes: without this condition an
            // ANNOUNCE is admitted over a transfer in flight.
            (
                |f| f.resources_in_flight = true,
                NotAdmitted::ResourcesInFlight,
            ),
            (|f| f.m1_len = 1605, NotAdmitted::BadM1Len),
        ];
        for (spoil, why) in cases {
            let mut f = admissible();
            spoil(&mut f);
            assert_eq!(admission(&f), Err(why));
        }
    }

    /// R's flight admitted at `at`, waiting for M1.
    fn flight_at(at: Instant) -> Flight {
        Flight {
            started: at,
            last_progress: at,
            m1_len: min_ratchet::link_upgrade::M1_LEN as u16,
            dest: None,
            needs_bundle: false,
            neighbour: None,
            stage: Stage::AwaitInit,
        }
    }

    /// TASK-375: a peer that never moves the upgrade fails it one silence
    /// window after the start, as before the window ran from the last step.
    #[test]
    fn a_silent_upgrade_times_out_one_window_after_the_start() {
        let t0 = Instant::now();
        let flight = flight_at(t0);
        let window = LINK_PQ_UPGRADE_DEADLINE;
        assert_eq!(flight.expired(t0 + window - Duration::from_millis(1)), None);
        assert_eq!(flight.expired(t0 + window), Some(LinkPqFailure::Timeout));
    }

    /// TASK-375: a step forward restarts the silence window; a step dated
    /// before the last one does not pull it back.
    #[test]
    fn a_step_forward_restarts_the_silence_window() {
        let t0 = Instant::now();
        let window = LINK_PQ_UPGRADE_DEADLINE;
        let mut flight = flight_at(t0);
        let step = t0 + Duration::from_secs(50);
        flight.note_progress(step);
        flight.note_progress(t0 + Duration::from_secs(10));
        assert_eq!(flight.expired(t0 + window), None, "the step moved it");
        assert_eq!(
            flight.expired(step + window - Duration::from_millis(1)),
            None
        );
        assert_eq!(flight.expired(step + window), Some(LinkPqFailure::Timeout));
    }

    /// TASK-375: steady steps keep the window open, never past the hard cap.
    #[test]
    fn steady_progress_ends_at_the_hard_cap() {
        let t0 = Instant::now();
        let cap = LINK_PQ_UPGRADE_HARD_CAP;
        let mut flight = flight_at(t0);
        let every = Duration::from_secs(10);
        let mut at = t0;
        while at + every < t0 + cap {
            at += every;
            flight.note_progress(at);
            assert_eq!(flight.expired(at), None, "{:?} in", at - t0);
        }
        flight.note_progress(t0 + cap - Duration::from_millis(1));
        assert_eq!(flight.expired(t0 + cap - Duration::from_millis(1)), None);
        assert_eq!(flight.expired(t0 + cap), Some(LinkPqFailure::Timeout));
    }

    /// TASK-375: a switched Link has no deadline, not even the hard cap.
    #[test]
    fn a_switched_link_never_expires() {
        let t0 = Instant::now();
        let mut flight = flight_at(t0);
        flight.stage = Stage::Done {
            version: 1,
            resends_left: 0,
            last_sent: t0,
        };
        assert_eq!(flight.expired(t0 + LINK_PQ_UPGRADE_HARD_CAP), None);
    }

    /// §6.4 and decision Q1: the anonymous budget is per previous hop.
    /// A flooding neighbour spends its own window; another hop still gets
    /// all of its own. Counterfactual 6 (one node-wide budget) turns the
    /// second hop's first take red.
    #[test]
    fn anonymous_budget_is_kept_per_neighbour() {
        let mut engine = engine();
        let now = Instant::now();
        for _ in 0..LINK_PQ_ANON_BUDGET_PER_WINDOW {
            assert!(engine.take_budget(Budget::Anon, hop(1), now).is_ok());
        }
        assert!(engine.take_budget(Budget::Anon, hop(1), now).is_err());
        for _ in 0..LINK_PQ_ANON_BUDGET_PER_WINDOW {
            assert!(engine.take_budget(Budget::Anon, hop(2), now).is_ok());
        }
        // The window slides: a full window later hop 1 has its budget back.
        let later = now + LINK_PQ_ANON_BUDGET_WINDOW;
        assert!(engine.take_budget(Budget::Anon, hop(1), later).is_ok());
    }

    fn tcp(addr: &str) -> Option<TransportAddr> {
        Some(TransportAddr::Tcp(addr.parse().unwrap()))
    }

    /// Spends `from`'s whole anonymous window and reports whether `other`
    /// still gets an M1 in the same instant.
    fn other_after_spent(from: Option<TransportAddr>, other: Option<TransportAddr>) -> bool {
        let mut engine = engine();
        let now = Instant::now();
        for _ in 0..LINK_PQ_ANON_BUDGET_PER_WINDOW {
            assert!(engine.take_budget(Budget::Anon, from, now).is_ok());
        }
        assert!(engine.take_budget(Budget::Anon, from, now).is_err());
        engine.take_budget(Budget::Anon, other, now).is_ok()
    }

    /// TASK-145: the source port is the sender's to choose, so a TCP hop is
    /// keyed by its host. Another socket of the same host is refused; another
    /// host keeps its own window.
    #[test]
    fn tcp_sockets_of_one_host_share_the_anonymous_budget() {
        assert!(!other_after_spent(
            tcp("203.0.113.7:40000"),
            tcp("203.0.113.7:40001")
        ));
        assert!(other_after_spent(
            tcp("203.0.113.7:40000"),
            tcp("203.0.113.8:40000")
        ));
    }

    /// An IPv6 subscriber holds a /64, so the host key is the /64: any
    /// address inside it is the same hop, the next /64 is another one.
    #[test]
    fn an_ipv6_tcp_hop_is_keyed_by_its_64_prefix() {
        assert!(!other_after_spent(
            tcp("[2001:db8:1:2::1]:40000"),
            tcp("[2001:db8:1:2:ffff::9]:40001"),
        ));
        assert!(other_after_spent(
            tcp("[2001:db8:1:2::1]:40000"),
            tcp("[2001:db8:1:3::1]:40000")
        ));
    }

    /// A dual-stack listener reports an IPv4 client as `::ffff:a.b.c.d`.
    /// Read as IPv6, every such client would fall into one /64 and share one
    /// window; the mapped address is the IPv4 host it names.
    #[test]
    fn an_ipv4_mapped_tcp_hop_is_its_ipv4_host() {
        assert!(!other_after_spent(
            tcp("[::ffff:203.0.113.7]:40000"),
            tcp("203.0.113.7:40001")
        ));
        assert!(other_after_spent(
            tcp("[::ffff:203.0.113.7]:40000"),
            tcp("[::ffff:203.0.113.8]:40000")
        ));
    }

    /// The peer budget is its own axis: a spent anonymous window of the same
    /// hop does not touch it.
    #[test]
    fn peer_budget_is_separate_from_the_anonymous_one() {
        let mut engine = engine();
        let now = Instant::now();
        while engine.take_budget(Budget::Anon, hop(1), now).is_ok() {}
        let p = [0x50; ADDRESS_LEN];
        for _ in 0..LINK_PQ_PEER_BUDGET_PER_WINDOW {
            assert!(engine.take_budget(Budget::Peer(p), hop(1), now).is_ok());
        }
        assert!(engine.take_budget(Budget::Peer(p), hop(1), now).is_err());
        assert!(engine
            .take_budget(Budget::Peer([0x51; ADDRESS_LEN]), hop(1), now)
            .is_ok());
    }

    /// Revision 6: a bad claim is anonymous, like an unverifiable one; only a
    /// verified claim reaches the peer budget, and only when it is kept
    /// separately.
    #[test]
    fn only_a_verified_claim_spends_the_peer_budget() {
        let p = [0x50; ADDRESS_LEN];
        assert_eq!(budget_of(None, true), Budget::Anon);
        assert_eq!(
            budget_of(Some((ClaimVerdict::Unverifiable, p)), true),
            Budget::Anon
        );
        assert_eq!(budget_of(Some((ClaimVerdict::Bad, p)), true), Budget::Anon);
        assert_eq!(
            budget_of(Some((ClaimVerdict::Verified, p)), true),
            Budget::Peer(p)
        );
        assert_eq!(
            budget_of(Some((ClaimVerdict::Verified, p)), false),
            Budget::Anon
        );
    }

    /// §17.3: many hops, each inside its own quota, still meet the
    /// node-wide ceiling. Control: the ceiling's worth passes; the next M1,
    /// from a fresh hop with its whole quota, is refused by the ceiling.
    #[test]
    fn the_anonymous_ceiling_holds_across_neighbours() {
        let mut engine = engine();
        let now = Instant::now();
        let hops = LINK_PQ_ANON_GLOBAL_PER_WINDOW / LINK_PQ_ANON_BUDGET_PER_WINDOW;
        for h in 0..hops {
            for _ in 0..LINK_PQ_ANON_BUDGET_PER_WINDOW {
                assert!(engine.take_budget(Budget::Anon, hop(h as u16), now).is_ok());
            }
        }
        assert_eq!(
            engine.take_budget(Budget::Anon, hop(0xffff), now),
            Err(LinkPqFailure::BudgetAnonGlobal)
        );
        // The neighbour's own refusal is still named as its own.
        assert_eq!(
            engine.take_budget(Budget::Anon, hop(0), now),
            Err(LinkPqFailure::BudgetAnon)
        );
        let later = now + LINK_PQ_ANON_BUDGET_WINDOW;
        assert!(engine.take_budget(Budget::Anon, hop(0xffff), later).is_ok());
    }

    /// §17.3: a known initiator spends its own budget, untouched by an
    /// anonymous flood, and runs out of it on its own.
    #[test]
    fn the_known_budget_is_its_own_axis() {
        let mut engine = engine();
        let now = Instant::now();
        while engine.take_budget(Budget::Anon, hop(1), now).is_ok() {}
        let k = [0x60; ADDRESS_LEN];
        for _ in 0..LINK_PQ_KNOWN_BUDGET_PER_WINDOW {
            assert!(engine.take_budget(Budget::Known(k), hop(1), now).is_ok());
        }
        assert_eq!(
            engine.take_budget(Budget::Known(k), hop(1), now),
            Err(LinkPqFailure::BudgetKnown)
        );
        assert!(engine
            .take_budget(Budget::Known([0x61; ADDRESS_LEN]), hop(1), now)
            .is_ok());
    }

    /// §17.3: many known initiators, each inside its own quota, still meet
    /// the known lanes' ceiling — a ticket costs one anonymous upgrade, so
    /// identities are cheap. Control: the ceiling's worth passes.
    #[test]
    fn the_known_ceiling_holds_across_initiators() {
        let mut engine = engine();
        let now = Instant::now();
        let initiators = LINK_PQ_KNOWN_GLOBAL_PER_WINDOW / LINK_PQ_KNOWN_BUDGET_PER_WINDOW;
        for i in 0..initiators {
            for _ in 0..LINK_PQ_KNOWN_BUDGET_PER_WINDOW {
                let addr = [i as u8; ADDRESS_LEN];
                assert!(engine.take_budget(Budget::Known(addr), hop(1), now).is_ok());
            }
        }
        let fresh = Budget::Known([0xee; ADDRESS_LEN]);
        assert_eq!(
            engine.take_budget(fresh, hop(1), now),
            Err(LinkPqFailure::BudgetKnownGlobal)
        );
        assert_eq!(
            engine.take_budget(Budget::Known([0; ADDRESS_LEN]), hop(1), now),
            Err(LinkPqFailure::BudgetKnown)
        );
        assert!(engine.take_budget(Budget::Anon, hop(1), now).is_ok());
        let later = now + LINK_PQ_KNOWN_BUDGET_WINDOW;
        assert!(engine.take_budget(fresh, hop(1), later).is_ok());
    }

    /// §17.2: R and I file the same ticket under what each will look it up
    /// by — R by the ticket, I by the responder's address.
    #[test]
    fn both_roles_file_the_ticket_of_one_base() {
        use crate::link::state::LinkRole;
        let mut engine = engine();
        let now = Instant::now();
        let base = [7u8; 64];
        let (i_addr, r_addr) = ([0x70; ADDRESS_LEN], [0x71; ADDRESS_LEN]);
        engine.note_lane_ticket(LinkRole::Responder, &base, i_addr, now);
        engine.note_lane_ticket(LinkRole::Initiator, &base, r_addr, now);
        let ticket = *engine.held.get(&r_addr, now).expect("I holds a ticket");
        assert_eq!(engine.issued.get(&ticket, now), Some(&i_addr));
        assert_eq!(ticket, min_ratchet::link_upgrade::lane_ticket(&base));
    }

    /// §17.2: a ticket lives its lifetime and no longer; the map never holds
    /// more than its ceiling, and at the ceiling the oldest goes first.
    #[test]
    fn tickets_expire_and_the_map_is_bounded() {
        let mut map: ExpiringMap<u32, u32> = ExpiringMap::default();
        let now = Instant::now();
        map.insert(0, 0, now);
        assert_eq!(
            map.get(&0, now + LANE_TICKET_TTL - Duration::from_secs(1)),
            Some(&0)
        );
        assert_eq!(map.get(&0, now + LANE_TICKET_TTL), None);
        assert!(map.is_empty(), "an expired entry is dropped on read");

        for k in 0..LANE_TICKETS_MAX as u32 {
            map.insert(k, k, now + Duration::from_millis(u64::from(k)));
        }
        assert_eq!(map.len(), LANE_TICKETS_MAX);
        let last = now + Duration::from_secs(10);
        map.insert(u32::MAX, 1, last);
        assert_eq!(map.len(), LANE_TICKETS_MAX);
        assert_eq!(map.get(&0, last), None, "the oldest was evicted");
        assert_eq!(map.get(&1, last), Some(&1));
        assert_eq!(map.get(&u32::MAX, last), Some(&1));
    }

    #[test]
    fn resend_period_is_twice_the_rtt_with_a_floor() {
        let floor = Duration::from_secs(1);
        assert_eq!(resend_period(None, floor), floor);
        assert_eq!(resend_period(Some(0.1), floor), floor);
        assert_eq!(resend_period(Some(2.0), floor), Duration::from_secs(4));
        assert_eq!(resend_period(Some(f64::NAN), floor), floor);
    }

    /// TASK-601: M4 resends double their period, so the last one goes
    /// 1 + 2 + 4 + 8 + 16 = 31 s after M4 at the floor, past a 20 s break.
    #[test]
    fn m4_resends_double_their_period() {
        let gaps: Vec<u64> = (0..LINK_PQ_DONE_RESENDS)
            .rev()
            .map(|left| done_resend_period(None, left + 1).as_secs())
            .collect();
        assert_eq!(gaps, [1, 2, 4, 8, 16]);
        assert_eq!(
            done_resend_period(Some(2.0), LINK_PQ_DONE_RESENDS),
            Duration::from_secs(4)
        );
        assert_eq!(done_resend_period(Some(1e19), 1), Duration::MAX);
    }

    /// TASK-206: the RTT comes from the peer's LRRTT; one past `Duration`'s
    /// range must not panic the node loop.
    #[test]
    fn a_peer_rtt_past_the_duration_range_saturates() {
        let floor = Duration::from_secs(1);
        assert_eq!(resend_period(Some(1e19), floor), Duration::MAX);
        assert_eq!(resend_period(Some(f64::MAX), floor), Duration::MAX);
    }
}
