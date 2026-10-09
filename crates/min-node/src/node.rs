// SPDX-License-Identifier: Apache-2.0
//! The single event loop `node_loop<T: Transport>` for all transports.
//!
//! Replaces the duplicated `run_server` (TCP) and `run_auto` (AutoInterface multicast)
//! in `min-cli`. New transports (BLE in Step 6) add only an impl of `Transport`.

use min_identity::ADDRESS_LEN;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use min_packet::{DataPacket, PathRequest};
use min_path::PathTable;
use min_transport::{IncomingPacket, Transport, TransportAddr, TransportEvent};
use rand::RngExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::announce_rate::{AnnounceRateLimiter, AnnounceVerifyBudget, IncomingPerSourceLimiter};
use crate::clock::Clock;
use crate::config::{Config, PathfinderConfig, TransportMode, PATH_GC_INTERVAL_SECS};
use crate::events::{NodeCommand, NodeEvent, SendStatus};
use crate::handlers::{
    build_path_response_announce, build_self_announce, handle_incoming_announce,
    handle_incoming_data_paired, handle_incoming_link_data, handle_incoming_link_request,
    handle_incoming_proof, warm_up_path_table,
};
use crate::link_state::{self, LinkRegistry, WATCHDOG_MAX_SLEEP};
use crate::pathfinder::random_tag;
use crate::pq_bundle_session::{
    bind_verified_part_a, bind_verified_part_b, build_own_part_a, is_pq_bundle_part_a_payload,
    is_pq_bundle_part_b_payload, pq_readiness, seal_split_request, serves_prekey, BundleBindError,
    BundlePull, BundlePullPhase, PqReadiness, PullIntent,
};
use crate::ratchet_session::{
    is_ratchet_context, wrap_for_ratchet, RatchetAction, RatchetRegistry,
};
use crate::relay::{
    prepare_relayed_data, prepare_relayed_path_request, relay_announce, relay_link_proof,
    relay_link_request, relay_proof, AnnounceRelay, LinkProofRelay, LinkRequestRelay, LinkSide,
    LinkTransit, ProofRelay, ProofTransit, RelayState,
};
use crate::resource_session::{is_resource_context, ResourceLinkContext};
use min_packet::ProofKind;
use min_ratchet::pq_bundle::PqBundleWant;

mod bundle_relay;
mod channel;
mod client_channel;
mod command;
mod event_sink;
mod metrics;
mod peer_channel;
mod peer_sync;
#[cfg(test)]
mod pn_card_guard;
mod pq_upgrade;
mod prop_offer;
mod recv;
mod recv_announce;
mod recv_data;
mod recv_link;
mod recv_link_proof;
mod recv_pair;
mod recv_resource;
mod ticks;

use command::{handle_command, on_command};
use event_sink::emit;
pub use event_sink::EventSink;
pub use metrics::{Metrics, MetricsSnapshot};
use recv::{on_path_request, on_proof};
use recv_announce::{on_announce, request_node_path_at_start};
use recv_data::{on_link_data, on_nonlink_data, on_ratchet_data};
use recv_link::{on_link_request, on_preauth_fragment};
use recv_link_proof::on_link_proof;
use recv_resource::on_resource_data;
use ticks::{
    on_announce_tick, on_ephemeral, on_group_pending, on_kp_req_retry, on_nonce_persist,
    on_outbox_tick, on_pair_prune, on_path_gc, on_path_retry, on_prekey_rotation, on_proof_gc,
    on_resource_watchdog, on_secure_flush, on_sync_debt, on_watchdog,
};

/// One waiter on path resolution: a channel post waits until
/// the shared destination resolves (Phase 3b plan, Risk #2).
struct PathWaiter {
    send_id: String,
    outbox_id: i64,
    /// TASK-188, TASK-170 §7.1: the post's signed LXMF, kept in its row
    /// too; it goes through the funnel once the path resolves.
    post: Vec<u8>,
}

/// PQ-BODY-1 P1b: a 1-1 LXMF message waiting for an Established secure MLS session
/// (default flip: the 1-1 body goes via secure, NOT opportunistic). We keep the
/// plaintext parameters in memory — MLS ciphertext cannot be persisted for replay
/// (ratchet advance per encrypt). `outbox_id` = a row with an EMPTY payload,
/// promoted to `in_flight` (durability + UI history); on restart the startup
/// replay sees an empty payload → `mark_dead` (fail-closed: it NEVER goes out
/// opportunistically). It is flushed on the [`SECURE_FLUSH_TICK_MS`] tick when
/// `is_established`; establish-timeout ([`SECURE_SEND_ESTABLISH_TTL`]) →
/// `Failed` + outbox `mark_dead`.
/// `NODE-HELPERS-TAKE-TOO-MANY-ARGUMENTS`: the body of an outgoing 1-1 message in the
/// form in which it arrives from the command layer. Eight fields travelled scattered
/// through three signatures in a row and always together — here they are one argument.
///
/// This is NOT a clone of [`PendingSecureSend`], although the sets of fields overlap:
/// that one has no addressee (it is the key of the queue map), but it has queue state
/// (`outbox_id`, `enqueued_at`, `wire_ts`) that the request does not yet have and cannot
/// have — the queue row is created after the request itself.
struct SendRequest {
    send_id: String,
    recipient_hash: [u8; ADDRESS_LEN],
    title: Vec<u8>,
    content: Vec<u8>,
    ttl_secs: Option<u32>,
    reply_quote: Option<String>,
    image: Option<(String, Vec<u8>)>,
    files: Vec<(String, Vec<u8>)>,
}

struct PendingSecureSend {
    send_id: String,
    outbox_id: i64,
    title: Vec<u8>,
    content: Vec<u8>,
    ttl_secs: Option<u32>,
    reply_quote: Option<String>,
    image: Option<(String, Vec<u8>)>,
    files: Vec<(String, Vec<u8>)>,
    enqueued_at: tokio::time::Instant,
    /// MSGR-DELIVERY: the LXMF wire timestamp fixed when enqueued. The same one is used
    /// on EVERY send attempt — otherwise a retry would build a different wire, with another hash,
    /// and the ACK for the earlier one would no longer find the row. It also goes into
    /// `lxmf_timestamp_f64`
    /// (the read-receipt cursor).
    wire_ts: f64,
}

/// A pending path resolution for one destination. Phase 3d: several concurrent
/// `send_lxmf` calls to ONE unknown dest share one path
/// resolution — a single in-flight PathRequest and a shared retry clock.
/// Attaching a new waiter does NOT re-broadcast the PR and does NOT reset
/// `attempt`/`phase` (otherwise the second send would overwrite the first — a bug before 3d).
struct PendingResolve {
    waiters: Vec<PathWaiter>,
    /// Number of the current attempt (0-indexed). Incremented on retry before sending.
    attempt: u32,
    phase: PathPhase,
}

/// The `PendingResolve` phase. Each phase carries the moment of the timer's next action —
/// the state machine does not need separate `last_sent_at` fields.
enum PathPhase {
    /// PathRequest sent, waiting for AnnounceReceived until `deadline`.
    AwaitingResponse { deadline: tokio::time::Instant },
    /// The previous PR expired, waiting for `retry_at` before the next attempt.
    Grace { retry_at: tokio::time::Instant },
}

/// `PKT-F10d` **G1**: a Link to a propagation node, brought up by the CLIENT in order to
/// "fetch my mail".
///
/// `PKT-F10d` **G1**: an open request on a live sync Link (a minimal
/// `outstanding_requests`, now with a timeout too — see `response_wait`).
///
/// One slot, not a map: the sync is strictly sequential — the list, then the bodies.
/// A response with a foreign `request_id` is discarded, otherwise a late response to an earlier
/// request would restart the phase.
struct SyncLinkState {
    my_dest: [u8; ADDRESS_LEN],
    /// `request_id` of the request whose response we are waiting for.
    awaiting: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    /// `PKT-F10d-G1-SYNC-NO-TIMEOUT`: when [`Self::awaiting`] went out on the air.
    /// Updated on each phase (list → bodies): the sync is sequential, and we always
    /// wait for exactly one open request.
    awaiting_since: tokio::time::Instant,
    /// `PKT-F10d-G1-SYNC-NO-TIMEOUT`: how long to wait for the response before declaring
    /// `Failed`.
    ///
    /// The value is the same as the one waited for the Link upgrade to this same node
    /// (`link_budget::link_proof_wait`): the distance is the same, and the response to a
    /// REQUEST is the same round trip, just over an already-open Link. A new constant
    /// cannot be introduced here — there is nothing to measure it with, and an invented number
    /// would diverge from the LP window at the first change of `PKT-F16`.
    response_wait: Duration,
    /// `PKT-F10d-G1-SYNC-CAP`: the `transient_id`s already requested in this sync.
    ///
    /// The node advances the page (it excludes what is already flying over the Link), but
    /// one client cannot rely on this: an OLD node does not know the filter and
    /// will return the same page on a repeated `List`. Without this set a client would
    /// request the same bodies round after round; with it, a round that brought not a
    /// single new id honestly ends the sync.
    requested: HashSet<[u8; crate::propagation_sync::TRANSIENT_ID_LEN]>,
    /// How many CONTINUATION pages have been requested — against
    /// [`crate::propagation_sync::MAX_SYNC_ROUNDS`]. It is counted where the continuation
    /// is sent, not where the list is parsed: the arm is chosen by the `op` in the node's
    /// response, and a counter living in a foreign arm
    /// the node could not advance at all.
    list_rounds: u32,
    /// The last page came back FULL (`= MAX_SYNC_IDS`) ⇒ the node may have a continuation,
    /// and after the bodies it is worth asking again. An incomplete page means
    /// "the queue is exhausted", and an extra round trip is not needed.
    more_expected: bool,
    /// `SYNC-IDENTIFY-RETRY`: the last `SyncRequest` sent on the air — needed so that on
    /// `SyncStatus::NoIdentity` exactly THE SAME request is repeated, rather than replaying
    /// the sync from the start. `None` until the first [`send_sync_request`].
    last_request: Option<crate::propagation_sync::SyncRequest>,
    /// `SYNC-IDENTIFY-RETRY`: LINKIDENTIFY has already been re-sent once on this
    /// Link. It targets the loss of the identify packet ITSELF (the node learned nothing),
    /// not a repeated refusal from a node that already knows us — a second
    /// `NoIdentity` after the retry ends the sync as `Failed`, as before.
    identify_retried: bool,
}

/// R4b-integ: the **floor** of the wait window for `LinkProof` for an initiated Link.
/// Lesson of G1/G2 live_links — without GC the pending records would accumulate
/// against an unreachable peer. A config extraction = YAGNI (advisor).
///
/// `PKT-F16`: this is no longer the whole budget but its lower bound. The actual
/// window is computed by [`crate::link_budget::link_proof_wait`] from the distance to the
/// addressee.
const RESOURCE_LINK_TTL_BASE: Duration = Duration::from_secs(10);

/// A-S4c2: an outgoing direct Link initiated under the PQXDH→MLS handshake.
struct PendingRatchetLink {
    pending: crate::link_initiator::PendingLink,
    peer_dest_hash: [u8; ADDRESS_LEN],
    created_at: tokio::time::Instant,
    /// A-S1 S3c: `Some` ⇒ restore mode (the initiator holds a persisted session,
    /// LP→`restore_established` without BUNDLE). `None` ⇒ vanilla (BUNDLE handshake).
    /// On RATCHET_LINK_TTL expiry, restore-pending falls back to a fresh
    /// vanilla init (the responder gave no match → silent drop → no LP).
    restore: Option<crate::client_channel::RatchetResume>,
    /// §16.5 D5: the key M2 is checked against on the LP's upgrade, read
    /// before the LR went out.
    key: min_ratchet::link_upgrade::ResponderKey,
    /// SIM-FIND-9: the wire bytes of the sent LR — for an immediate re-send
    /// on the announce of the returning peer (otherwise we waited RATCHET_LINK_TTL ≈ 9.3s
    /// of lag). A duplicate LR is safe: the responder is idempotent (SIM-FIND-4).
    lr_wire: Vec<u8>,
    /// When the LR last went out on the air (init / announce re-send /
    /// backoff retransmit).
    last_lr_sent: tokio::time::Instant,
    /// SIM-FIND-6: how many backoff retransmits have already been made (see
    /// [`lr_retransmit_due`]). The announce re-send (SIM-FIND-9) does NOT increment.
    attempts: u32,
    /// `PKT-F16`: how long we wait for the LP from this addressee specifically —
    /// [`crate::link_budget::link_proof_wait`] from its distance in hops.
    lp_wait: Duration,
}

/// A-S4c2: the **floor** of the LP wait window for a ratchet Link. Symmetric to
/// [`RESOURCE_LINK_TTL_BASE`], and for the same reason a floor, not the whole budget
/// (`PKT-F16`): the actual window is [`crate::link_budget::link_proof_wait`].
const RATCHET_LINK_TTL_BASE: Duration = Duration::from_secs(10);

/// SIM-FIND-9: the minimum gap between announce-triggered re-sends of one in-flight
/// LR (a single wave of announces arrives as copies through several neighbours — we do
/// not spam). INVARIANT: strictly MORE than `relay::SAME_HOPS_RELAY_GAP` (500ms),
/// otherwise relay dedup would eat the re-send (guarded by
/// `same_hops_gap_is_under_shortest_retransmit`).
const LR_ANNOUNCE_RESEND_MIN_GAP: Duration = Duration::from_millis(600);

/// ANNOUNCE-A5: how many opportunistic sends we hold per addressee while
/// its bundle is being fetched. The first contact is a handful of messages (kp_req,
/// Welcome, the first app message of a group); the ceiling is needed so the queue does not
/// grow if the bundle never arrives.
pub const MAX_BLOCKED_SENDS_PER_PEER: usize = 8;

/// `QUEUE-3`: how many ADDRESSEES we hold in the queue of held messages simultaneously.
///
/// The depth per peer was bounded from the very start (`MAX_BLOCKED_SENDS_PER_PEER`),
/// but the number of peers was not — so the real bound of the map was
/// `8 × |addressees| × frame size`. The same defect as `QUEUE-1`, one floor up.
/// The addressees of our own fan-out (roster, group) land here,
/// so 64 is "two large groups at once", with margin over the measured
/// ceiling of the Welcome (~32 members, `GROUP-WIRE-RESOURCE-CUT`).
pub const MAX_BLOCKED_SEND_PEERS: usize = 64;

/// `A5-OPPORTUNISTIC-HOLD-LIMITS`: how often the engine of held INCOMING messages
/// re-checks whether the sender's card has arrived.
///
/// Not the tick period in which it lives (`PATH_RETRY_TICK_MS` = 500 ms), but its own
/// floor: each pass costs `pq_readiness` per held message, while we wait for an
/// event with a period of 240 s. A binding that HAS ALREADY happened is handled not
/// here, but in the `PqBundleBound` arm — instantly.
const HELD_INBOUND_DRIVE_INTERVAL: Duration = Duration::from_secs(2);

/// `A5-OPPORTUNISTIC-HOLD-LIMITS`: how long we wait for the addressee's bundle before
/// declaring the sends held for it lost.
///
/// Loss of the path already cleans the map (`PqReadiness::Unknown` in
/// [`drive_blocked_sends`]), but "the path exists and there is no bundle" never ended:
/// the pull dies by `PQ_BUNDLE_PULL_TTL` (30 s) and is started again at once — and so on
/// until the end of the process, at the air's expense.
///
/// The value is taken from the work for which the queue exists: the first contact
/// lives `PENDING_INVITE_TTL_MS` (1 h), after which the invitation is declared failed.
/// The queue must not outlive what it carries.
///
/// TASK-240 (decision 2026-10-05): the term runs from the first hold, not
/// from the last progress of the pull, unlike `NeedsBundle` (`pair_wait`).
/// - What it carries does not outlive the hour. A held Welcome is sealed to
///   the newcomer's KeyPackage, whose private half is kept from eviction for
///   exactly `PENDING_INVITE_TTL_MS` after minting (the mint budget in
///   `GroupRegistry`, `KP-POOL-EVICTION-KILLS-PENDING-INVITE`); past it the
///   Welcome may no longer open.
/// - Progress is set by the far side: bytes of its bundle reply move it
///   (`BundlePull::note_progress`), so a peer trickling them would hold one
///   of the `MAX_BLOCKED_SEND_PEERS` slots for as long as it likes.
///
/// A join slower than this is the storage node's budget, not this term.
const BLOCKED_SEND_TTL: Duration =
    Duration::from_millis(crate::group_session::PENDING_INVITE_TTL_MS as u64);

/// `QUEUE-3`: how many addressees we hold in the fast RAM queue of 1-1 messages awaiting an
/// Established session.
///
/// The only node map holding **plaintext bodies** (`title`/`content`/
/// attachments — before encryption). The risk was named in the doc comment of
/// `SECURE_SEND_ESTABLISH_TTL` and never entered as a row.
///
/// The ceiling is safe, and this is MEASURED, not assumed: the durable outbox row
/// is written BEFORE the RAM enqueue (together with `msg_hash`), so
/// eviction costs latency — the message goes out by the slow path via
/// `outbox_tick`, but not the message itself. Exactly the same is already done by the
/// existing `SECURE_SEND_ESTABLISH_TTL` eviction.
const MAX_PENDING_SECURE_SEND_PEERS: usize = 64;

/// `QUEUE-3`: the depth of the fast queue per ONE addressee. It holds plaintext,
/// so it is narrower than the number of addressees: correspondence with a single interlocutor,
/// while the session is being established, is a handful of messages, not a hundred.
const MAX_PENDING_SECURE_SEND_PER_PEER: usize = 16;

/// ANNOUNCE-A5: how often to repeat `kp_req` for an unclosed invitation.
///
/// Five seconds — not "just in case", but the yardstick of the first contact: it now
/// starts with a PQ bundle pull (Link + ~6.9 KB as a Resource), and until its
/// end the addressee cannot verify our signature. Less — the repeat would go
/// into a pull still under way; more — creating the group would look
/// hung. The upper bound of attempts is `PENDING_INVITE_TTL_MS` (1 h), after which
/// `GroupMemberInviteFailed` follows.
const KP_REQ_RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// `A5-PULL-STARTS-ON-A-TIMER`: the floor between two adjacent starts of a pull
/// over the queue of held sends.
///
/// **This is not a polling period.** The arm is enabled only when `blocked_sends`
/// has an addressee for which a pull is NOT yet running
/// ([`blocked_send_needs_pull`]), and it switches off as soon as the pull starts: at
/// rest the queue is empty, the timer is not polled, and the node does not wake at all.
/// The value works as a lower bound between starts, not as a frequency of
/// wake-ups.
///
/// **Why a separate engine and not cutting down [`KP_REQ_RETRY_INTERVAL`].**
/// The cost of cutting down was measured and recorded on the constant itself (`SIM-FIND-13-S3`:
/// the repeat would go into a pull still under way). The measurement `docs/e2e-convergence.md`
/// §5 decomposed the lever: the counterfactual arms CFPULL and CFTICK gave ONE result, although
/// they differed in the `kp_req` retransmit frequency — so the gain comes entirely from
/// the early start of the pull, and the repeat frequency has nothing to do with it. Therefore
/// it is not touched here.
const BLOCKED_SEND_PULL_KICK: Duration = Duration::from_millis(100);

/// SIM-FIND-6: the base of the LR retransmit backoff (1s/2s/4s, sum 7s <
/// [`RATCHET_LINK_TTL_BASE`]=10s — all attempts inside the LP window). An establishment
/// chain without a retransmit lost the session over 10-30s from one dropped LR/LP
/// (the LP is cured by the same re-LR: the responder is idempotent, SIM-FIND-4). INVARIANT:
/// strictly MORE than `relay::SAME_HOPS_RELAY_GAP` (500ms) — see there as well.
///
/// `PKT-F16`: the schedule does NOT scale with hops, only the window. The LR has no
/// retransmit at all in RNS, there is nowhere to take the value from, and extra packets on a
/// clogged scene are measured harm (`SIM-FIND-13-S3`: "die early and cheap"
/// against "die late and expensive"). A distant peer gets more TIME, not more
/// transmissions. The invariant "the backoff fits into the window at any
/// distance" is guarded by
/// `link_budget::tests::lr_retransmit_budget_fits_any_distance`.
pub(crate) const RATCHET_LR_RETRANSMIT_BASE: Duration = Duration::from_secs(1);
/// SIM-FIND-6: the maximum number of LR retransmits per pending Link.
const RATCHET_LR_MAX_ATTEMPTS: u32 = 3;

/// SIM-FIND-6: whether it is time to retransmit the LR. Exponential backoff:
/// attempt N (0-based) goes out after `BASE << N` following the previous send.
fn lr_retransmit_due(
    now: tokio::time::Instant,
    last_sent: tokio::time::Instant,
    attempts: u32,
) -> bool {
    attempts < RATCHET_LR_MAX_ATTEMPTS
        && now.saturating_duration_since(last_sent)
            >= RATCHET_LR_RETRANSMIT_BASE * (1u32 << attempts)
}

/// `PKT-F6b`: the initiator's handshake RTT = how much time passed since our LR went out.
///
/// The axis — `tokio::time::Instant`, the same one on which the marks
/// `last_lr_sent` / `created_at` of pending records stand (under the simulator these are
/// the virtual clock of the paused runtime, in production the system monotonic ones).
/// Mixing it with `clock.now()` is not allowed: under `Clock::Virtual` the values
/// coincide, but under `Real` these are different calls to the same clocks, and
/// subtracting one from the other is an invitation to error at the next edit.
fn handshake_rtt_secs(lr_sent: tokio::time::Instant) -> f64 {
    tokio::time::Instant::now()
        .saturating_duration_since(lr_sent)
        .as_secs_f64()
}

/// `PKT-F6b`: close the initiator's establish — record the measured RTT in the session
/// and hand it to the peer in an LRRTT packet (`Link.py:440`).
///
/// **Why a function and not six inlines:** before this change LRRTT existed in
/// exactly one place — on the PQ Link branch (`PqDispatch::FinishAndEstablish`),
/// which has no production entry (`PKT-F4`). That is, the mechanism was written,
/// covered by docs and DID NOT WORK: `lrrtt` = 0 transmissions in all 27 scenes
/// of the simulator (`SIM-COVERAGE-MATRIX`), and the link RTT stayed unknown
/// ALWAYS, which is why the Resource ARQ everywhere took the conservative
/// `ASSUMED_RTT` constant instead of `2·RTT`. There are **six** initiator establish
/// sites (the last one was added by `b1eaa8f`); a second copy of the inline would diverge
/// from the others silently, and the sixth — silently and unnoticed.
///
/// The responder deliberately does not enter here: it receives the RTT from the incoming
/// LRRTT (`handlers.rs`, the `LRRTT_CONTEXT` arm); it cannot measure it itself.
async fn note_and_send_link_rtt<T: Transport>(
    transport: &T,
    link_id: [u8; 16],
    rtt_secs: f64,
    state: &mut NodeLoopState,
) {
    if !state.link_registry.note_rtt(&link_id, rtt_secs) {
        return;
    }
    let Some(dk) = state.link_registry.derived_key(&link_id) else {
        return;
    };
    let pkt = link_state::build_lrrtt_packet(link_id, &dk, rtt_secs);
    let _ = transport.broadcast(pkt.to_bytes()).await;
    tracing::debug!(
        link_id = %hex::encode(link_id),
        rtt_s = rtt_secs,
        "LRRTT sent (initiator → responder)"
    );
}

/// MSGR-DELIVERY (SIM-FIND-8): the reliable delivery policy of 1-1, assembled once
/// from the `[outbox]` config section and threaded through the send path. A separate type
/// instead of two `i64` parameters in signatures that are already long — and so that
/// the deadline arithmetic lives in one place rather than smeared over the call sites.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DeliveryPolicy {
    /// How long we wait for a delivery ACK before counting the send as lost.
    unacked_deadline_ms: i64,
    /// How long a message lives in the queue before an honest "not delivered".
    queue_ttl_ms: i64,
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: after how many unanswered
    /// retries the message additionally goes out to a propagation node.
    offline_handoff_after_attempts: u32,
    /// `DELIVERY-REDRIVE-POLICY`: what a peer's announce does to its queue.
    redrive_on_announce: crate::config::RedriveOnAnnounce,
}

impl DeliveryPolicy {
    pub(crate) fn from_config(c: &crate::config::OutboxConfig) -> Self {
        Self {
            unacked_deadline_ms: (c.unacked_deadline_secs as i64).saturating_mul(1000),
            queue_ttl_ms: (c.queue_ttl_secs as i64).saturating_mul(1000),
            offline_handoff_after_attempts: c.offline_handoff_after_attempts,
            redrive_on_announce: c.redrive_on_announce,
        }
    }

    /// The moment after which silence counts as the loss of the send.
    fn ack_deadline_at(&self, now_ms: i64) -> i64 {
        now_ms.saturating_add(self.unacked_deadline_ms)
    }

    /// Whether the queue TTL has run out for a row enqueued at `created_at_ms`.
    fn queue_expired(&self, created_at_ms: i64, now_ms: i64) -> bool {
        now_ms.saturating_sub(created_at_ms) >= self.queue_ttl_ms
    }
}

/// A-S4c2-miss-resume: the TTL of waiting for path resolution for a deferred
/// `EstablishSecureSession` (MISS). If the path does not resolve within the window →
/// `SecureSessionFailed`. A mirror of the pathfinder's PATH_REQUEST semantics.
const RATCHET_ESTABLISH_PATH_TTL: Duration = Duration::from_secs(15);

/// PQ-BODY-1 P1b: the flush-tick period of the `pending_secure_send` queue. Short
/// (250ms) ⇒ the flush is practically instant after Established, but it does not load the CPU
/// with idle wake-ups. The tick looks for dests that became `is_established`, drains
/// their queue via secure send; in parallel it evicts records older than
/// [`SECURE_SEND_ESTABLISH_TTL`] into `Failed` (the establish did not happen).
const SECURE_FLUSH_TICK_MS: u64 = 250;

/// PQ-BODY-1 P1b: how long we wait for Established before removing the record from RAM.
/// Covers both auto-establish paths (HIT direct Link + MISS
/// path-resolve→Link); > the sum of [`RATCHET_ESTABLISH_PATH_TTL`] (path) and
/// [`RATCHET_LINK_TTL_BASE`] (LP), so as not to cut off a legitimate slow
/// handshake.
///
/// ⚠️ `PKT-F16`: **for a distant peer this arithmetic no longer converges, and this is
/// deliberate.** The LP wait window now grows by hops (up to
/// [`crate::link_budget::LINK_PROOF_WAIT_MAX`] = 30 s), therefore
/// 15 s (path) + 30 s (LP) > 30 s (this window) — for a peer beyond four hops,
/// the path to which had to be resolved, the record will be removed before
/// its own LP window expires. This is not a loss, for the same reason as
/// the paragraph below: the row stays in the long-term `MSGR-DELIVERY` queue and
/// goes out on the next tick. Raising the threshold here is NOT allowed without a new measurement —
/// a flat raise to 60 s has already been measured and rejected (see there), and its price
/// is plaintext bodies in an UNBOUNDED RAM map.
///
/// ⚠️ `SIM-FIND-13-S3`: **this arithmetic does NOT cover the first contact.** With A4/A5
/// before the handshake the bundle pull has been introduced (up to
/// [`crate::pq_bundle_session::PQ_BUNDLE_PULL_TTL`] of silence + LP), therefore for a
/// new counterpart the window expires before the session manages to come up.
/// This is NOT a loss (MSGR-DELIVERY: the row stays in the long-term queue, the delivery tick
/// resends it) — but this is exactly the bimodality of p50 that is seen in the measurement:
/// 34 ms if the bundle made it, or ~30 s if it went on from the second
/// attempt. A raise to 60 s was MEASURED and REJECTED: on 5 seeds the effect is within the spread
/// (`ble_sparse` r=30 delivery 0.080 → 0.090 with overlapping ranges; in the 1-1 scene only the
/// worst seed moved, p50 15 s → 1.8 s), and the cost —
/// plaintext bodies in an UNBOUNDED RAM map are twice as long. The real remedy lies in the bundle
/// size (bundle split into verify/prekey parts,
/// `SIM-FIND-13-S4`), not in this threshold.
const SECURE_SEND_ESTABLISH_TTL: Duration = Duration::from_secs(30);

/// `PKT-F12-mtu-policy`: the only wording of the refusal "the body does not fit even into a
/// Resource". One constant for two sites (the early gate of `SendLxmf` routing and the
/// backstop in `handle_send_secure`) — otherwise the same refusal would reach the
/// user in two different texts depending on which path caught it
/// first.
const SECURE_BODY_OVER_RESOURCE_CAP: &str = "body exceeds Resource MAX_EFFICIENT_SIZE (1 MiB-1)";

/// `QUEUE-REBUILD-DROPS-FILES-BEYOND-THE-FIRST`: the long-term queue carries
/// ONE pair of columns for a file attachment (`outbox.file_name`/`file_bytes`),
/// so rebuilding a message with ≥2 files gives a different wire and a different
/// `msg_hash` — the ACK of the first attempt no longer finds the row
/// (`outbox_by_msg_hash`), the retry runs until the queue TTL, and on the recipient's side it
/// lands as a second bubble with silently truncated attachments. Measurement of the hash divergence
/// `crates/min-node/tests/queue_rebuild_wire_depends_on_all_files.rs`.
///
/// A refusal **at the entry**, not a silent truncation: today a list longer than one
/// comes only through the API (`min-ffi::send_lxmf` accepts `Vec<Attachment>`),
/// the standard Android UI puts at most one file — that is, the price of an honest refusal
/// is zero, and the price of silence is "not delivered" for a delivered letter.
const SECURE_MULTI_FILE_UNSUPPORTED: &str =
    "long-term queue stores one file attachment: send them one per message";

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: refusal text of
/// `SendRosterInvite` when the caller is not the roster owner. The UI only
/// offers the action to the owner; this is the node-side gate behind it.
const ROSTER_INVITE_NOT_OWNER: &str = "only the roster owner can invite members";

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: refusal text of
/// `SendRosterInvite` when no live secure-MLS session to the target exists.
/// The invite carries the roster name and policy, so it is never sent over the
/// opportunistic envelope (`PQ-BODY-1`); the handler starts establishment
/// instead, and the same action succeeds once the session is up.
const ROSTER_INVITE_NO_SECURE_SESSION: &str =
    "no secure session with this contact yet: establishing it, retry shortly";

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: refusal text of
/// `SendRosterInvite` when the session is Established but its Link is gone.
/// Nothing is encrypted in that state, so no ratchet generation is burnt.
const ROSTER_INVITE_LINK_DOWN: &str =
    "secure link to this contact is down: retry when they are back online";

/// The period of the wakeup tick for checking the `pending_path` deadlines. The exact
/// deadlines are stored in `PathPhase` — the tick only periodically wakes up
/// and clears expired records. 500ms — a compromise between the latency of reaction
/// and the CPU overhead of idle wakeups.
const PATH_RETRY_TICK_MS: u64 = 500;

/// PKT-F7: the period of the Resource watchdog — `Resource.WATCHDOG_MAX_SLEEP = 1`
/// (`Resource.py:137`), and NOT `Link.WATCHDOG_MAX_SLEEP = 5` (`Link.py:108`).
///
/// In RNS these are TWO DIFFERENT timers, and the difference is not cosmetic: a watchdog does not
/// "lag slightly" if it ticks less often than the timeout — it rounds each window
/// UP to a multiple of its period. Under a 5-second tick a 6-second
/// [`min_resource::consts::PART_RTX_TIMEOUT`] turns into 10 s, and the
/// adaptive one (lower clamp [`min_resource::consts::MIN_PART_RTX_TIMEOUT`] = 1 s
/// with a known RTT) into 5 s — that is, ARQ runs five times slower than its own
/// constants. The invariant that keeps this price at zero is pinned by
/// `resource_watchdog_period_resolves_the_shortest_part_timeout` below.
const RESOURCE_WATCHDOG_PERIOD: Duration =
    Duration::from_millis((min_resource::consts::WATCHDOG_MAX_SLEEP * 1_000.0) as u64);

/// PKT-F15: how many foreign path requests we keep in the queue for a response.
///
/// A limiter, not a working size: normally there are units of them. The ceiling is needed against
/// being flooded with requests about DIFFERENT addresses we know — otherwise one series of
/// requests turns into 4096 scheduled cards. The air is already guarded by `announce_limiter`,
/// but there is no reason to pay memory for someone else's flood.
const PATH_ANSWER_MAX_PENDING: usize = 64;

/// MSGR-EPHEMERAL (E1b-node): the period of the sweep of expired messages
/// (`Store::purge_expired`). 60s — like `proof_gc` (disappearing —
/// is not real-time critical; a message vanishes within a minute of its
/// deadline). Extracting to config = carry (YAGNI).
const EPHEMERAL_SWEEP_SECS: u64 = 60;

/// `PREKEY-ROTATION` S3: the period of the check "is it time to rotate or weed out
/// our own offline slots" (`OfflinePrekeyStore::rotate_if_due`), INDEPENDENTLY
/// of whether anyone asks for part B. Without this tick rotation happens
/// only at node startup (`boot_own_prekeys`) and when serving someone else's request
/// for part B (`serve_own_part_b`) — a node that sits idle for weeks without incoming requests
/// nevertheless must rotate in time, otherwise the announced epoch goes stale silently.
/// 1 hour — like the other serving ticks here; the window `T`/`G` is measured in days
/// (`PREKEY_ROTATION_PERIOD_SECS`, `PREKEY_GRACE_SECS`), so hourly granularity loses nothing.
const PREKEY_ROTATION_TICK_SECS: u64 = 60 * 60;

/// PROD-STORE-RETENTION: the upper bound of rows per message table (inbox /
/// outbox / group_inbox) — the periodic GC (on `proof_gc_tick`) deletes the oldest
/// beyond it. A guard against unbounded DB growth / OOM (a flood); the cap is deliberately
/// high (UI window ~500 per dialogue) ⇒ in normal use it deletes nothing;
/// it fires only on pathological growth. inbox/outbox — globally
/// per table (a simple growth cap, see `inbox_gc`); group_inbox — per group
/// (TASK-200, see `group_inbox_gc`).
const MESSAGE_RETENTION_KEEP_LAST: i64 = 50_000;

/// `PREKEY-WANTED-NEVER-EXPIRES`: the validity period of the mark "I will need the
/// offline pre-key of this peer" (`prekey_wanted`).
///
/// The mark is set by a deliberate action — a send, an invitation to a group,
/// adding to contacts ([`note_prekey_intent`]) — and each next such action refreshes it.
/// That is, the TTL measures not "when I added them", but
/// "how long since the last time I addressed this person".
///
/// **Why 90 days.** An error on the high side costs 5003 B of part B for each
/// new bundle binding of a peer we no longer write to. An error on the low side
/// breaks and loses nothing: the mark returns on the very next send, and the
/// missing part B is caught up by [`plan_prekey_top_up`] while the session with the
/// addressee is up. Since the error is one-sidedly cheap, the threshold is taken well above
/// the longest retention period in the project (LXMF `MESSAGE_EXPIRY` = 30 days):
/// correspondence of any plausible periodicity within three months does not lose the mark,
/// but "wrote once three years ago" does.
///
/// **When to revisit.** `PREKEY-ROTATION`: today part B is pulled once per binding; after
/// rotation the re-pull will become regular — and the cost of the long tail will grow in
/// proportion to the number of dormant marks. Then 90
/// days will have to be shortened, not lengthened.
pub const PREKEY_WANTED_TTL_MS: i64 = 90 * 24 * 60 * 60 * 1000;

/// MSGR-EPHEMERAL: the absolute deadline from the relative TTL. `None` =
/// does not expire; `Some(s)` = `now_ms + s*1000`. E1b-node-2 = from-send
/// (own outbox copy, `now`=created_at). E2 reuse = from-received
/// (the recipient's inbox copy, `now`=received_at; mesh latency must not
/// expire before delivery — research advisor #4). Pure for a unit test.
pub(crate) fn ttl_deadline(now_ms: i64, ttl_secs: Option<u32>) -> Option<i64> {
    ttl_secs.map(|s| now_ms + (s as i64) * 1000)
}

/// Parameters for a single run of `node_loop`.
pub struct NodeContext {
    pub identity_name: String,
    pub me: PrivateIdentity,
    pub my_lxmf_dest: Destination,
    /// Propagation-node destination (`lxmf.propagation`), if the node runs
    /// as a propagation node (`config.propagation.enabled`). `None` = an ordinary
    /// node. Step 4.5 Phase 2b.
    pub my_propagation_dest: Option<Destination>,
    pub store: min_store::Store,
    /// Deadline in seconds (`0` = forever).
    pub seconds: u64,
    /// The already loaded config (the caller resolves the path to the config).
    pub config: Config,
    /// An optional sink for `NodeEvent` (needed by FFI/UI). On overflow —
    /// `try_send` + warn, without blocking the loop.
    pub events_tx: Option<EventSink>,
    /// An optional shutdown signal (for FFI `stop()`). The CLI usually relies
    /// on the `seconds` deadline or Ctrl+C at the main level.
    pub shutdown: Option<CancellationToken>,
    /// An optional channel of incoming commands from the caller (FFI `send_lxmf` etc.).
    /// The CLI mode leaves `None` — the arm in `select!` then gets parked
    /// `std::future::pending`.
    pub commands: Option<mpsc::Receiver<NodeCommand>>,
    /// SIM-1 S1b: the node's time source. Prod/CLI/FFI = `Clock::real()`
    /// (= `Default`); min-sim injects `Clock::virtual_paused` — then the
    /// mono/wall time of the node deterministically rides the paused tokio clock.
    /// Invariant: node code does not call `Instant::now()`/`SystemTime::now()`
    /// directly (except for entropy seeds, where time is not a clock).
    pub clock: Clock,
}

/// MSGR-READ + MSGR-REACT: one of the three paths of an incoming LXMF (regular /
/// resource / secure-session) — the shared dispatcher. Meta messages
/// (empty content+title + Some(read_to) OR Some(reaction)) are applied
/// to the store AND emit their own event variant; an ordinary message — the ordinary
/// `LxmfReceived`. Used so that the three call sites in `node_loop` do not
/// duplicate the logic. Mutually exclusive: read_to is checked first,
/// reaction second (the build_* helpers do not mix meta types).
/// `GROUP-BURST-SORTS-RECIPIENTS`: the halves of a single repeat packet, common to
/// the whole group — `(welcome_bytes, commit_bytes, newcomer's address)`. Assembled in the
/// `F6 S3` tick from the queue of outstandings, not from storage.
type RetryBurstParts = (
    std::sync::Arc<[u8]>,
    std::sync::Arc<[u8]>,
    [u8; ADDRESS_LEN],
    min_lxmf::WelcomeForwarders,
);

/// Receiving a Welcome: dedup → join (owner binding, F1a, TOFU pin) → `GroupCreated`.
///
/// Moved out of arm (3) because there are now two forms on the wire, and the receiving side
/// must remain one: the ordinary `min:mls_welcome` and the add-member burst
/// (`GROUP-BURST-SORTS-RECIPIENTS`), where the same Welcome travels in the field
/// `min:mls_welcome_relay` with `target_dest_hash` = us. If these two receives diverged, the
/// second form would become a hole past the owner checks.
///
/// GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the owner is not read from the
/// carrier. `handle_welcome` takes it from the owner binding inside the
/// Welcome, checks that the owner signed it (F1a) and checks the QR pin, so
/// the sender of these bytes decides nothing about who owns the group.
#[allow(clippy::too_many_arguments)]
/// Returns `Some((group_id, epoch))` on success — the caller sends back to it
/// a `GROUP-CONTROL-NO-APPLY-ACK` unicast confirmation to `source_hash`
/// (who delivered the Welcome); `None` on dedup-drop or a `handle_welcome` failure
/// (there is nothing and no one to ack).
fn accept_welcome(
    clock: &Clock,
    tx: &Option<EventSink>,
    store: &mut min_store::Store,
    me: &PrivateIdentity,
    path_table: &PathTable,
    group_registry: &mut crate::group_session::GroupRegistry,
    welcome_bytes: &[u8],
    source_hash: [u8; ADDRESS_LEN],
) -> Option<(Vec<u8>, u64)> {
    // GROUP-FS F6 S4: dedup — on the mesh relay the same Welcome may
    // arrive 3-5 times (direct from the owner + relay copies from the members).
    // Without dedup join_from_welcome would fail a second time with an epoch
    // mismatch + extra load. With dedup — dropped at the very first check.
    //
    // `WELCOME-DEDUP-MARKS-BEFORE-ANCHOR-CHECK` no longer applies: every copy
    // of the same bytes yields the same join verdict, because nothing the
    // carrier adds is read. Marking before the join cannot let a member's
    // copy shadow the owner's.
    let now_ms = clock.unix_ms_i64();
    if group_registry.is_welcome_duplicate(welcome_bytes, now_ms) {
        tracing::debug!(
            source = %hex::encode(source_hash),
            "GROUP-FS F6 S4: Welcome dedup — already saw recently, silent drop",
        );
        return None;
    }
    // `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: joining is no longer the only
    // outcome. A Welcome whose signer no QR pin names is held and the user is
    // asked; `receive_welcome` decides which of the two this is.
    match group_registry.receive_welcome(me, welcome_bytes, source_hash, store, now_ms) {
        Ok(crate::group_session::ReceivedWelcome::Offered(offer))
        | Ok(crate::group_session::ReceivedWelcome::Superseded(offer)) => {
            emit(
                tx,
                NodeEvent::GroupInviteOffered {
                    sender: offer.sender,
                    group_id: offer.group_id,
                    owner_dest: offer.owner_dest,
                    owner_unverified: offer.owner_unverified,
                    superseded: offer.superseded,
                },
            );
            // No ack: the sender learns nothing until the user answers.
            None
        }
        Ok(crate::group_session::ReceivedWelcome::Refused { refused_senders }) => {
            emit(
                tx,
                NodeEvent::GroupInvitesRefused {
                    count: refused_senders as u64,
                },
            );
            None
        }
        Ok(crate::group_session::ReceivedWelcome::Joined(out)) => {
            finish_join(tx, store, me, path_table, group_registry, *out, source_hash)
        }
        Err(e) => {
            warn!(error = ?e, "welcome refused");
            None
        }
    }
}

/// Everything a join needs after the MLS half succeeded: persist the pre-join
/// snapshot, resolve the roster and tell the UI.
///
/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY` split it out of [`accept_welcome`]:
/// a join now starts either there (the QR path) or in
/// `NodeCommand::AnswerGroupInvite` (the user said yes), and both owe the UI
/// the same `GroupCreated`.
fn finish_join(
    tx: &Option<EventSink>,
    store: &mut min_store::Store,
    me: &PrivateIdentity,
    path_table: &PathTable,
    group_registry: &mut crate::group_session::GroupRegistry,
    out: crate::group_session::HandleWelcomeOut,
    source_hash: [u8; ADDRESS_LEN],
) -> Option<(Vec<u8>, u64)> {
    // `F4-PREJOIN`: the join spent the init key and removed the TOFU pin. If not
    // recorded, a restart would bring the spent pin back to life.
    group_registry.persist_prejoin(me, store);
    // `GROUP-ROSTER-NEVER-REACHES-JOINERS`: the group roster that a joiner had not learned
    // before this NEVER — `GroupMemberAdded` is emitted only owner-side, and the MLS tree
    // knows members by keys, not addresses. We resolve them through the announce-verified
    // `path_table` and put the pairs into the map. The removal is fixed by the same action
    // (`GROUP-ADMIN-REMOVE-NO-CRED-MAP`, remainder "b").
    let creds = group_registry.other_members_credentials(&out.group_id);
    let pairs = resolve_members_via_path_table(path_table, &creds);
    let learned = match group_registry.learn_member_credentials(&out.group_id, &pairs, store) {
        Ok(l) => l,
        Err(e) => {
            warn!(error = ?e, "learn_member_credentials failed");
            Vec::new()
        }
    };
    if learned.len() < creds.len() {
        // Not "all is well": some members will remain invisible until
        // they are announced. To be silent about this is exactly the case
        // that gave rise to the row.
        tracing::info!(
            group = %hex::encode(&out.group_id),
            in_tree = creds.len(),
            resolved = learned.len(),
            "part of the group roster does not resolve via path_table — these members will not \
                appear in the UI yet",
        );
    }
    // The carrier stays first: `min-sim/examples/welcome_relay_cost.rs`
    // reads `members[0]` as who delivered the Welcome. The owner named
    // by the binding follows, so the roster lists him whichever member
    // carried the Welcome.
    let owner = group_registry.group_owner_dest_hash(&out.group_id);
    let mut members: Vec<[u8; ADDRESS_LEN]> = Vec::new();
    for dest in [source_hash, my_lxmf_dest_hash(me)]
        .into_iter()
        .chain(owner)
    {
        if !members.contains(&dest) {
            members.push(dest);
        }
    }
    for dest in learned {
        if !members.contains(&dest) {
            members.push(dest);
        }
    }
    emit(
        tx,
        NodeEvent::GroupCreated {
            group_id: out.group_id.clone(),
            members,
            previous_membership: out.previous_membership,
        },
    );
    tracing::debug!(
        inviter = %hex::encode(source_hash),
        group = %hex::encode(&out.group_id),
        "GROUP-FS F4: joined group via Welcome",
    );
    // `GROUP-CONTROL-NO-APPLY-ACK`: the epoch we have just reached by this very
    // `handle_welcome` — `session_mut` cannot be missing
    // right after a successful join.
    let epoch = group_registry
        .session_mut(&out.group_id)
        .map(|s| s.current_epoch())
        .unwrap_or_default();
    Some((out.group_id, epoch))
}

/// A narrow slice of `NodeLoopState`, enough for [`handle_incoming_group_meta_pushing`]
/// and [`dispatch_group_meta_fields`]. Not the whole `NodeLoopState`: they are also called by
/// 17 direct test sites of [`handle_incoming_group_meta`] — those have, and can have, none of the
/// remaining ~30 fields of `NodeLoopState` (`link_registry`,
/// `ratchet_registry`, `resource_links`, `relay`, ...), so the wrapper
/// builds `GroupMetaCtx` from ITS OWN parameters, while the `node_loop` sites build it from
/// `state.X` by the same field-disjoint reborrow that `MetaResourcePush` already carries.
pub(crate) struct GroupMetaCtx<'a> {
    store: &'a mut min_store::Store,
    path_table: &'a PathTable,
    group_registry: &'a mut crate::group_session::GroupRegistry,
    blocked_sends: &'a mut std::collections::HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    /// TASK-219: the «background delivery» toggle a group message on a
    /// locked store honors, as a 1-1 one does.
    background_delivery: bool,
    /// TASK-245: the message came in a plain offline envelope, that is from
    /// a propagation node, so a catch-up in it may be as old as the node
    /// keeps it.
    from_storage_node: bool,
}

/// TASK-219: what a group message needs to reach the spool when the store is
/// locked — the identity it seals to and the «background delivery» toggle.
#[derive(Clone, Copy)]
struct GroupSpool<'a> {
    me: &'a PrivateIdentity,
    background_delivery: bool,
}

/// GROUP-FS F4: the dispatcher for incoming MLS-related meta LXMF
/// (`min:kp_req`/`min:kp_resp`/`min:mls_welcome`). Called **before**
/// [`emit_lxmf_or_apply_receipt`]. If at least one of the three fields is
/// set — it absorbs the event (returns `true`); otherwise `false`
/// (the call site continues with the ordinary dispatcher).
///
/// **SEC-5 invariant:** `from_parsed` has already zeroed the three fields when
/// `verified=false`, so only signed-by-peer meta messages reach here.
/// Forge protection is additionally through the pending-invite match (only the
/// peer we were waiting for initiates add_member).
///
/// Side-effects: mls_groups CAS-save (`save-before-emit` mirror A-S1) +
/// opportunistic HIT-only send of kp_resp/welcome via `transport`.
///
/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: a thin wrapper over
/// [`dispatch_group_meta_fields`]. One fragment of a split (`min:
/// group_meta_frag`) is absorbed here: [`GroupRegistry::record_fragment`]
/// either still awaits the other chunks (`handled=true`, without side effects),
/// or returns the assembled original signed wire — then it goes again through
/// `min_lxmf::parse`+`verify` (the SAME checks as for an unfragmented
/// packet) and the resulting `LxmfOutcome` goes into [`dispatch_group_meta_fields`]
/// as usual. The public signature does NOT change — tests calling this function
/// directly are untouched.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_group_meta<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    store: &mut min_store::Store,
    me: &PrivateIdentity,
    transport: &T,
    path_table: &PathTable,
    group_registry: &mut crate::group_session::GroupRegistry,
    lxmf: &crate::events::LxmfOutcome,
    // ANNOUNCE-A5: the queue of sends held until the bundle pull.
    blocked_sends: &mut std::collections::HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
) -> bool {
    handle_incoming_group_meta_paired(
        clock,
        tx,
        store,
        me,
        transport,
        path_table,
        group_registry,
        &mut min_ratchet::pair_registry::PairRegistry::default(),
        lxmf,
        blocked_sends,
    )
    .await
}

/// [`handle_incoming_group_meta`] with this node's pairs: the inbound ones
/// grade the sender of a held catch-up (without them every sender is a
/// stranger), the outbound ones seal the answers (§7.1: a peer with none
/// waits for its bundle). No Link is up on this path.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn handle_incoming_group_meta_paired<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    store: &mut min_store::Store,
    me: &PrivateIdentity,
    transport: &T,
    path_table: &PathTable,
    group_registry: &mut crate::group_session::GroupRegistry,
    pairs: &mut min_ratchet::pair_registry::PairRegistry,
    lxmf: &crate::events::LxmfOutcome,
    blocked_sends: &mut std::collections::HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
) -> bool {
    let mut ctx = GroupMetaCtx {
        store,
        path_table,
        group_registry,
        blocked_sends,
        background_delivery: true,
        from_storage_node: false,
    };
    let mut node_pairs = crate::pair_store::NodePairs::default();
    node_pairs.registry = std::mem::take(pairs);
    let handled = handle_incoming_group_meta_pushing(
        clock,
        tx,
        me,
        transport,
        lxmf,
        &mut ctx,
        &mut MetaResourcePush::new(
            &RatchetRegistry::default(),
            &LinkRegistry::default(),
            &mut HashMap::new(),
            &mut node_pairs,
        ),
    )
    .await;
    *pairs = node_pairs.registry;
    handled
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: the same handler, but with a
/// Resource sender at hand. The public wrapper above is called directly by
/// two dozen test sites; it has no Links by construction.
pub(crate) async fn handle_incoming_group_meta_pushing<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    me: &PrivateIdentity,
    transport: &T,
    lxmf: &crate::events::LxmfOutcome,
    ctx: &mut GroupMetaCtx<'_>,
    push: &mut MetaResourcePush<'_>,
) -> bool {
    if let Some(frag) = lxmf.group_meta_frag.as_ref() {
        let refused = ctx.group_registry.frag_refused_full();
        let recorded =
            ctx.group_registry
                .record_fragment(lxmf.source_hash, frag, clock.unix_ms_i64());
        note_frag_refused(tx, ctx.group_registry, refused);
        let Some(reassembled) = recorded else {
            // The fragment is counted (or rejected by the DoS/desync gate in
            // `record_fragment`) — in both cases the split is not our ordinary
            // dispatcher; the event is absorbed without side effects.
            return true;
        };
        // `GROUP-SIZE-CEILING-IS-SILENT`: the assembly is the CARRIER, and parsing it by
        // the ceilings of a single packet would mean discarding exactly that for the sake of
        // which the split was set up. The receiving ceiling of the carrier is the number of
        // parts and `MAX_FRAG_BUFS`, not the field cap.
        let Ok(parsed) = min_lxmf::parse_carried(&reassembled) else {
            tracing::warn!(
                source = %hex::encode(lxmf.source_hash),
                len = reassembled.len(),
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: assembled slices do not parse as LXMF \
                    — drop"
            );
            return true;
        };
        let Some(sender_pub) = ctx
            .path_table
            .get(&lxmf.source_hash)
            .map(|e| e.public_identity.clone())
        else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: assembled slices, but no path to the \
                    sender for verify — drop"
            );
            return true;
        };
        if min_lxmf::verify(&parsed, &sender_pub, &reassembled).is_err() {
            tracing::warn!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: assembled slices failed verify — drop \
                    (forgery/fragment corruption)"
            );
            return true;
        }
        let inner = crate::events::LxmfOutcome::from_parsed(parsed, true);
        return dispatch_group_meta_fields(clock, tx, me, transport, &inner, ctx, push).await;
    }
    dispatch_group_meta_fields(clock, tx, me, transport, lxmf, ctx, push).await
}

/// The body of the former `handle_incoming_group_meta` — the dispatcher over the
/// already certainly UNfragmented (or just reassembled from fragments)
/// `LxmfOutcome`. See the thin wrapper above that calls it.
async fn dispatch_group_meta_fields<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    me: &PrivateIdentity,
    transport: &T,
    lxmf: &crate::events::LxmfOutcome,
    ctx: &mut GroupMetaCtx<'_>,
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: see `send_opportunistic`.
    push: &mut MetaResourcePush<'_>,
) -> bool {
    let store = &mut *ctx.store;
    let path_table = ctx.path_table;
    let group_registry = &mut *ctx.group_registry;
    let blocked_sends = &mut *ctx.blocked_sends;
    let spool = GroupSpool {
        me,
        background_delivery: ctx.background_delivery,
    };
    let from_storage_node = ctx.from_storage_node;
    // Only a meta-msg (empty content/title) is processed as group-meta.
    let is_meta = lxmf.content.is_empty() && lxmf.title.is_empty();
    if !is_meta {
        return false;
    }
    let now_f64 = clock.unix_secs_f64();

    // source_hash is now the sender's delivery-dest (not the identity hash) and
    // PathTable keyed by dest-hash → direct lookup; the key == the source_hash itself.
    let source_resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> = path_table
        .get(&lxmf.source_hash)
        .map(|entry| (lxmf.source_hash, entry.public_identity.clone()));

    // (1) Incoming kp_req: reply with a fresh KeyPackage.
    if lxmf.kp_request {
        // GROUP-FS F10 S2: anti-spam guard. If the sender is blocked in at least
        // one of our active groups — silent drop (we do not give our KP).
        // Semantics: "I do not want to interact with you at all" regardless of
        // which group you are blocked in.
        // The path-resolved dest_hash is taken from source_resolved (lookup
        // identity → LXMF dest_hash via path_table). If the path is unknown
        // — drop (we could not reply anyway).
        let Some((sender_dest, _)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-FS F4: kp_req incoming but no path for sender — silent drop",
            );
            return true;
        };
        if group_registry.is_blocked_anywhere(sender_dest) {
            tracing::info!(
                source = %hex::encode(lxmf.source_hash),
                sender_dest = %hex::encode(sender_dest),
                "GROUP-FS F10 S2: kp_req silent-drop — sender blocked",
            );
            return true;
        }
        // The memory of the issue — the delivery-dest of the requester (the same that
        // addresses the reply), not `lxmf.source_hash`: it was resolved above and
        // the Welcome will arrive exactly by it.
        match group_registry.handle_kp_request(me, *sender_dest, clock.unix_ms_i64()) {
            Ok(kp_bytes) => {
                // `F4-PREJOIN`: in the pre-join identity the private init key of the
                // KeyPackage just issued has settled. Write-through BEFORE sending: a restart
                // between issuing and the arrival of the Welcome would otherwise bury the
                // invitation silently (the inviter would already have rotated the epoch).
                // Fail-soft — a locked DEK has no right to cancel the issue.
                group_registry.persist_prejoin(me, store);
                if let Some((recipient_dest, recipient_pub)) = source_resolved.as_ref() {
                    let signed_lxmf =
                        min_lxmf::build_kp_response(me, *recipient_dest, now_f64, &kp_bytes);
                    send_opportunistic(
                        transport,
                        me,
                        *recipient_dest,
                        recipient_pub,
                        &signed_lxmf,
                        blocked_sends,
                        tx,
                        store,
                        clock.unix_ms_i64(),
                        push,
                    )
                    .await;
                    tracing::debug!(
                        peer = %hex::encode(recipient_dest),
                        "GROUP-FS F4: kp_resp sent opportunistic",
                    );
                } else {
                    tracing::debug!(
                        source = %hex::encode(lxmf.source_hash),
                        "GROUP-FS F4: kp_req incoming but no path for sender — silent drop",
                    );
                }
            }
            Err(e) => warn!(error = ?e, "handle_kp_request failed"),
        }
        return true;
    }

    // (2) Incoming kp_resp: lookup pending → add_member → send Welcome.
    // pending_invites are registered in CreateGroup by destination_hash
    // (initial_members in NodeCommand are lxmf-destination hashes); therefore
    // lookup_key = recipient_dest, not source_hash (which is an identity hash).
    if let Some(kp_bytes) = lxmf.kp_response.as_deref() {
        let Some((sender_dest, sender_pub)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-FS F4: kp_resp incoming but no path for sender — silent drop"
            );
            return true;
        };
        // `KP-RESP-CREDENTIAL-NOT-BOUND-TO-SENDER`: `handle_kp_response`
        // Glues ANY sent KeyPackage into the group and binds its
        // credential to the sender's address. The KeyPackage is self-signed, that is,
        // authentic — but whose it is does not follow from it: someone else's is obtained by
        // a single `min:kp_req` to the victim. Without this gate the result: the invitee
        // glues in a third party's sheet, fan-out resolves its credential into an
        // address, and an uninvolved person receives the group's ciphertext and learns its
        // `group_id`, without joining any group; the real invitation
        // dies silently.
        //
        // Check the credential inside the KeyPackage against the announce-verified
        // Ed25519 of the sender — by the convention of `Identity::from_min_identity`
        // these are the same bytes. The gate stands BEFORE `handle_kp_response`: after
        // `add_member` the epoch is already rotated, and there is nothing to roll back.
        match min_ratchet::peek_keypackage_credential(kp_bytes) {
            Ok(cred) if cred.as_slice() == sender_pub.sign_pub_bytes().as_slice() => {}
            Ok(cred) => {
                warn!(
                    sender = %hex::encode(sender_dest),
                    credential = %hex::encode(&cred),
                    "GROUP-FS F4: kp_resp carries a foreign KeyPackage — rejected (credential \
                        did not match the sender's announce-verified key)",
                );
                return true;
            }
            Err(e) => {
                warn!(
                    sender = %hex::encode(sender_dest),
                    error = ?e,
                    "GROUP-FS F4: kp_resp with an unparseable KeyPackage — rejected",
                );
                return true;
            }
        }
        match group_registry.handle_kp_response(*sender_dest, kp_bytes, store) {
            Ok(Some(out)) => {
                let new_member_dest = sender_dest;
                // `GROUP-SIZE-CEILING-IS-SILENT`: an Add whose Welcome or
                // Commit is over its carrier never gets here — the registry
                // refuses it before the commit merges (`InviteTooLarge`,
                // below). The branch that sent a Commit alone for an
                // over-cap Welcome is gone with it: since the ceiling was raised the Commit
                // binds first, and sent after the merge it left the owner
                // alone on the new epoch.
                // GROUP-FS F6 S2: the salvo's addressees — the existing members (snapshot BEFORE
                // add_member: without self and without the new one). A path miss for a specific
                // member ⇒ silent drop (they will get stuck on the old epoch and will not
                // decrypt the next app msg — the S3 retry cures it).
                // Mirror F5 SendGroupMessage resolution.
                let existing_targets: Vec<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> = out
                    .existing_members_credentials
                    .iter()
                    .filter_map(|cred| {
                        let resolved = path_table.destinations().find_map(|(d, entry)| {
                            (entry.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                                .then(|| (*d, entry.public_identity.clone()))
                        });
                        if resolved.is_none() {
                            tracing::debug!(
                                cred = %hex::encode(cred),
                                group = %hex::encode(&out.group_id),
                                "F6 fan-out: no path for existing-member — silent drop (S3 retry)",
                            );
                        }
                        resolved
                    })
                    .collect();
                // GROUP-BURST-SORTS-RECIPIENTS: the same packet to ALL
                // recipients of the salvo. Previously the newcomer got `min:mls_welcome`,
                // and each old member got `min:mls_commit` + a separate
                // `min:mls_welcome_relay` — the relay on the path read the addressee's role
                // by the number of packets (1 vs 2) and by their lengths, without decrypting
                // a single byte. Now the payload is one: Welcome + Commit +
                // relay-target in one triple field. The role is told apart by the recipient
                // (by `target_dest_hash`), not by an observer.
                //
                // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: no owner field rides
                // the burst. The Welcome names its owner in its GroupContext
                // (owner binding), which saves the 2108 B anchor and leaves
                // nothing recipient- or owner-specific in the payload.
                let mut burst_targets: Vec<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> =
                    Vec::with_capacity(existing_targets.len() + 1);
                if let Some((recipient_dest, recipient_pub)) = source_resolved.as_ref() {
                    burst_targets.push((*recipient_dest, recipient_pub.clone()));
                } else {
                    tracing::debug!(
                        source = %hex::encode(lxmf.source_hash),
                        "GROUP-FS F4: kp_resp processed but no path for welcome — drop",
                    );
                }
                burst_targets.extend(existing_targets.iter().cloned());
                // TASK-234: one list for the whole burst, so every recipient
                // still gets the same payload.
                let (joined, queued): (Vec<_>, Vec<_>) =
                    existing_targets.iter().partition(|(_, member_pub)| {
                        !group_registry
                            .awaits_welcome_ack(&out.group_id, &member_pub.sign_pub_bytes())
                    });
                let addresses = |members: Vec<&([u8; ADDRESS_LEN], _)>| -> Vec<[u8; ADDRESS_LEN]> {
                    members.into_iter().map(|(dest, _)| *dest).collect()
                };
                let forwarders = crate::welcome_forwarders::pick(
                    &addresses(joined),
                    &addresses(queued),
                    new_member_dest,
                );
                // GROUP-BURST-OVERFLOWS-RADIO-QUEUE: spread the salvo out in
                // time instead of one synchronous broadcast to all
                // addressees at once — see `GROUP_BURST_FANOUT_PACING`.
                for (i, (dest_hash, member_pub)) in burst_targets.iter().enumerate() {
                    if i > 0 {
                        tokio::time::sleep(GROUP_BURST_FANOUT_PACING).await;
                    }
                    let signed_lxmf = match min_lxmf::build_mls_add_burst(
                        me,
                        *dest_hash,
                        now_f64,
                        new_member_dest,
                        &out.welcome_bytes,
                        &out.group_id,
                        &out.commit_bytes,
                        &forwarders,
                    ) {
                        Ok(w) => w,
                        Err(e) => {
                            note_group_meta_refused(tx, &out.group_id, dest_hash, e);
                            continue;
                        }
                    };
                    send_opportunistic(
                        transport,
                        me,
                        *dest_hash,
                        member_pub,
                        &signed_lxmf,
                        blocked_sends,
                        tx,
                        store,
                        clock.unix_ms_i64(),
                        push,
                    )
                    .await;
                    tracing::debug!(
                        peer = %hex::encode(dest_hash),
                        group = %hex::encode(&out.group_id),
                        new_epoch = out.new_epoch,
                        "F6 add-burst: one burst packet sent opportunistically",
                    );
                }
                // GROUP-FS F6 S3: record the outstanding fan-outs
                // (1× Welcome to the new member + N× Commit to the existing ones).
                // The 60 s tick repeats the un-acked ones; the ack rule is a successful
                // decrypt from target_epoch.
                let now_ms = clock.unix_ms_i64();
                group_registry.record_outstanding(
                    out.group_id.clone(),
                    out.new_member_credential.clone(),
                    crate::group_session::FanoutKind::Welcome(out.welcome_bytes.as_slice().into()),
                    out.new_epoch,
                    now_ms,
                );
                // One shared payload for every existing member, not a copy each.
                let commit: std::sync::Arc<[u8]> = out.commit_bytes.as_slice().into();
                for cred in &out.existing_members_credentials {
                    group_registry.record_outstanding(
                        out.group_id.clone(),
                        cred.clone(),
                        crate::group_session::FanoutKind::Commit(commit.clone()),
                        out.new_epoch,
                        now_ms,
                    );
                }
                // `F4-PREJOIN`: kp_resp spent the pending invite and created a queue
                // of retries. Both items survive a restart only from here.
                group_registry.persist_prejoin(me, store);

                // GROUP-FS F6 S4 (member-relay fan-out) is no longer sent as a separate
                // packet: `min:mls_welcome_relay` travelled INSIDE the salvo packet above —
                // the same one the newcomer received. The meaning is kept
                // (an existing member forwards the Welcome to the newcomer if the owner does not
                // know its path), and there is no second packet per member any more.
                emit(
                    tx,
                    NodeEvent::GroupMemberAdded {
                        group_id: out.group_id,
                        member_dest_hash: *new_member_dest,
                        new_epoch: out.new_epoch,
                    },
                );
            }
            Ok(None) => {
                // No pending invite → silent drop (forge protection).
                tracing::debug!(
                    peer = %hex::encode(lxmf.source_hash),
                    "GROUP-FS F4: kp_resp without pending-invite — silent drop",
                );
            }
            Err(crate::group_session::GroupRegistryError::InviteTooLarge { group_id, refused }) => {
                let (kind, len, cap) = match refused {
                    min_lxmf::GroupMetaTooLarge::Welcome { len, cap } => ("welcome", len, cap),
                    min_lxmf::GroupMetaTooLarge::Commit { len, cap } => ("commit", len, cap),
                };
                emit(
                    tx,
                    NodeEvent::GroupMemberInviteFailed {
                        group_id: group_id.clone(),
                        member_source_hash: *sender_dest,
                        reason: format!("{kind} too large: {len} B > {cap} B cap"),
                    },
                );
                note_group_meta_refused(tx, &group_id, sender_dest, refused);
            }
            Err(e) => warn!(error = ?e, "handle_kp_response failed"),
        }
        return true;
    }

    // (3) Incoming mls_welcome: join + emit GroupCreated.
    if let Some(welcome_bytes) = lxmf.mls_welcome.as_deref() {
        if let Some((group_id, epoch)) = accept_welcome(
            &clock,
            tx,
            store,
            me,
            path_table,
            group_registry,
            welcome_bytes,
            lxmf.source_hash,
        ) {
            // `GROUP-CONTROL-NO-APPLY-ACK`: unicast "applied" back to
            // whoever delivered this Welcome (decision 2026-09-14, a1) — no
            // path to them ⇒ we simply can't ack faster than their own
            // OUTSTANDING_RETRY_MIN_MS cadence this time.
            if let Some((dest, pub_id)) = source_resolved.as_ref() {
                let signed = min_lxmf::build_group_ack(me, *dest, now_f64, &group_id, epoch);
                send_opportunistic(
                    transport,
                    me,
                    *dest,
                    pub_id,
                    &signed,
                    blocked_sends,
                    tx,
                    store,
                    clock.unix_ms_i64(),
                    push,
                )
                .await;
            }
        }
        return true;
    }

    // (4) GROUP-FS F6 S2: incoming mls_commit. Pre-parse group_id from the
    // commit bytes (without provider state) inside `apply_commit_for_group`
    // → session lookup → apply_commit → save_cas. Unknown group ⇒ silent
    // drop (either stale, or a commit for a group we are not in).
    // SEC-5 strip has already discarded the unverified commit at the `from_parsed` level.
    //
    // GROUP-BURST-SORTS-RECIPIENTS: the add-member salvo carries the commit and
    // welcome_relay in ONE packet, identical for all recipients. The role of the
    // recipient is read from `target_dest_hash`: if it is us ⇒ we are the newcomer, and
    // the commit is not ours — its result is already inside the Welcome, and we do not yet
    // have the session to apply it to.
    let burst_targets_me = lxmf
        .welcome_relay
        .as_ref()
        .is_some_and(|r| r.target_dest_hash == my_lxmf_dest_hash(me));
    if let Some(commit_bytes) = lxmf.mls_commit.as_deref().filter(|_| !burst_targets_me) {
        // HUNT-C2: actor = the LXMF sender of the commit. `owner_dest_hash` is written
        // from the welcome's `source_hash` ⇒ owner commits go straight through the owner pin.
        //
        // The gate also binds the MLS committer to the sender's
        // announce-verified key. `verified` (SEC-5) needs this very path
        // entry, so a commit that got here has one; without it nothing binds
        // the committer, and the commit is dropped.
        let applied = match source_resolved.as_ref() {
            Some((_, sender_pub)) => group_registry.apply_commit_for_group(
                me,
                commit_bytes,
                &lxmf.source_hash,
                &lxmf.source_hash,
                &sender_pub.sign_pub_bytes(),
                store,
                clock.unix_ms_i64(),
            ),
            None => {
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    "TASK-121: commit sender has no path entry — committer unbound, drop",
                );
                Ok(None)
            }
        };
        match applied {
            Ok(Some(out)) => {
                emit(
                    tx,
                    NodeEvent::GroupCommitApplied {
                        group_id: out.group_id.clone(),
                        new_epoch: out.new_epoch,
                    },
                );
                if out.vouched {
                    emit(
                        tx,
                        NodeEvent::GroupLivenessConfirmed {
                            group_id: out.group_id.clone(),
                        },
                    );
                }
                for (dest, role) in &out.role_changes {
                    emit(
                        tx,
                        NodeEvent::GroupRoleChanged {
                            group_id: out.group_id.clone(),
                            target_dest_hash: *dest,
                            new_role: role.to_u8(),
                        },
                    );
                }
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(&out.group_id),
                    new_epoch = out.new_epoch,
                    "GROUP-FS F6: commit applied + event emitted",
                );
                // `GROUP-CONTROL-NO-APPLY-ACK`: unicast "applied" back to
                // whoever delivered this Commit (decision 2026-09-14, a1) —
                // mirror the Welcome-side ack above. No path to them ⇒ their
                // own OUTSTANDING_RETRY_MIN_MS cadence is what carries it.
                if let Some((dest, pub_id)) = source_resolved.as_ref() {
                    let signed =
                        min_lxmf::build_group_ack(me, *dest, now_f64, &out.group_id, out.new_epoch);
                    send_opportunistic(
                        transport,
                        me,
                        *dest,
                        pub_id,
                        &signed,
                        blocked_sends,
                        tx,
                        store,
                        clock.unix_ms_i64(),
                        push,
                    )
                    .await;
                }
                release_held_catchups(clock, tx, spool, store, group_registry, &out.group_id);
                // GROUP-FS F6 S3: flush of buffered app messages —
                // a re-decrypt after the epoch has advanced. This
                // closes the app-msg-before-commit ordering on the mesh relay.
                let buffered = group_registry.flush_buffered_for_group(&out.group_id);
                if !buffered.is_empty() {
                    // The senders these messages prove alive.
                    let mut senders: Vec<Vec<u8>> = Vec::new();
                    if let Some(session) = group_registry.session_mut(&out.group_id) {
                        let mut decrypted = Vec::new();
                        // TASK-220: still ahead ⇒ waits for the next Commit;
                        // otherwise never opens ⇒ named to its carrier.
                        let mut still_ahead = Vec::new();
                        let mut lost = Vec::new();
                        let mut opened = Vec::new();
                        for b in buffered {
                            match session.decrypt_with_sender(&b.ciphertext) {
                                Ok((plaintext, sender_cred)) => {
                                    opened.push(b.ciphertext);
                                    decrypted.push((b.sender_hint, plaintext, sender_cred));
                                }
                                Err(e) => {
                                    if let Some(sink) = tx.as_ref() {
                                        sink.note_group_decrypt_failed(&e);
                                    }
                                    if waits_for_commit(session, &b.ciphertext) {
                                        still_ahead.push(b);
                                    } else {
                                        lost.push(b);
                                    }
                                }
                            }
                        }
                        // Opened first: a second copy in the same flush is
                        // no loss.
                        for ciphertext in &opened {
                            group_registry.note_opened(ciphertext);
                        }
                        for b in still_ahead {
                            group_registry.buffer_app_msg(
                                out.group_id.clone(),
                                b.ciphertext,
                                b.sender_hint,
                                clock.unix_ms_i64(),
                            );
                        }
                        for b in lost {
                            group_registry.queue_nack(b.sender_hint, &out.group_id, &b.ciphertext);
                        }
                        let mut redelivered = 0;
                        for (carrier, plaintext, sender_cred) in decrypted {
                            // TASK-208: the author is the MLS sender, not the carrier.
                            let author =
                                group_registry.author_of(&out.group_id, &sender_cred, carrier);
                            senders.push(sender_cred.clone());
                            let Some(author) = author else {
                                warn_unattributed(&out.group_id, carrier);
                                continue;
                            };
                            let Some((msg_ts_ms, body)) = crate::group_app::parse_live(&plaintext)
                            else {
                                warn_unframed(&out.group_id, carrier);
                                continue;
                            };
                            // TASK-170 §5: a redelivered message keeps its
                            // sender's stamp, not the moment of the flush.
                            if deliver_group_message(
                                group_registry,
                                store,
                                tx,
                                spool,
                                &out.group_id,
                                author,
                                &sender_cred,
                                msg_ts_ms,
                                body.to_vec(),
                                clock.unix_ms_i64(),
                            ) {
                                redelivered += 1;
                            }
                        }
                        tracing::debug!(
                            group = %hex::encode(&out.group_id),
                            redelivered,
                            "GROUP-FS F6 S3: buffered app-msgs re-decrypted",
                        );
                    } else {
                        tracing::warn!(
                            group = %hex::encode(&out.group_id),
                            "GROUP-FS F6: session gone after apply_commit; skipping redeliver"
                        );
                    }
                    for sender_cred in &senders {
                        note_group_sender(group_registry, &out.group_id, sender_cred, store, tx);
                    }
                    send_group_nacks(
                        clock,
                        tx,
                        me,
                        transport,
                        path_table,
                        group_registry,
                        blocked_sends,
                        store,
                        push,
                    )
                    .await;
                }
            }
            Ok(None) => {
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    "GROUP-FS F6: commit for an unknown group / malformed — silent drop",
                );
            }
            Err(crate::group_session::GroupRegistryError::PastEpoch { group_id, epoch }) => {
                // TASK-259: a retry of a Commit this node is past — its ack
                // was lost. Ack again to the deliverer, if it is a member,
                // or it retries the Commit until the entry expires.
                let member = source_resolved.as_ref().filter(|(_, public)| {
                    group_registry.session(&group_id).is_some_and(|session| {
                        session.has_member_signature_key(&public.sign_pub_bytes(), None)
                    })
                });
                if let Some((dest, pub_id)) = member {
                    let signed = min_lxmf::build_group_ack(me, *dest, now_f64, &group_id, epoch);
                    send_opportunistic(
                        transport,
                        me,
                        *dest,
                        pub_id,
                        &signed,
                        blocked_sends,
                        tx,
                        store,
                        clock.unix_ms_i64(),
                        push,
                    )
                    .await;
                }
            }
            Err(e) => warn!(error = ?e, "apply_commit_for_group failed"),
        }
        // One packet of the salvo carries both fields: exiting here would mean not
        // forwarding the Welcome to the newcomer. Further — arm (4b).
        if lxmf.welcome_relay.is_none() {
            return true;
        }
    }

    // (4b) GROUP-FS F6 S4: incoming mls_welcome_relay. Forge-protection
    // 2nd level: peek group_id from welcome_bytes → check membership;
    // only a current member may forward. Forward = build a plain
    // `min:mls_welcome` to target_dest_hash (HIT-only). Failures
    // (malformed peek / not a member / no path to the target) — silent drop.
    //
    // `[SEC-1-P1-welcome-relay-records-relayer]` is closed differently than before:
    // GROUP-BURST-ANCHOR-FROM-RATCHET-TREE (D4a) — the relayer forwards the
    // owner's Welcome bytes as a plain `min:mls_welcome`, and the newcomer
    // reads the owner from the owner binding inside them. A relayer cannot
    // change the binding (openmls verifies the GroupInfo signature and the
    // tree against the GroupContext), and a Welcome he produces from his own
    // session is refused because its signer is not the owner the binding
    // names (F1a, `join_welcome`; `tests/welcome_owner_binding.rs`).
    if let Some(ref relay) = lxmf.welcome_relay {
        let target = relay.target_dest_hash;
        // GROUP-BURST-SORTS-RECIPIENTS: target = us ⇒ this is OUR Welcome, simply
        // arrived in the form of a salvo (the owner sends the same packet to all
        // recipients so that the relay does not read roles by the number and length of packets).
        // There is nothing to forward to oneself — we accept it with the same `accept_welcome` as
        // an ordinary `min:mls_welcome`: the owner checks and the TOFU pin must be exactly the
        // same, otherwise the new form would be a bypass of the old checks.
        if target == my_lxmf_dest_hash(me) {
            if let Some((group_id, epoch)) = accept_welcome(
                &clock,
                tx,
                store,
                me,
                path_table,
                group_registry,
                &relay.welcome_bytes,
                lxmf.source_hash,
            ) {
                // `GROUP-CONTROL-NO-APPLY-ACK`: this is the actual first-hop
                // path a newcomer joins through (GROUP-BURST-SORTS-RECIPIENTS
                // — the owner's burst wraps the newcomer's own Welcome as a
                // `min:mls_welcome_relay` targeted at them, not a bare
                // `min:mls_welcome`). Mirror arm (3)'s ack-send here too, or
                // the owner never learns the newcomer actually joined.
                if let Some((dest, pub_id)) = source_resolved.as_ref() {
                    let signed = min_lxmf::build_group_ack(me, *dest, now_f64, &group_id, epoch);
                    send_opportunistic(
                        transport,
                        me,
                        *dest,
                        pub_id,
                        &signed,
                        blocked_sends,
                        tx,
                        store,
                        clock.unix_ms_i64(),
                        push,
                    )
                    .await;
                }
            }
            return true;
        }
        // group_id is explicit on the wire (the Welcome is not peeked — it encrypts
        // group_info). Forge protection — am_member_of(group_id from the wire).
        let group_id = &relay.group_id;
        if !group_registry.am_member_of(group_id) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-FS F6 S4: welcome_relay for a NOT-our group — drop (forge-protection)",
            );
            return true;
        }
        // TASK-234: only the members the owner named forward; with every
        // member forwarding, a join cost the group's size squared.
        if !relay.forwarders.contains(&my_lxmf_dest_hash(me)) {
            tracing::debug!(
                target = %hex::encode(target),
                group = %hex::encode(group_id),
                "GROUP-FS F6 S4: welcome_relay — not named to forward",
            );
            return true;
        }
        // HIT-only forward: look up the target in path_table. If there is none — drop
        // (another member may relay it, or the S3 retry will push it later).
        let resolved: Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> = path_table
            .destinations()
            .find_map(|(d, entry)| (*d == target).then(|| (*d, entry.public_identity.clone())));
        let Some((dest_hash, target_pub)) = resolved else {
            tracing::debug!(
                target = %hex::encode(target),
                group = %hex::encode(group_id),
                "GROUP-FS F6 S4: welcome_relay forward — no path to target",
            );
            return true;
        };
        // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 3 was closed by the decision
        // of 2026-09-02: **ANY member may forward someone else's Welcome**,
        // the role is deliberately not read here.
        //
        // Narrowing to the owner/admins was written and then withdrawn, not "we did not get
        // to it". It buys no authorisation: an ordinary member cannot pass itself off as the
        // owner via a Welcome — the owner is named by the binding
        // inside the Welcome, and a Welcome from its own session is rejected by
        // check of the signer (F1a), regardless of who was
        // the carrier (`tests/welcome_owner_binding.rs`). It would buy
        // only metadata (fewer nodes know that X is invited to group G), and
        // it would cost up to 0.444 joins on a chain of 6 nodes at 2% loss per
        // hop (measured on `min-sim`, `examples/welcome_relay_cost.rs`).
        //
        // ⚠️ Do not confuse with INVITE: the right to add a member is role-based and lives
        // not here but with every recipient in `apply_commit_gated`
        // (`can(actor_role, Invite, ...)`). The carrier of a Commit does not create it.
        // If the narrowing is ever brought back — that is a decision about metadata, not
        // about access, and its price is to be measured with the same instrument.
        //
        // TASK-234 (decision 2026-10-05) narrows who forwards for the wire's
        // sake, still without reading a role: the owner names
        // `WELCOME_FORWARDERS` recipients in the burst, and only they forward
        // (the check below the membership one).
        let signed_lxmf =
            match min_lxmf::build_mls_welcome(me, dest_hash, now_f64, &relay.welcome_bytes) {
                Ok(w) => w,
                Err(e) => {
                    note_group_meta_refused(tx, group_id, &dest_hash, e);
                    return true;
                }
            };
        send_opportunistic(
            transport,
            me,
            dest_hash,
            &target_pub,
            &signed_lxmf,
            blocked_sends,
            tx,
            store,
            clock.unix_ms_i64(),
            push,
        )
        .await;
        if let Some(sink) = tx {
            sink.note_welcome_relay_forwarded();
        }
        tracing::debug!(
            target = %hex::encode(dest_hash),
            group = %hex::encode(group_id),
            "GROUP-FS F6 S4: welcome_relay forwarded as mls_welcome",
        );
        return true;
    }

    // (4c) GROUP-FS F8 S2: incoming min:mls_left — a UI hint "the sender left
    // the group". NOT an MLS Commit; the receiver does NOT advance the epoch automatically
    // (`GROUP-SELF-REMOVE-NO-PROPOSAL`). Forge protection — a double
    // check: (1) we are a current member of the corresponding group
    // (am_member_of); (2) SEC-1 F8 hardening — the sender is also a current member
    // (is_member by the path-resolved LXMF dest_hash). The SEC-5 strip has already discarded
    // unverified ones at the `from_parsed` level. Without (2) a valid LXMF node
    // outside the group could forge mls_left and provoke a phantom
    // GroupMemberLeft hint.
    if let Some(ref group_id) = lxmf.mls_left {
        if !group_registry.am_member_of(group_id) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-FS F8 S2: mls_left for a not-our group — drop",
            );
            return true;
        }
        // SEC-1 F8: path-resolved sender LXMF dest_hash for the membership check
        // (roster keyed by LXMF dest_hash, not identity_hash). If the path is
        // unknown — the sender is not attributable → drop (mirror of the kp_req arm).
        let Some((sender_dest, _)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "SEC-1 F8: mls_left without path for sender — drop (cannot attribute)",
            );
            return true;
        };
        if !group_registry.is_member(group_id, sender_dest, &lxmf.source_hash) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                sender_dest = %hex::encode(sender_dest),
                group = %hex::encode(group_id),
                "SEC-1 F8: mls_left from a non-member of the group — drop (sender-membership)",
            );
            return true;
        }
        emit(
            tx,
            NodeEvent::GroupMemberLeft {
                group_id: group_id.clone(),
                member_identity_hash: lxmf.source_hash,
            },
        );
        tracing::debug!(
            source = %hex::encode(lxmf.source_hash),
            group = %hex::encode(group_id),
            "GROUP-FS F8 S2: GroupMemberLeft hint emitted",
        );
        return true;
    }

    // (4d) GROUP-FS F9 S3: incoming min:mls_kicked — an owner notice "you have
    // been removed from the group". Forge protection: must be a current member of the
    // corresponding group (am_member_of); the SEC-5 strip has already discarded
    // unverified. SEC-1 P1: + sender == owner_dest_hash. Fail-closed: legacy
    // entries without a recorded owner (owner_dest_hash=None from a
    // V1/V2 blob) drop mls_kicked, so as not to open a hole for
    // backward compatibility.
    //
    // Effect: tombstone-leave (mirror of NodeCommand::LeaveGroup but without
    // fan-out) → previous_membership=true sticky + drop in-memory entry.
    if let Some(ref group_id) = lxmf.mls_kicked {
        if !group_registry.am_member_of(group_id) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-FS F9 S3: mls_kicked for a not-our group — drop",
            );
            return true;
        }
        // SEC-1 P1: sender-is-owner check (fail-closed).
        match group_registry.group_owner_dest_hash(group_id) {
            Some(owner) if owner == lxmf.source_hash => { /* authentic kick */ }
            Some(owner) => {
                tracing::warn!(
                    source = %hex::encode(lxmf.source_hash),
                    owner = %hex::encode(owner),
                    group = %hex::encode(group_id),
                    "SEC-1 P1: mls_kicked sender != owner — drop (forge attempt)",
                );
                return true;
            }
            None => {
                tracing::warn!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    "SEC-1 P1: mls_kicked for a legacy entry without owner — drop (fail-closed)",
                );
                return true;
            }
        }
        match group_registry.leave_group(group_id, store) {
            Ok(outcome) => {
                if let Some(sink) = tx.as_ref() {
                    sink.note_group_catchup_held_expired_left(outcome.held_catchups);
                }
                emit(
                    tx,
                    NodeEvent::GroupKicked {
                        group_id: group_id.clone(),
                    },
                );
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    "GROUP-FS F9 S3: GroupKicked tombstoned",
                );
            }
            Err(e) => {
                tracing::warn!(
                    error = ?e,
                    group = %hex::encode(group_id),
                    "GROUP-FS F9 S3: leave_group on kicked failed",
                );
            }
        }
        return true;
    }

    // (4d-ter) GROUP-ROLES S6c: incoming min:member_block — verified signed
    // admin-block/unblock of a member. Forge/authz-
    // protection mirrors role_change: (1) we are a member of the group; (2) the sender is path-
    // attributable; (3) can(actor, Kick, target) + hierarchy enforced inside
    // apply_member_block (actor default Member ⇒ a forgery is dropped); LWW by the
    // signed ts (replay drop). The SEC-5 strip has already discarded unverified
    // (member_block=None for !verified).
    if let Some(ref mb) = lxmf.member_block {
        let group_id = &mb.group_id;
        if !group_registry.am_member_of(group_id) {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-ROLES S6c: member_block for a not-our group — drop",
            );
            return true;
        }
        let Some((actor_dest, _)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(group_id),
                "GROUP-ROLES S6c: member_block without path for sender — drop (cannot attribute)",
            );
            return true;
        };
        match group_registry.apply_member_block(
            group_id,
            actor_dest,
            &lxmf.source_hash,
            &mb.target_dest_hash,
            mb.blocked,
            // The signed LXMF timestamp = the LWW token (under Ed25519 ⇒ a relayer/
            // replayer cannot forge it; convergence + replay drop).
            // ROLE-LWW-TS-ATTACKER-CHOSEN: the same ceiling as for role_change
            // — otherwise one block with `ts = 1e18` would not be cleared by any unblock.
            crate::group_session::clamp_lww_ts(lxmf.timestamp, now_f64),
            store,
        ) {
            Ok(Some(applied_blocked)) => {
                emit(
                    tx,
                    if applied_blocked {
                        NodeEvent::GroupMemberBlocked {
                            group_id: group_id.clone(),
                            member_dest_hash: mb.target_dest_hash,
                            inserted: true,
                        }
                    } else {
                        NodeEvent::GroupMemberUnblocked {
                            group_id: group_id.clone(),
                            member_dest_hash: mb.target_dest_hash,
                            removed: true,
                        }
                    },
                );
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    target = %hex::encode(mb.target_dest_hash),
                    blocked = applied_blocked,
                    "GROUP-ROLES S6c: member_block applied",
                );
            }
            Ok(None) => {
                tracing::debug!(
                    group = %hex::encode(group_id),
                    target = %hex::encode(mb.target_dest_hash),
                    "GROUP-ROLES S6c: member_block no-op (same state / stale-ts / replay)",
                );
            }
            Err(reason) => {
                tracing::warn!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(group_id),
                    target = %hex::encode(mb.target_dest_hash),
                    blocked = mb.blocked,
                    reason = ?reason,
                    "GROUP-ROLES S6c: member_block rejected — drop (fail-closed)",
                );
            }
        }
        return true;
    }

    // (4e) GROUP-FS F10 S4: incoming `min:qr_invite` from a scanner. Owner-side
    // consumption of the token: if valid + not expired + the scanner is NOT in admin-block —
    // we run the standard AddGroupMember flow (register_pending_invite +
    // kp_req fan-out). The token is already strictly 32 bytes thanks to parse_qr_invite_slice;
    // the SEC-5 strip discarded unverified ones.
    //
    // `lxmf.source_hash` is the sender's identity_hash; resolve via path_table
    // into the LXMF dest_hash (mirror of the kp_req handler pattern).
    if let Some(ref token_bytes) = lxmf.qr_invite_token {
        let Some((scanner_dest, recipient_pub)) = source_resolved.as_ref() else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                "GROUP-FS F10 S4: qr_invite incoming but no path for sender — drop",
            );
            return true;
        };
        let scanner_dest = *scanner_dest;
        let recipient_pub = recipient_pub.clone();
        let now_ms = clock.unix_ms_i64();
        let Some(group_id) = group_registry.consume_invite_token(token_bytes, now_ms) else {
            tracing::debug!(
                source = %hex::encode(scanner_dest),
                "GROUP-FS F10 S4: qr_invite token unknown/expired — drop",
            );
            return true;
        };
        // Admin-block: if the scanner was blocked — silent drop without AddGroupMember.
        if group_registry.is_blocked(&group_id, &scanner_dest) {
            tracing::info!(
                source = %hex::encode(scanner_dest),
                group = %hex::encode(&group_id),
                "GROUP-FS F10 S4: qr_invite scanner blocked — drop",
            );
            return true;
        }
        emit(
            tx,
            NodeEvent::QrInviteAccepted {
                group_id: group_id.clone(),
                scanner_dest_hash: scanner_dest,
            },
        );
        // Standard AddGroupMember flow: register pending-invite + kp_req to the scanner.
        // The Invite right is asked about inside: the token was issued by us ourselves, so
        // on the standard path the actor is owner/admin, and the gate passes.
        if let Err(e) = group_registry.register_pending_invite(me, &group_id, scanner_dest, now_ms)
        {
            tracing::warn!(
                error = ?e,
                group = %hex::encode(&group_id),
                "GROUP-FS F10 S4: register_pending_invite failed after qr_invite consume",
            );
            return true;
        }
        let signed = min_lxmf::build_kp_request(me, scanner_dest, now_f64);
        send_opportunistic(
            transport,
            me,
            scanner_dest,
            &recipient_pub,
            &signed,
            blocked_sends,
            tx,
            store,
            clock.unix_ms_i64(),
            push,
        )
        .await;
        tracing::debug!(
            source = %hex::encode(scanner_dest),
            group = %hex::encode(&group_id),
            "GROUP-FS F10 S4: qr_invite consumed → kp_req sent",
        );
        return true;
    }

    // (5) GROUP-FS F5: incoming group application message. Session lookup
    // by group_id; Session::decrypt self-verifies the MLS level.
    if let Some(ref app) = lxmf.group_msg {
        let Some(session) = group_registry.session_mut(&app.group_id) else {
            if let Some(sink) = tx.as_ref() {
                sink.note_group_msg_unknown_group();
            }
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(&app.group_id),
                "GROUP-FS F5: app_msg for an unknown group — drop",
            );
            return true;
        };
        match session.decrypt_with_sender(&app.ciphertext) {
            Ok((plaintext, sender_cred)) => {
                // `GROUP-CONTROL-NO-APPLY-ACK`: narrowed ack — a successful
                // decrypt only proves ITS OWN sender reached this epoch, not
                // every outstanding target in the group (the bug this line
                // replaces: `ack_outstanding_for_group` cleared retries even
                // for members who never received anything, maintainer diagnosis
                // 2026-09-14). `sender_cred` comes from MLS `decrypt`
                // itself, not the LXMF envelope's `source_hash` — a relay
                // could carry the packet without being its MLS sender.
                let observed_epoch = session.current_epoch();
                group_registry.note_opened(&app.ciphertext);
                let acked = group_registry.ack_outstanding_for_target(
                    &app.group_id,
                    &sender_cred,
                    observed_epoch,
                );
                if acked > 0 {
                    tracing::debug!(
                        group = %hex::encode(&app.group_id),
                        observed_epoch,
                        acked,
                        "GROUP-FS F6 S3: outstanding fan-outs acked (app-msg)",
                    );
                }
                note_group_sender(group_registry, &app.group_id, &sender_cred, store, tx);
                // TASK-208: the author is the MLS sender, not the carrier.
                let Some(author) =
                    group_registry.author_of(&app.group_id, &sender_cred, lxmf.source_hash)
                else {
                    warn_unattributed(&app.group_id, lxmf.source_hash);
                    return true;
                };
                let Some((msg_ts_ms, body)) = crate::group_app::parse_live(&plaintext) else {
                    warn_unframed(&app.group_id, lxmf.source_hash);
                    return true;
                };
                // F5-group-history-ffi: persist incoming before emit; TASK-170 §5:
                // the row's time is the sender's stamp.
                let delivered = deliver_group_message(
                    group_registry,
                    store,
                    tx,
                    spool,
                    &app.group_id,
                    author,
                    &sender_cred,
                    msg_ts_ms,
                    body.to_vec(),
                    clock.unix_ms_i64(),
                );
                tracing::debug!(
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(&app.group_id),
                    delivered,
                    "GROUP-FS F5: app_msg decrypted",
                );
            }
            Err(e) => {
                if let Some(sink) = tx.as_ref() {
                    sink.note_group_decrypt_failed(&e);
                }
                // GROUP-FS F6 S3: a message of an epoch ahead of ours waits
                // for its Commit; the flush after `apply_commit` retries it.
                // TASK-220: anything else never opens — no past epoch
                // secrets are kept, and a generation out of the window stays
                // out — so its carrier, which already holds our delivery
                // proof, hears of the loss instead.
                let ahead = waits_for_commit(session, &app.ciphertext);
                if ahead {
                    group_registry.buffer_app_msg(
                        app.group_id.clone(),
                        app.ciphertext.clone(),
                        lxmf.source_hash,
                        clock.unix_ms_i64(),
                    );
                } else {
                    group_registry.queue_nack(lxmf.source_hash, &app.group_id, &app.ciphertext);
                }
                send_group_nacks(
                    clock,
                    tx,
                    me,
                    transport,
                    path_table,
                    group_registry,
                    blocked_sends,
                    store,
                    push,
                )
                .await;
                tracing::debug!(
                    error = ?e,
                    ahead,
                    source = %hex::encode(lxmf.source_hash),
                    group = %hex::encode(&app.group_id),
                    "GROUP-FS F6 S3: app_msg decrypt failed",
                );
            }
        }
        return true;
    }

    // (5b) TASK-170 §5: deferred group messages, sent in the sender's PQ
    // pair rather than re-encrypted in MLS.
    if let Some(catchup) = &lxmf.group_catchup {
        let source = source_resolved.as_ref().map(|(_, public)| public);
        let pairs = &push.pairs.registry;
        // TASK-245 step 4: a catch-up a node kept may be as old as the
        // node keeps it.
        let max_age_ms = if from_storage_node {
            crate::group_app::GROUP_CATCHUP_STORED_MAX_AGE_MS
        } else {
            crate::group_app::GROUP_CATCHUP_MAX_AGE_MS
        };
        receive_group_catchup(
            clock,
            tx,
            spool,
            store,
            group_registry,
            pairs,
            lxmf,
            catchup,
            source,
            max_age_ms,
        );
        return true;
    }

    // (5c) TASK-220: a member names group messages of ours it can never
    // open; what is kept goes again as a catch-up over the pair.
    if let Some(nack) = &lxmf.group_nack {
        resend_on_group_nack(
            clock,
            tx,
            me,
            transport,
            source_resolved.as_ref(),
            nack,
            group_registry,
            blocked_sends,
            store,
            push,
        )
        .await;
        return true;
    }

    // (6) `GROUP-CONTROL-NO-APPLY-ACK`: incoming `min:group_ack` — a member
    // confirms it decrypted+applied the Welcome/Commit we sent it, at
    // `epoch`. Unicast, receiver-only (decision 2026-09-14): resolve the
    // acker's MLS credential the same way `sign_admin_cert` does
    // (`credential_of`) and clear only THAT target's outstanding entry —
    // this is the primary ack signal (a1), narrower than the app-msg path
    // above by construction (one dest ⇒ one credential ⇒ one entry).
    if let Some(ack) = &lxmf.group_ack {
        let Some(cred) = group_registry.credential_of(&ack.group_id, lxmf.source_hash) else {
            tracing::debug!(
                source = %hex::encode(lxmf.source_hash),
                group = %hex::encode(&ack.group_id),
                "GROUP-CONTROL-NO-APPLY-ACK: group_ack from an unknown in group dest — drop",
            );
            return true;
        };
        let acked = group_registry.ack_outstanding_for_target(&ack.group_id, &cred, ack.epoch);
        if acked > 0 {
            // UI two-state transition (decision 2026-09-14): "Invited" → "In group",
            // no intermediate state.
            emit(
                tx,
                NodeEvent::GroupMemberJoinConfirmed {
                    group_id: ack.group_id.clone(),
                    member_dest_hash: lxmf.source_hash,
                    epoch: ack.epoch,
                },
            );
        }
        tracing::debug!(
            source = %hex::encode(lxmf.source_hash),
            group = %hex::encode(&ack.group_id),
            epoch = ack.epoch,
            acked,
            "GROUP-CONTROL-NO-APPLY-ACK: group_ack processed",
        );
        return true;
    }

    false
}

/// TASK-220: whether a group message `session` refused names an epoch ahead
/// of it — the only refusal a later Commit can turn into a message.
fn waits_for_commit(session: &min_ratchet::Session, ciphertext: &[u8]) -> bool {
    min_ratchet::message_epoch(ciphertext).is_some_and(|epoch| epoch > session.current_epoch())
}

/// TASK-220: send the NACKs waiting, each to the member that carried the
/// messages it names, through the funnel like any group meta. A loss is
/// counted named when its NACK left or waits for the carrier's bundle, and
/// unnamed when the queue refused it, the carrier has no path, or the send
/// was dropped.
#[allow(clippy::too_many_arguments)]
async fn send_group_nacks<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    me: &PrivateIdentity,
    transport: &T,
    path_table: &PathTable,
    group_registry: &mut crate::group_session::GroupRegistry,
    blocked_sends: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    store: &mut min_store::Store,
    push: &mut MetaResourcePush<'_>,
) {
    use crate::group_nack::NackCounter;
    let note = |counter: NackCounter, count: usize| {
        if let Some(sink) = tx.as_ref().filter(|_| count > 0) {
            sink.note_group_nack(counter, count);
        }
    };
    let (nacks, refused) = group_registry.take_nacks();
    note(NackCounter::Unnamed, refused);
    for (carrier, nack) in nacks {
        let count = nack.hashes.len();
        let Some(entry) = path_table.get(&carrier) else {
            note(NackCounter::Unnamed, count);
            warn!(
                carrier = %hex::encode(carrier),
                count,
                "TASK-220: no path to the carrier, lost group messages unnamed"
            );
            continue;
        };
        let identity = entry.public_identity.clone();
        let wire = match min_lxmf::build_group_nack(me, carrier, clock.unix_secs_f64(), &nack) {
            Ok(wire) => wire,
            Err(e) => {
                note(NackCounter::Unnamed, count);
                warn!(error = %e, count, "TASK-220: NACK refused by its builder");
                continue;
            }
        };
        let outcome = send_opportunistic(
            transport,
            me,
            carrier,
            &identity,
            &wire,
            blocked_sends,
            tx,
            store,
            clock.unix_ms_i64(),
            push,
        )
        .await;
        let counter = match outcome {
            OpportunisticSend::Dropped => NackCounter::Unnamed,
            OpportunisticSend::Sent | OpportunisticSend::Held => NackCounter::Named,
        };
        note(counter, count);
        debug!(
            carrier = %hex::encode(carrier),
            group = %hex::encode(&nack.group_id),
            count,
            ?outcome,
            "TASK-220: lost group messages named to their carrier"
        );
    }
}

/// TASK-220: `source` named in `nack` group messages of ours it can never
/// open. Each one this node still keeps, sent to that member and not yet
/// resent to it, goes again as a catch-up over the pair — if the member is
/// still a leaf of the group (`wires_to_release`). The rest is counted
/// refused. A NACK from a source with no verified identity resends nothing.
#[allow(clippy::too_many_arguments)]
async fn resend_on_group_nack<T: Transport>(
    clock: Clock,
    tx: &Option<EventSink>,
    me: &PrivateIdentity,
    transport: &T,
    source: Option<&([u8; ADDRESS_LEN], PublicIdentity)>,
    nack: &min_lxmf::GroupNack,
    group_registry: &mut crate::group_session::GroupRegistry,
    blocked_sends: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    store: &mut min_store::Store,
    push: &mut MetaResourcePush<'_>,
) {
    use crate::group_nack::NackCounter;
    use crate::pair_wait::WaitPayload;
    let note = |counter: NackCounter, count: usize| {
        if let Some(sink) = tx.as_ref().filter(|_| count > 0) {
            sink.note_group_nack(counter, count);
        }
    };
    let Some((peer, identity)) = source else {
        note(NackCounter::Refused, nack.hashes.len());
        debug!("TASK-220: NACK from a source with no path, nothing resent");
        return;
    };
    let now_ms = clock.unix_ms_i64();
    let cred = identity.sign_pub_bytes();
    let group_id: Arc<[u8]> = Arc::from(nack.group_id.as_slice());
    let mut waiting = Vec::new();
    for hash in &nack.hashes {
        match group_registry.take_kept(&nack.group_id, hash, &cred, now_ms) {
            Ok(kept) => waiting.push(WaitPayload::GroupApp {
                group_id: Arc::clone(&group_id),
                msg_ts_ms: kept.msg_ts_ms,
                body: kept.body,
            }),
            Err(reason) => {
                note(NackCounter::Refused, 1);
                debug!(
                    peer = %hex::encode(peer),
                    ?reason,
                    "TASK-220: a named group message is not resent"
                );
            }
        }
    }
    if waiting.is_empty() {
        return;
    }
    let (wires, resent) = wires_to_release(
        me,
        *peer,
        identity,
        waiting,
        group_registry,
        tx,
        now_ms,
        Release::Nack,
    );
    for wire in wires {
        send_opportunistic(
            transport,
            me,
            *peer,
            identity,
            &wire,
            blocked_sends,
            tx,
            store,
            now_ms,
            push,
        )
        .await;
        // §7.3: what went under a pair is kept, so a dead pair sends it
        // again — a resend on a NACK is no exception.
        let key = min_identity::full_hash(&wire);
        let recorded = push
            .pairs
            .proofs
            .attach_resend(peer, &key, WaitPayload::Wire(wire));
        if let Some(sink) = tx {
            sink.note_unproven(&recorded, push.pairs.proofs.bytes());
        }
    }
    note(NackCounter::Resent, resent);
    info!(
        peer = %hex::encode(peer),
        group = %hex::encode(&nack.group_id),
        resent,
        "TASK-220: group messages a member could not open resent as a catch-up"
    );
}

/// TASK-170 §5, steps 1–5: take a catch-up from `lxmf.source_hash`, which
/// signed it for this node. `source` is the identity it verified against.
///
/// Taken only when addressed here (a member could otherwise hand a copy on
/// to another), per message only when younger than `max_age_ms`
/// (`GROUP_CATCHUP_MAX_AGE_MS`, or longer for a copy a node kept), and only from a leaf of a group held here
/// whose signature key and credential are the source's Ed25519. That key
/// is the dedup key too; the author shown still comes from `author_of`.
/// The sender is noted alive, but no outstanding retry is acked: a
/// catch-up does not prove it reached this node's epoch.
///
/// A source that is not yet a leaf of a group held here is held until the
/// Commit that makes it one (`catchup_hold`), graded by the trust its
/// inbound pair records in `pairs`.
#[allow(clippy::too_many_arguments)]
fn receive_group_catchup(
    clock: Clock,
    tx: &Option<EventSink>,
    spool: GroupSpool<'_>,
    store: &mut min_store::Store,
    group_registry: &mut crate::group_session::GroupRegistry,
    pairs: &min_ratchet::pair_registry::PairRegistry,
    lxmf: &crate::events::LxmfOutcome,
    catchup: &min_lxmf::GroupCatchup,
    source: Option<&PublicIdentity>,
    max_age_ms: i64,
) {
    let group_id = catchup.group_id.as_slice();
    if lxmf.destination_hash != my_lxmf_dest_hash(spool.me) {
        if let Some(sink) = tx.as_ref() {
            sink.note_group_catchup_wrong_dest();
        }
        debug!(
            source = %hex::encode(lxmf.source_hash),
            dest = %hex::encode(lxmf.destination_hash),
            "group catch-up for another dest — drop",
        );
        return;
    }
    let now_ms = clock.unix_ms_i64();
    let oldest_ms = now_ms.saturating_sub(max_age_ms);
    let (fresh, stale): (Vec<_>, Vec<_>) = catchup
        .messages
        .iter()
        .partition(|m| m.msg_ts_ms >= oldest_ms);
    for _ in &stale {
        if let Some(sink) = tx.as_ref() {
            sink.note_group_catchup_stale();
        }
    }
    if fresh.is_empty() {
        return;
    }
    let dedup_oldest_ms = now_ms.saturating_sub(crate::group_app::GROUP_CATCHUP_MAX_AGE_MS);
    let past_dedup = fresh
        .iter()
        .filter(|m| m.msg_ts_ms < dedup_oldest_ms)
        .count();
    if past_dedup > 0 {
        if let Some(sink) = tx.as_ref() {
            sink.note_group_catchup_past_dedup(past_dedup);
        }
    }
    let Some(session) = group_registry.session_mut(group_id) else {
        if let Some(sink) = tx.as_ref() {
            sink.note_group_catchup_unheld();
        }
        debug!(
            source = %hex::encode(lxmf.source_hash),
            group = %hex::encode(group_id),
            "group catch-up for a group not held — drop",
        );
        return;
    };
    // Verified means verified against the path table's identity.
    let Some(source) = source else {
        debug!(source = %hex::encode(lxmf.source_hash), "group catch-up, no path — drop");
        return;
    };
    let sender_key = source.sign_pub_bytes();
    if !session.has_member_signature_key(&sender_key, Some(&sender_key)) {
        let trust = pairs
            .sender_trust(&lxmf.source_hash)
            .unwrap_or(min_ratchet::pair_registry::SenderTrust::Stranger);
        for message in fresh {
            let entry = crate::catchup_hold::HeldCatchup::new(
                group_id,
                &sender_key,
                lxmf.source_hash,
                trust,
                message.msg_ts_ms,
                message.body.clone(),
            );
            let evictions = group_registry.hold_catchup(entry, now_ms);
            if let Some(sink) = tx.as_ref() {
                sink.note_group_catchup_held_evicted(evictions);
            }
        }
        debug!(
            source = %hex::encode(lxmf.source_hash),
            group = %hex::encode(group_id),
            ?trust,
            "group catch-up from a non-member at our epoch — held",
        );
        return;
    }
    let messages = fresh.into_iter().map(|m| (m.msg_ts_ms, m.body.clone()));
    deliver_catchup(
        group_registry,
        store,
        tx,
        spool,
        group_id,
        &sender_key,
        lxmf.source_hash,
        messages,
        now_ms,
    );
}

/// TASK-170 §5, steps 4–5: deliver catch-up messages of `sender_key`,
/// carried by `source`, once each.
#[allow(clippy::too_many_arguments)]
fn deliver_catchup(
    group_registry: &mut crate::group_session::GroupRegistry,
    store: &mut min_store::Store,
    tx: &Option<EventSink>,
    spool: GroupSpool<'_>,
    group_id: &[u8],
    sender_key: &[u8],
    source: [u8; ADDRESS_LEN],
    messages: impl IntoIterator<Item = (i64, Vec<u8>)>,
    now_ms: i64,
) {
    note_group_sender(group_registry, group_id, sender_key, store, tx);
    let Some(author) = group_registry.author_of(group_id, sender_key, source) else {
        warn_unattributed(group_id, source);
        return;
    };
    for (msg_ts_ms, body) in messages {
        deliver_group_message(
            group_registry,
            store,
            tx,
            spool,
            group_id,
            author,
            sender_key,
            msg_ts_ms,
            body,
            now_ms,
        );
    }
}

/// TASK-170 §5: after a Commit of `group_id` merged, deliver the held
/// catch-ups whose sender it made a leaf; a message aged past
/// `GROUP_CATCHUP_MAX_AGE_MS` while held is dropped as stale.
fn release_held_catchups(
    clock: Clock,
    tx: &Option<EventSink>,
    spool: GroupSpool<'_>,
    store: &mut min_store::Store,
    group_registry: &mut crate::group_session::GroupRegistry,
    group_id: &[u8],
) {
    let now_ms = clock.unix_ms_i64();
    let oldest_ms = now_ms.saturating_sub(crate::group_app::GROUP_CATCHUP_MAX_AGE_MS);
    for held in group_registry.release_held_catchups(group_id) {
        if held.msg_ts_ms < oldest_ms {
            if let Some(sink) = tx.as_ref() {
                sink.note_group_catchup_stale();
            }
            continue;
        }
        deliver_catchup(
            group_registry,
            store,
            tx,
            spool,
            group_id,
            &held.sender_key,
            held.source,
            [(held.msg_ts_ms, held.body)],
            now_ms,
        );
    }
}

/// A group message from `sender_cred` decrypted. The first one
/// from a member other than the inviter confirms a group we joined; the
/// UI hears it once through `GroupLivenessConfirmed`.
/// TASK-208: a group message whose MLS sender the map places at a dest other
/// than its carrier, while its own dest is unknown, has no author we can name.
fn warn_unattributed(group_id: &[u8], carrier: [u8; ADDRESS_LEN]) {
    warn!(
        group = %hex::encode(group_id),
        carrier = %hex::encode(carrier),
        "group message dropped: its MLS sender is not the carrier and its dest is unknown",
    );
}

/// TASK-170 §5, hard cutover (§8): a group plaintext without the live frame
/// (`group_app`) is not read.
/// TASK-170 §5, step 5: the one delivery of a group message, on every path
/// that emits `GroupMessageReceived`. A repeat — remembered by this process,
/// or already a row from before a restart — gets neither a row nor an
/// event. A locked store refuses the row: it goes to the spool and becomes
/// a row on unlock (TASK-219), the event still goes now, and the in-memory
/// set is the only dedup until then. Returns whether it was delivered.
///
/// A repeat is keyed by `sender_key` (the MLS credential), not by `author`:
/// `author` can name the carrier, and two copies can come by two.
#[allow(clippy::too_many_arguments)]
fn deliver_group_message(
    group_registry: &mut crate::group_session::GroupRegistry,
    store: &min_store::Store,
    tx: &Option<EventSink>,
    spool: GroupSpool<'_>,
    group_id: &[u8],
    author: [u8; ADDRESS_LEN],
    sender_key: &[u8],
    msg_ts_ms: i64,
    body: Vec<u8>,
    now_ms: i64,
) -> bool {
    use crate::group_dedup::Sighting;
    match group_registry.sight_message(group_id, sender_key, msg_ts_ms, &body, now_ms) {
        Sighting::Repeat => return false,
        Sighting::New { evicted_young } => {
            if evicted_young {
                if let Some(sink) = tx.as_ref() {
                    sink.note_group_dedup_mem_evicted_young();
                }
            }
        }
    }
    let recv_ts_ms = group_recv_ts_ms(msg_ts_ms, now_ms);
    match store.group_inbox_insert(
        group_id, author, sender_key, false, &body, msg_ts_ms, recv_ts_ms,
    ) {
        Ok(Some(_)) => {}
        Ok(None) => return false,
        Err(min_store::StoreError::Locked) => {
            let rec = crate::spool::GroupSpoolRecord {
                group_id: group_id.to_vec(),
                author,
                sender_key: sender_key.to_vec(),
                msg_ts_ms,
                recv_ts_ms,
                body: body.clone(),
            };
            crate::handlers::spool_locked_group_message(
                store,
                spool.me,
                spool.background_delivery,
                &rec,
            );
        }
        Err(e) => {
            warn!(error = %e, "F5 group_inbox_insert (incoming) failed; the event still goes")
        }
    }
    emit(
        tx,
        NodeEvent::GroupMessageReceived {
            group_id: group_id.to_vec(),
            sender: author,
            plaintext: body,
        },
    );
    true
}

fn warn_unframed(group_id: &[u8], carrier: [u8; ADDRESS_LEN]) {
    warn!(
        group = %hex::encode(group_id),
        carrier = %hex::encode(carrier),
        "group message dropped: its plaintext has no live frame",
    );
}

fn note_group_sender(
    group_registry: &mut crate::group_session::GroupRegistry,
    group_id: &[u8],
    sender_cred: &[u8],
    store: &mut min_store::Store,
    tx: &Option<EventSink>,
) {
    match group_registry.note_app_sender(group_id, sender_cred, store) {
        Ok(true) => emit(
            tx,
            NodeEvent::GroupLivenessConfirmed {
                group_id: group_id.to_vec(),
            },
        ),
        Ok(false) => {}
        Err(e) => warn!(
            group = %hex::encode(group_id),
            error = ?e,
            "TASK-3: persisting the group confirmation failed",
        ),
    }
}

fn emit_lxmf_or_apply_receipt(
    clock: Clock,
    tx: &Option<EventSink>,
    store: &min_store::Store,
    me: &PrivateIdentity,
    lxmf: crate::events::LxmfOutcome,
) {
    let is_meta = lxmf.content.is_empty() && lxmf.title.is_empty();
    if is_meta {
        // MSGR-DELIVERY (SIM-FIND-8): confirmation of delivery of our message.
        // It comes FIRST among the meta branches and always `return`s — the ACK must neither
        // land in the history nor (above all) generate a reply ACK: a loop of two
        // nodes endlessly confirming confirmations would easily arise.
        if let Some(msg_hash) = lxmf.delivery_ack {
            apply_incoming_delivery_ack(tx, store, lxmf.source_hash, msg_hash);
            return;
        }
        if let Some(read_to_f64) = lxmf.read_to {
            let now = clock.unix_ms_i64();
            match store.outbox_mark_read_to(lxmf.source_hash, read_to_f64, now) {
                Ok(count) => emit(
                    tx,
                    NodeEvent::ReadReceiptApplied {
                        peer_hash: lxmf.source_hash,
                        read_to_f64,
                        count,
                    },
                ),
                Err(e) => warn!(error = %e, "outbox_mark_read_to failed (read-receipt drop)"),
            }
            return;
        }
        if let Some(r) = lxmf.reaction {
            apply_incoming_reaction(clock, tx, store, lxmf.source_hash, r);
            return;
        }
        // MSGR-EDITDEL B3: the peer author edits its previously sent message.
        // Applied to the inbox (our copy of their message). SEC-5 fired: edit_ref
        // zeroed on !verified in from_parsed → only the verified one reaches here.
        if let Some(e) = lxmf.edit_ref {
            let now = clock.unix_ms_i64();
            let bytes = e.new_content.as_bytes().to_vec();
            match store.inbox_set_edit(lxmf.source_hash, e.target_ts, &bytes, now) {
                Ok(count) => emit(
                    tx,
                    NodeEvent::EditApplied {
                        peer_hash: lxmf.source_hash,
                        target_ts_f64: e.target_ts,
                        new_content: bytes,
                        edit_at_ms: now,
                        count,
                    },
                ),
                Err(err) => warn!(error = %err, "inbox_set_edit failed (edit drop)"),
            }
            return;
        }
        if let Some(target_ts) = lxmf.delete_target_ts {
            let now = clock.unix_ms_i64();
            match store.inbox_set_deleted(lxmf.source_hash, target_ts, now) {
                Ok(count) => emit(
                    tx,
                    NodeEvent::DeleteApplied {
                        peer_hash: lxmf.source_hash,
                        target_ts_f64: target_ts,
                        deleted_at_ms: now,
                        count,
                    },
                ),
                Err(err) => warn!(error = %err, "inbox_set_deleted failed (delete drop)"),
            }
            return;
        }
        // MSGR-TYPING: a meta marker — fire the event, do not write to the store. SEC-5
        // ensures that unverified typing is zeroed before this point.
        if lxmf.typing {
            emit(
                tx,
                NodeEvent::TypingReceived {
                    peer_hash: lxmf.source_hash,
                },
            );
            return;
        }
        // SCRSEC-2 A: the peer sent a screen policy (min:noss). Persist + FLAG_
        // SECURE — on the UI side. SEC-5 ensures verified-only up to here.
        if let Some(no_screenshot) = lxmf.noss {
            emit(
                tx,
                NodeEvent::ScreenPolicyReceived {
                    peer_hash: lxmf.source_hash,
                    no_screenshot,
                    // FWD-POLICY: no key (old client) ⇒ "did not ask".
                    no_forward: lxmf.nofwd.unwrap_or(false),
                },
            );
            return;
        }
        // FWD-POLICY (unit 15): a packet with ONLY `min:nofwd` (without
        // `min:noss`) does not become an intentional event. Emitting it would mean
        // with `no_screenshot: false`, that is, silently CLEARING from the peer a screenshot
        // policy it had not touched. Our sender always sends both flags
        // in one packet; a single flag is a foreign implementation, and it
        // gets an honest silent drop, not a side effect. In the inbox it
        // will not get there: `carries_meta_payload` knows about `nofwd`.
        // MSGR-PROFILE (unit 16): the peer sent a micro-avatar (min:avatar).
        // Like the policy, it is an event, not an inbox row: the contact's photo lives
        // in their card, not in the correspondence.
        if let Some(avatar) = lxmf.avatar.clone() {
            emit(
                tx,
                NodeEvent::AvatarReceived {
                    peer_hash: lxmf.source_hash,
                    avatar,
                },
            );
            return;
        }
        // SCRSEC-2 notification: the peer took a screenshot (min:ss_taken).
        if lxmf.ss_taken {
            emit(
                tx,
                NodeEvent::ScreenshotTaken {
                    peer_hash: lxmf.source_hash,
                },
            );
            return;
        }
        // GROUP-leave-wire S2: a member leaves the roster. Am I the owner R?
        // Is the sender the real member R? If so → roster_remove_member +
        // RosterMemberLeft. Mirror C-S2 forge-protection: mismatch/unknown
        // → silent drop (the attacker gets no UI event and moves no state).
        if let Some(roster_id_hex) = lxmf.roster_leave.as_deref() {
            apply_incoming_roster_leave(tx, store, me, lxmf.source_hash, roster_id_hex);
            return;
        }
        // GROUP-remove-wire S2: owner R removed a member. Is sender == owner?
        // If member == me → roster_delete + RosterRemovedSelf; otherwise →
        // roster_remove_member + RosterMemberRemoved. Forge → silent drop.
        if let Some(rr) = lxmf.roster_remove.as_ref() {
            apply_incoming_roster_remove(tx, store, me, lxmf.source_hash, rr);
            return;
        }
        // `ONBOARD-3` join-wire: someone who joined by link asks the owner to
        // make them a member. The roster_id travels as a paired channel tag, and
        // a lone signature is not written at all (`encode_payload`), so without
        // `channel_id` this is a foreign implementation — drop. A forgery / a foreign
        // roster / a non-owner / a core-only sender → silent drop inside
        // `apply_incoming_roster_join` (mirror of rost_leave); SEC-5 zeroed the
        // signature for !verified earlier. The branch stands BEFORE channel-post:
        // the request carries the same tag; without this branch it would go there and be
        // silently dropped as a "non-owner post".
        if let Some(sig) = lxmf.roster_join_sig.as_ref() {
            if let Some(roster_id_hex) = lxmf.channel_id.as_deref() {
                if crate::roster_join::apply_incoming_roster_join(
                    store,
                    me,
                    lxmf.source_hash,
                    roster_id_hex,
                    sig,
                    clock.unix_ms_i64(),
                )
                .is_some()
                {
                    emit(
                        tx,
                        NodeEvent::RosterMemberJoined {
                            roster_id_hex: roster_id_hex.to_string(),
                            member_source_hash: lxmf.source_hash,
                        },
                    );
                }
            }
            return;
        }
        // `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the owner pushed a signed
        // invite (min:rost_inv) straight to us. SEC-5 has already nulled the
        // field for an unverified sender (`LxmfOutcome::from_parsed`); the
        // rest of the gate is in `apply_incoming_roster_invite`. The store is
        // not mutated: consent comes from the UI via `NodeApi::roster_accept`.
        if let Some(blob) = lxmf.roster_invite_blob.as_ref() {
            apply_incoming_roster_invite(tx, store, lxmf.source_hash, blob, clock.unix_ms_i64());
            return;
        }
    }
    // MSGR-CHANNEL C-S2: channel post (min:channel set). Resolve the roster
    // in the local store; the sender check (source_hash == hash of
    // roster.owner_identity) protects against forgery — an attacker cannot pass off
    // its own DM as an owner post under the roster_id tag. An unknown roster /
    // a non-owner sender ⇒ silent drop (NOT emitted — the UI does not see
    // garbage). The verified flag is ALREADY ensured by SEC-5 from_parsed (unverified
    // ⇒ channel_id zeroed).
    if let Some(roster_id_hex) = lxmf.channel_id.as_deref() {
        if let Some(roster_id) = parse_roster_id_hex_node(roster_id_hex) {
            match store.roster_get(&roster_id) {
                Ok(Some(row)) => {
                    if let Ok(owner_pub) =
                        min_identity::PublicIdentity::from_hybrid_bytes(&row.owner_identity)
                    {
                        // S8c: owner_identity = hybrid (2016B) ⇒ BOUND ⇒
                        // lxmf_dest_hash_of = binding delivery-dest.
                        // source_hash = the sender's delivery-dest → we compare with
                        // the owner's delivery-dest, not with its identity hash.
                        if lxmf_dest_hash_of(&owner_pub) == lxmf.source_hash {
                            // R-S4 persistence: write INTO roster_posts BEFORE emit.
                            // INSERT OR IGNORE removes duplicates in the fan-out
                            // by several paths. ts_unix → SystemTime::now
                            // (an approximation of `received_at_ms`); ts_f64 = the wire
                            // timestamp (for UI sort and dedup).
                            let now_ms = clock.unix_ms_i64();
                            if let Err(e) = store.roster_post_insert(
                                &roster_id,
                                &lxmf.source_hash,
                                &lxmf.content,
                                lxmf.timestamp,
                                now_ms,
                            ) {
                                warn!(
                                    error = %e,
                                    roster = %roster_id_hex,
                                    "roster_post_insert failed (post will still be emitted)"
                                );
                            }
                            // MSGR-GROUP G-S1: rel_from is valid ONLY if it
                            // matches a real member of the roster. Otherwise
                            // drop the attribution (forward-compat must not break on
                            // garbage). The member lookup without a separate store call is
                            // moved below — here we just propagate the hex for the UI.
                            let relayed_from_hex = lxmf.relayed_from.clone();
                            emit(
                                tx,
                                NodeEvent::ChannelPostReceived {
                                    roster_id_hex: roster_id_hex.to_string(),
                                    source_hash: lxmf.source_hash,
                                    timestamp: lxmf.timestamp,
                                    content: lxmf.content,
                                    relayed_from_hex,
                                },
                            );
                            return;
                        }
                        warn!(
                            roster = %roster_id_hex,
                            "channel-post sender ≠ owner — forge drop"
                        );
                    } else {
                        warn!(roster = %roster_id_hex, "roster.owner_identity corrupt — drop");
                    }
                }
                Ok(None) => {
                    // The roster is not signed locally: silent drop (a fan-out copy
                    // to a non-our identity / a stale roster).
                }
                Err(e) => warn!(error = %e, "roster_get failed (channel-post drop)"),
            }
            return; // channel tag set → do NOT fall through as an ordinary LxmfReceived
        }
        // An invalid roster_id_hex (the encode-side filter normally catches it, but
        // forward-compat: drop instead of emit-as-DM).
        warn!(roster = %roster_id_hex, "channel_id invalid hex — drop");
        return;
    }
    // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: a second copy of an already delivered
    // message. The gate stands HERE, at the single point where `LxmfReceived` is emitted,
    // and not at each of the four receive paths: diverging, they would give "a duplicate
    // visible only via Resource" — the very class the receive tail was
    // brought together in `ingest_secure_app_body` (`PKT-F12-mtu-policy`). Meta messages
    // do not reach here (the branches above all `return`), so the flag refers
    // only to bodies — and those are deduplicated by `inbox_insert_full`.
    if lxmf.duplicate {
        return;
    }
    emit(
        tx,
        NodeEvent::LxmfReceived {
            source_hash: lxmf.source_hash,
            timestamp: lxmf.timestamp,
            title: lxmf.title,
            content: lxmf.content,
            verified: lxmf.verified,
            reply_quote: lxmf.reply_quote,
            image: lxmf.image,
            files: lxmf.files,
            resource_rhash_hex: lxmf.resource_rhash_hex,
            via_relay: lxmf.via_relay,
        },
    );
}

/// MSGR-CHANNEL C-S2 helper: hex → 16B roster_id. Return `None` =
/// invalid (drop). `parse_roster_id_hex` itself lives in min-ffi; here it is
/// duplicated as a sync version without alloc for the node-loop hot path.
fn parse_roster_id_hex_node(s: &str) -> Option<[u8; 16]> {
    let mut out = [0u8; 16];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// MSGR-REACT: apply an incoming reaction (side=Theirs) to the store. The target
/// may be in our outbox (the peer reacts to our message) OR in the inbox
/// (the peer self-reacts to its own message, which we received).
/// We try the outbox first — the more frequent scenario. Emits ReactionApplied
/// regardless of count (the UI applies it optimistically; count=0 = a legacy
/// row without lxmf_ts).
/// MSGR-DELIVERY (SIM-FIND-8): apply an incoming delivery confirmation.
///
/// The `msg_hash` is sent by the recipient AFTER it has decrypted and recorded our
/// message, so the transition goes straight to the terminal `DeliveredLxmf` — "it lies
/// with the addressee", not "the bytes arrived".
///
/// Idempotence (SIM-FIND-4 class): `outbox_mark_delivered` does not downgrade
/// the status (`WHERE status IN (...)`), so a duplicate ACK is a silent no-op. The event
/// is emitted again all the same: it is unambiguous (`Delivered`), and the UI applies it
/// idempotently; keeping silent would be worse — the first event could be lost at the
/// seam with a UI restart.
///
/// An unknown `msg_hash` (the row was cleaned by retention, or an ACK for someone else's) —
/// debug and exit, without an error: this is not an anomaly but a normal race with the GC.
/// `RATCHET-RX-SNAPSHOTS-PATH-TABLE-PRE-AUTH`: the snapshot of pubkey halves for
/// `on_link_message`, which the `spawn_blocking` closure must carry
/// `'static`.
///
/// Previously the snapshot was built over the **whole** path table for each incoming
/// `CONTEXT_RATCHET` packet — before any authentication, the ceiling
/// `MAX_KNOWN_DESTINATIONS` = 4096 (`min-path/src/lib.rs`). The comment in
/// place justified it with "the table is small". That is true only because of the scene:
/// the cap of 4096 is exactly what lets it grow that large.
///
/// The premise on which the narrowing to ONE record rests: `peer_pub_lookup` is
/// queried in exactly one place — `check_identity_binding`, and all three of its
/// callers (`RESPONSE_AND_KP`, `WELCOME`, `complete_rekey`
/// in `ratchet_session.rs`) take `peer_dest` from `link_to_dest[link_id]`, that is,
/// from the same `dest_for_link` as here. The `BUNDLE_REQUEST` arm, which only
/// sets up this link, does not touch `peer_pub_lookup` at all.
///
/// If the premise went stale, the lookup would return `None`, which `check_identity_binding`
/// reads as "the peer has not announced an identity" and kills the session. So at the site
/// stands a miss counter with `warn!`: this cannot degenerate silently.
fn ratchet_peer_pub_snapshot(
    path_table: &PathTable,
    peer_dest: Option<[u8; ADDRESS_LEN]>,
) -> HashMap<[u8; ADDRESS_LEN], [u8; 32]> {
    peer_dest
        .and_then(|dest| {
            path_table
                .get(&dest)
                .map(|e| (dest, e.public_identity.sign_pub_bytes()))
        })
        .into_iter()
        .collect()
}

fn apply_incoming_delivery_ack(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    peer_hash: [u8; ADDRESS_LEN],
    msg_hash: [u8; 16],
) {
    let found = match store.outbox_by_msg_hash(&msg_hash, &peer_hash) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, "MSGR-DELIVERY: lookup by msg_hash failed — ACK lost");
            return;
        }
    };
    let Some((outbox_id, send_id)) = found else {
        debug!(
            peer = %hex::encode(peer_hash),
            msg_hash = %hex::encode(msg_hash),
            "MSGR-DELIVERY: ACK for an unknown row (retention/foreign) — ignored",
        );
        return;
    };
    if let Err(e) = store.outbox_mark_delivered(outbox_id, min_store::outbox::ProofKind::Lxmf) {
        warn!(error = %e, outbox_id, "MSGR-DELIVERY: mark_delivered failed");
        return;
    }
    debug!(
        peer = %hex::encode(peer_hash),
        outbox_id,
        "MSGR-DELIVERY: delivered (recipient's ACK)",
    );
    if let Some(send_id) = send_id {
        emit(
            tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Delivered {
                    kind: ProofKind::Lxmf,
                },
            },
        );
    }
}

fn apply_incoming_reaction(
    clock: Clock,
    tx: &Option<EventSink>,
    store: &min_store::Store,
    peer_hash: [u8; ADDRESS_LEN],
    reaction: min_lxmf::ReactionRef,
) {
    let now = clock.unix_ms_i64();
    let ts = reaction.target_ts;
    let emoji = reaction.emoji;
    let try_apply = |table: &str, n: u64| {
        emit(
            tx,
            NodeEvent::ReactionApplied {
                peer_hash,
                target_ts_f64: ts,
                emoji: emoji.clone(),
                side: min_store::ReactionSide::Theirs,
                count: n,
            },
        );
        if n == 0 {
            tracing::debug!(
                table,
                target_ts = ts,
                "reaction target not found in {table} (legacy/no ts)"
            );
        }
    };
    match store.outbox_set_reaction(peer_hash, ts, min_store::ReactionSide::Theirs, &emoji, now) {
        Ok(n) if n > 0 => {
            try_apply("outbox", n);
            return;
        }
        Ok(_) => {}
        Err(e) => {
            warn!(error = %e, "outbox_set_reaction failed (incoming react drop)");
            return;
        }
    }
    // Fallback: the peer self-reacts to its own message (our inbox).
    match store.inbox_set_reaction(peer_hash, ts, min_store::ReactionSide::Theirs, &emoji, now) {
        Ok(n) => try_apply("inbox", n),
        Err(e) => warn!(error = %e, "inbox_set_reaction failed (incoming react drop)"),
    }
}

/// GROUP-leave-wire S2: apply an incoming roster-leave. Mirror of C-S2
/// forge protection — silent drop on any mismatch (the attacker will not get a
/// UI event and moves no state). Am I the owner R, and is the sender the real member R?
/// R → roster_remove_member + RosterMemberLeft.
fn apply_incoming_roster_leave(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    me: &PrivateIdentity,
    source_hash: [u8; ADDRESS_LEN],
    roster_id_hex: &str,
) {
    let Some(roster_id) = parse_roster_id_hex_node(roster_id_hex) else {
        return;
    };
    let row = match store.roster_get(&roster_id) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, "roster_get failed (rost_leave drop)");
            return;
        }
    };
    // Am I the owner R? If the roster is local but I am not the owner — silent drop
    // (I am simply a member; leave must go to the owner, not to a member). S8c:
    // owner_identity = 2016B hybrid; matching by the core prefix [..64].
    if row.owner_identity.get(..64) != Some(&me.public().to_bytes()[..]) {
        return;
    }
    // Is the sender the real member R? Compare the 16B hash via PublicIdentity.
    let members = match store.roster_list_members(&roster_id) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "roster_list_members failed (rost_leave drop)");
            return;
        }
    };
    let matched = members.into_iter().find_map(|m| {
        // S8c: member_identity = hybrid (2016B) ⇒ from_hybrid_bytes gives a BOUND
        // identity, lxmf_dest_hash_of = the binding address = the sender's source_hash.
        let pk = min_identity::PublicIdentity::from_hybrid_bytes(&m.member_identity).ok()?;
        // source_hash = the sender's delivery-dest → we compare the member's dest-hash.
        (lxmf_dest_hash_of(&pk) == source_hash).then_some(m.member_identity)
    });
    let Some(member_identity) = matched else {
        return;
    };
    if let Err(e) = store.roster_remove_member(&roster_id, &member_identity) {
        warn!(error = %e, "roster_remove_member failed (rost_leave drop)");
        return;
    }
    emit(
        tx,
        NodeEvent::RosterMemberLeft {
            roster_id_hex: roster_id_hex.to_string(),
            member_source_hash: source_hash,
        },
    );
}

/// GROUP-remove-wire S2: apply an incoming roster-remove. Mirror of C-S2
/// forge protection. sender == hash(owner) — mandatory. If member ==
/// me (by the 64B pubkey, NOT the 16B hash — collision risk) → roster_delete +
/// RosterRemovedSelf; otherwise → roster_remove_member + RosterMemberRemoved.
fn apply_incoming_roster_remove(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    me: &PrivateIdentity,
    source_hash: [u8; ADDRESS_LEN],
    rr: &min_lxmf::RosterRemoveRef,
) {
    let Some(roster_id) = parse_roster_id_hex_node(&rr.roster_id_hex) else {
        return;
    };
    let row = match store.roster_get(&roster_id) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => {
            warn!(error = %e, "roster_get failed (rost_remove drop)");
            return;
        }
    };
    let owner_pub = match min_identity::PublicIdentity::from_hybrid_bytes(&row.owner_identity) {
        Ok(p) => p,
        Err(_) => {
            warn!("roster.owner_identity corrupt (rost_remove drop)");
            return;
        }
    };
    let members = match store.roster_list_members(&roster_id) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "roster_list_members failed (rost_remove drop)");
            return;
        }
    };
    // `ROSTER-REMOVE-RECV-IDHASH`: we compare the owner's **delivery-dest**, not
    // its identity hash. The `source_hash` of an incoming LXMF is the address of the
    // sender's `lxmf/delivery` (`min_lxmf::lxmf_source_hash`), while
    // `PublicIdentity::hash()` is the hash of the keys themselves. They cannot match by
    // construction (`dest = SHA-256(name_hash ‖ identity_hash)`), so here EVERY incoming
    // roster-remove was silently dropped, regardless of the sender.
    // The neighbouring receivers — `apply_incoming_roster_leave` and channel-post —
    // compare dest-hash; exactly this site diverged.
    //
    // `ROSTER-ADMIN-REMOVE-DEAD`: ONLY the owner was accepted, so
    // `RosterRole::Admin` lived in the model and the UI, but on the wire it meant nothing —
    // not one recipient applied an admin-remove. Now the sender's role is
    // resolved honestly: the owner pin, otherwise the role of its row in the roster,
    // otherwise (not recognised by anyone) — drop.
    let Some(actor_role) = roster_actor_role(&owner_pub, &members, source_hash) else {
        return;
    };
    let Some(member_identity) = parse_member_identity_hex(&rr.member_identity_hex) else {
        return;
    };
    // The target's role — from the same table; we resolve ourselves by our own row
    // (`row.my_role`), it may be absent from `roster_list_members`.
    let target_role = if member_identity == me.public().to_bytes() {
        roster_role_as_role(row.my_role)
    } else {
        match members
            .iter()
            .find(|m| m.member_identity.get(..64) == Some(&member_identity[..]))
        {
            Some(m) => roster_role_as_role(m.role),
            None => return, // the target is not in the roster — nothing to apply
        }
    };
    // The hierarchy — the same matrix as for groups: "who may exclude whom" cannot
    // answer differently in two subsystems of one application. `Kick`
    // does not look at openness/kind; ctx here is formal.
    if !crate::roles::can(
        actor_role,
        crate::roles::Action::Kick,
        Some(target_role),
        crate::roles::GroupCtx {
            openness: crate::roles::Openness::Closed,
            kind: crate::roles::GroupKind::Group,
        },
    ) {
        warn!(
            source = %hex::encode(source_hash),
            roster = %rr.roster_id_hex,
            ?actor_role,
            ?target_role,
            "roster remove: sender may not exclude this target — drop",
        );
        return;
    }
    // S8c: the wire member_identity = 64B core (matching), the roster stores 2016B
    // hybrid. Self-check by core; for another's — resolve the full stored identity
    // by the core prefix and delete it (the SQL match runs on the full bytes).
    if member_identity == me.public().to_bytes() {
        if let Err(e) = store.roster_delete(&roster_id) {
            warn!(error = %e, "roster_delete self failed (rost_remove drop)");
            return;
        }
        emit(
            tx,
            NodeEvent::RosterRemovedSelf {
                roster_id_hex: rr.roster_id_hex.clone(),
            },
        );
    } else {
        // The target row was already found when its role was resolved; take it from there, not
        // via a second query to the store.
        let Some(target) = members
            .into_iter()
            .find(|m| m.member_identity.get(..64) == Some(&member_identity[..]))
            .map(|m| m.member_identity)
        else {
            return;
        };
        if let Err(e) = store.roster_remove_member(&roster_id, &target) {
            warn!(error = %e, "roster_remove_member failed (rost_remove drop)");
            return;
        }
        emit(
            tx,
            NodeEvent::RosterMemberRemoved {
                roster_id_hex: rr.roster_id_hex.clone(),
                member_identity_hex: rr.member_identity_hex.clone(),
            },
        );
    }
}

/// `GROUP-ROSTER-NEVER-REACHES-JOINERS`: match the MLS credentials of the group's
/// members to their LXMF addresses by the **announce-verified** `path_table`.
///
/// In our convention the credential is the raw Ed25519 pubkey (`Identity::
/// from_min_identity`), and the announce is signed with this same key, so the pair
/// "key ↔ address" is proven here, not assumed. Whoever is not in `path_table`
/// is simply absent from the answer: the map is supplemented when he announces.
fn resolve_members_via_path_table(
    path_table: &PathTable,
    credentials: &[Vec<u8>],
) -> Vec<([u8; ADDRESS_LEN], Vec<u8>)> {
    credentials
        .iter()
        .filter_map(|cred| {
            path_table
                .destinations()
                .find(|(_, e)| e.public_identity.sign_pub_bytes().as_slice() == cred.as_slice())
                .map(|(dest, _)| (*dest, cred.clone()))
        })
        .collect()
}

/// `A-S1-DRIFT-AUTHENTICATED-PATH`: the single point where a divergence
/// becomes an event for the UI. Both receive arms — single-packet and Resource —
/// call it, so that the diagnosis does not diverge between them.
///
/// Before this, `SessionDesyncDetected` was emitted by nobody: the restore LR signal was
/// deliberately withdrawn (no way to bind it to the peer's identity; see `link_restore`), and
/// no replacement appeared. Real drift is visible precisely here — on a session
/// established through identity binding.
/// TASK-177: the peer's state was rolled back ([`RatchetAction::StaleSender`]).
/// Its session is dropped already; a new one starts at once, so the peer's
/// next messages go under fresh keys instead of reusing spent ones.
async fn start_over_with_stale_sender<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    if let Some(sink) = events_tx {
        sink.note_ratchet_stale_sender();
    }
    warn!(
        peer = %hex::encode(dest_hash),
        "TASK-177: peer sealed a new message under a spent generation \
         (rolled-back state) — new session",
    );
    command::request_secure_session(dest_hash, me, transport, events_tx, state).await;
}

fn emit_session_desync(
    tx: &Option<EventSink>,
    dest_hash: [u8; ADDRESS_LEN],
    peer_credential_pk: Vec<u8>,
    own_epoch: u64,
    peer_epoch: u64,
) {
    warn!(
        peer = %hex::encode(dest_hash),
        own_epoch,
        peer_epoch,
        "A-S1: session diverged — several messages in a row did not open",
    );
    emit(
        tx,
        NodeEvent::SessionDesyncDetected {
            peer_credential_pk,
            own_epoch,
            peer_epoch,
        },
    );
}

/// `ROSTER-ADMIN-REMOVE-DEAD`: roster role → rights-matrix role. The names
/// coincide, and the matrix must be one: the question "who may exclude whom"
/// cannot answer differently in a group and in a roster.
fn roster_role_as_role(r: min_store::roster::RosterRole) -> crate::roles::Role {
    match r {
        min_store::roster::RosterRole::Owner => crate::roles::Role::Owner,
        min_store::roster::RosterRole::Admin => crate::roles::Role::Admin,
        min_store::roster::RosterRole::Member => crate::roles::Role::Member,
    }
}

/// The role of the sender of an incoming roster action by its `source_hash`
/// (delivery-dest). The owner — by a pin against `roster.owner_identity`; otherwise
/// the sender's row in the member list. `None` = the sender is not recognised either as
/// the owner or as a member ⇒ fail-closed drop.
///
/// It is the delivery-dest that is checked, not `PublicIdentity::hash()`: the source_hash
/// of an incoming LXMF is the address on which the sender listens (see the neighbouring
/// comment about `ROSTER-REMOVE-RECV-IDHASH`).
fn roster_actor_role(
    owner_pub: &min_identity::PublicIdentity,
    members: &[min_store::roster::MemberRow],
    source_hash: [u8; ADDRESS_LEN],
) -> Option<crate::roles::Role> {
    if lxmf_dest_hash_of(owner_pub) == source_hash {
        return Some(crate::roles::Role::Owner);
    }
    members
        .iter()
        .find(|m| {
            min_identity::PublicIdentity::from_hybrid_bytes(&m.member_identity)
                .map(|p| lxmf_dest_hash_of(&p) == source_hash)
                .unwrap_or(false)
        })
        .map(|m| roster_role_as_role(m.role))
}

/// GROUP-remove-wire helper: hex(64B pubkey) → 64B. Return `None` =
/// invalid (drop). Length = 128 hex chars (mirror of MEMBER_IDENTITY_HEX_LEN).
fn parse_member_identity_hex(s: &str) -> Option<[u8; 64]> {
    let mut out = [0u8; 64];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// The node's single event loop: announce tick, watchdog, GC, relay, dispatch.
///
/// Generic over any [`Transport`] — TCP, AutoInterface, BLE (Step 6).
/// Relay an incoming packet: the single place that decides what to forward, and where
/// to forward it next.
///
/// Previously these 295 lines lived inside an arm of a `select!` 3150 lines long, among
/// the 63 locals of `node_loop`. Here the relay has exactly what it needs:
/// [`RelayState`], the addressee and the packet — the rest of the loop's environment is
/// unavailable to it by signature, not by agreement.
///
/// Called ONLY when `transport.mode != Off` — the gate stays with the
/// caller so that the function name does not lie about the condition.
/// `RELAY-HOP-GATES-OBSERVED-THREE-WAYS`: which frame type hit the hop
/// ceiling. It exists so that the six observation sites are ONE
/// call with a different argument, not six different constructs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayHopKind {
    Announce,
    Data,
    PathRequest,
    LinkRequest,
    LinkProof,
    Proof,
}

impl RelayHopKind {
    /// The type name for the log line. A string, not `Debug`: the log format is a contract
    /// for the operator, and it must not ride on the variant name.
    fn as_str(self) -> &'static str {
        match self {
            RelayHopKind::Announce => "announce",
            RelayHopKind::Data => "data",
            RelayHopKind::PathRequest => "path_request",
            RelayHopKind::LinkRequest => "link_request",
            RelayHopKind::LinkProof => "link_proof",
            RelayHopKind::Proof => "proof",
        }
    }
}

/// `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: which frame type turned out to be a repeat.
/// There are four types, not six: `Proof` and `LinkProof` have no dedup — they go
/// unicast back along the path, and there is nothing to repeat there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayDupKind {
    Announce,
    Data,
    PathRequest,
    LinkRequest,
}

impl RelayDupKind {
    /// The type name for the log line — a string, not `Debug` (see [`RelayHopKind`]).
    fn as_str(self) -> &'static str {
        match self {
            RelayDupKind::Announce => "announce",
            RelayDupKind::Data => "data",
            RelayDupKind::PathRequest => "path_request",
            RelayDupKind::LinkRequest => "link_request",
        }
    }
}

/// The dedup key, if the type has one and the operator should see it: today this is
/// only `PathRequest` — `(target_hash, tag)`. These bytes cannot be retrieved from the
/// absorbed frame anywhere else, and `PathRequest` repeats are exactly the storm case, where
/// "one address many times" and "many addresses" are different
/// diagnoses.
///
/// Uniformity is not lost: the observation method is the same for all four
/// (a common counter, a common call, a common line); only the payload of the
/// `trace!` differs. A fifth type will call the same thing with `None` and simply
/// will not bring extra fields — it will not remain invisible.
type DupKey<'a> = Option<(&'a [u8], &'a [u8])>;

/// The single observation point of a repeat within the dedup window. A mirror of
/// [`note_relay_hop_limit`]: four identical calls differing by their argument.
///
/// `hex::encode` stands inside `trace!` — exactly where it stood in the former
/// `PathRequest` line — therefore the cost compared with the pre-edit code
/// has not changed.
fn note_relay_duplicate(
    events_tx: &Option<EventSink>,
    from: TransportAddr,
    kind: RelayDupKind,
    key: DupKey<'_>,
) {
    match key {
        Some((target, tag)) => tracing::trace!(
            ?from,
            kind = kind.as_str(),
            target = %hex::encode(target),
            tag = %hex::encode(tag),
            "relay: duplicate within the dedup window, drop"
        ),
        None => tracing::trace!(
            ?from,
            kind = kind.as_str(),
            "relay: duplicate within the dedup window, drop"
        ),
    }
    if let Some(sink) = events_tx {
        sink.note_relay_duplicate(kind);
    }
}

/// The single observation point for the hop ceiling. All six gates
/// (`relay.rs:505/604/618/721/783/918`) call exactly this and differ by one
/// argument.
///
/// Why here and not inside the gates: they are pure functions without an
/// environment, and threading [`EventSink`] into them would mean changing six
/// `pub` signatures together with all their call sites in `crates/*/tests`. The
/// caller is the same for all six, [`relay_packet`], so the observation is
/// centralised here for free.
fn note_relay_hop_limit(events_tx: &Option<EventSink>, from: TransportAddr, kind: RelayHopKind) {
    tracing::trace!(
        ?from,
        kind = kind.as_str(),
        "relay: hop counter exhausted, drop"
    );
    if let Some(sink) = events_tx {
        sink.note_relay_hop_limit(kind);
    }
}

async fn relay_packet<T: Transport>(
    transport: &T,
    events_tx: &Option<EventSink>,
    from: TransportAddr,
    packet: &IncomingPacket,
    now: std::time::Instant,
    state: &mut NodeLoopState,
) {
    let relay = &mut state.relay;
    let path_table = &state.path_table;
    match packet {
        IncomingPacket::Announce(a) => {
            // ANNOUNCE-A6 (SEC-ANNOUNCE-RELAY-PREVERIFY):
            // we relay only what we have checked. Before A5 the order was deliberately
            // the reverse: the business card carried an ML-DSA signature, and verifying
            // before relaying made it a CPU amplifier in itself. After the slim-down
            // only Ed25519 remained in the card, so the reason for the order
            // went away together with the PQ material.
            //
            // The key is taken ONLY from RAM (`store = None`): on the relay path a
            // synchronous SQLite read would cost more than the check itself, and known
            // peers are already loaded into the PathTable by the warm-up. Knowing the
            // peer ⇒ a forgery to its address does not travel further than us
            // (`DestinationMismatch`); not knowing it ⇒ the signature is checked, and
            // garbage without a key does not multiply.
            let known =
                crate::pq_bundle_session::bound_identity(&a.destination_hash, path_table, None);
            match relay_announce(
                a,
                relay.our_transport_id,
                known.as_ref().and_then(|id| id.mldsa_public()),
                &mut relay.announce_dedup,
                now,
            ) {
                AnnounceRelay::Send { wire, hops } => {
                    let n = transport.broadcast_except(from, wire).await;
                    tracing::debug!(?from, hops, recipients = n, "relayed Announce");
                    // P0: the cost of a flood is 1 relay × n recipients.
                    if let Some(sink) = &events_tx {
                        sink.note_announce_relayed(n as u64);
                    }
                }
                AnnounceRelay::Unverified(e) => tracing::debug!(?from, error = %e,
                    "A6: announce failed verify — not relayed"),
                AnnounceRelay::Duplicate => {
                    note_relay_duplicate(events_tx, from, RelayDupKind::Announce, None)
                }
                // `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: this variant was MEASURED unreachable
                // on the live path (corpus in `tests/relay_dedup_causes_are_separable.rs`), so it
                // deliberately has no counter: a counter that never moves is indistinguishable
                // from a missing one. `warn!` stays here as a signal that the measurement is stale.
                AnnounceRelay::Unhashable => tracing::warn!(
                    ?from,
                    "relay: card hash was not computed — path counted as unreachable"
                ),
                AnnounceRelay::HopLimit => {
                    note_relay_hop_limit(events_tx, from, RelayHopKind::Announce)
                }
                AnnounceRelay::PathResponse => tracing::trace!(
                    ?from,
                    "PATH-RESPONSE: response to a foreign path-request is not relayed"
                ),
                AnnounceRelay::Oversize { len } => tracing::debug!(
                    ?from,
                    len,
                    max = min_packet::mtu::RELAYED_WIRE_MAX,
                    "RELAY-OVERSIZE: relayed announce past the wire, dropped"
                ),
            }
        }
        IncomingPacket::Data(d) => {
            // `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: `None` from `prepare_relayed_data` has
            // EXACTLY ONE cause, `hops >= MAX_HOPS` (`relay.rs:702`). We count it here, not
            // inside the function: it is pure, and its only live caller is this one (the
            // second is a `#[test]` in `relay.rs`). If a second live caller appears, the
            // counter must move inside, otherwise it will start undercounting.
            if let Some(r) = prepare_relayed_data(d, relay.our_transport_id) {
                let wire = r.to_bytes();
                // SIM-FIND-10: the identity of a packet is relay-invariant (hops and
                // transport_id lie outside the hash), so a copy that came back around the loop
                // yields the same key. The decision is taken by the `hops` of the ACCEPTED
                // packet (`d.hops`, not `r.hops`): the loop always went through more hops,
                // so the retransmit covers as many hops as the original did.
                //
                // `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: before this fix `None` here was merged
                // with a real duplicate into one branch and one `trace!`. There was nothing to
                // merge: the corpus (`tests/relay_dedup_causes_are_separable.rs`) found not one
                // live frame on which the hash is not computed; the threshold inside
                // `compute_packet_hash` below lies beneath the mandatory AEAD tail. The branch is
                // split structurally and has no counter (nothing to move); a `warn!` remains
                // in case the measurement goes stale.
                let Some(id) = min_packet::compute_packet_hash(&wire) else {
                    tracing::warn!(
                        ?from,
                        len = wire.len(),
                        "relay: Data hash was not computed — path counted as unreachable"
                    );
                    return;
                };
                if relay.data_dedup.try_record(id, d.hops, now) {
                    // The return path for a future PROOF: it is addressed by packet_hash and
                    // otherwise is routed only by flood. A Proof is issued only for a single-packet
                    // Data (`handlers::push_delivery_proofs`), so a Link packet needs no record.
                    if let Some(dest_hash) = d.target.as_single() {
                        relay.reverse_table.record(
                            id,
                            ProofTransit {
                                via: from,
                                dest_hash: *dest_hash,
                            },
                            now,
                        );
                    }
                    // SIM-FIND-13 S2: a Link packet travels along the path laid by the handshake.
                    // This was 96% of the air in a dense scene, amplified ≈ by the node count: the
                    // flood worked as designed; the road itself was the construction.
                    //
                    // NO PATH ⇒ DROP, not flood. We are not on this Link's chain: it was laid
                    // by the nodes the LR passed through and the LP returned by; only they know
                    // both sides. The fallback to broadcast looks safer, but was MEASURED and
                    // rejected: with it every non-chain node kept flooding, the amplification
                    // stayed ≈ N, and the mechanism gave nothing (406..480 frames per message
                    // against 412..491 without it).
                    match r.target.as_link() {
                        Some(link_id) => match relay.link_paths.next_hop(link_id, &from, now) {
                            Some(via) => match transport.send_to(via, wire).await {
                                Ok(()) => tracing::debug!(
                                    ?from,
                                    ?via,
                                    hops = r.hops,
                                    "relayed Data (link path)"
                                ),
                                Err(e) => tracing::debug!(?via, error = %e,
                                        "Data link-path send failed"),
                            },
                            None => tracing::trace!(?from,
                                    link_id = %hex::encode(link_id),
                                    "S2: Link packet not on our chain, drop"),
                        },
                        // Data addressed to the destination still has no route (no neighbour
                        // in the path table): a flood, as before S2.
                        None => {
                            let n = transport.broadcast_except(from, wire).await;
                            tracing::debug!(
                                ?from,
                                hops = r.hops,
                                recipients = n,
                                "relayed Data (flood, single)"
                            );
                        }
                    }
                } else {
                    note_relay_duplicate(events_tx, from, RelayDupKind::Data, None);
                }
            } else {
                note_relay_hop_limit(events_tx, from, RelayHopKind::Data)
            }
        }
        IncomingPacket::PathRequest(pr) => {
            if relay.tag_cache.try_record(pr.target_hash, pr.tag, now) {
                // `PATH-REQUEST-RELAY-NOT-RATE-LIMITED`: before this gate a unique
                // `(target_hash, tag)` bought an unconditional `broadcast_except` from us, and
                // the `tag` is 16 bytes chosen by the sender, while `PathRequest` carries no
                // signature. A `min-sim` measurement (a line of 8 nodes, 5 seeds): 8.00 relays
                // per request, linear in the attacker's rate. The analysis of the thresholds,
                // and why this is a burst detector rather than a quota, is in
                // `relay::PathRequestRelayLimiter`.
                //
                // The gate stands AFTER dedup deliberately: a copy that came back around the
                // loop is not new load from a neighbour, and charging it would mean counting a
                // node's degree as the attacker's rate.
                if !relay.path_request_rl.should_relay(from, now) {
                    tracing::trace!(
                        ?from, target = %hex::encode(pr.target_hash),
                        "relay: path-request burst from a neighbour, drop"
                    );
                } else if let Some(r) = prepare_relayed_path_request(pr, relay.our_transport_id) {
                    let n = transport.broadcast_except(from, r.to_bytes()).await;
                    tracing::debug!(
                        ?from, target = %hex::encode(pr.target_hash),
                        hops = r.hops, recipients = n,
                        "relayed PathRequest"
                    );
                } else {
                    note_relay_hop_limit(events_tx, from, RelayHopKind::PathRequest)
                }
            } else {
                note_relay_duplicate(
                    events_tx,
                    from,
                    RelayDupKind::PathRequest,
                    Some((&pr.target_hash, &pr.tag)),
                );
            }
        }
        // SIM-FIND-1: relay LR/LP/Proof by flood (hops-guard, symmetric with Data).
        // Without this a multi-hop secure 1-1 does not establish: the LinkRequest does
        // not reach an off-mesh peer, the LinkProof does not come back. compute_link_id
        // does not depend on hops ⇒ both sides converge; non-target nodes silently drop
        // foreign LR/LP/Proof (addressed by dest/link_id/pkt_hash).
        IncomingPacket::LinkRequest(lr) => {
            match relay_link_request(lr, &mut relay.lr_dedup, now) {
                LinkRequestRelay::Send { lr: r, link_id } => {
                    // SIM-FIND-10: the LR pass lays the return path for the LinkProof: it is
                    // addressed by link_id, has no destination_hash, and the path table cannot
                    // route it by that. PKT-F14: together with the neighbour we remember the
                    // address of the responder; without it there is no way to verify the signature
                    // of the returning LP.
                    relay.link_table.record(
                        link_id,
                        LinkTransit {
                            via: from,
                            dest_hash: lr.destination_hash,
                        },
                        now,
                    );
                    // S2: the same pass, half of the path for all of the Link's traffic.
                    relay
                        .link_paths
                        .record(link_id, LinkSide::Initiator, from, now);
                    let n = transport.broadcast_except(from, r.to_bytes()).await;
                    tracing::debug!(?from, hops = r.hops, recipients = n, "relayed LinkRequest");
                }
                LinkRequestRelay::Duplicate => {
                    note_relay_duplicate(events_tx, from, RelayDupKind::LinkRequest, None)
                }
                LinkRequestRelay::HopLimit => {
                    note_relay_hop_limit(events_tx, from, RelayHopKind::LinkRequest)
                }
            }
        }
        // SIM-FIND-10: LinkProof and Proof are NO LONGER flooded. Both are replies, and
        // the return path is known for free: the matching LR (Data) passed through us,
        // and we remembered the neighbour. One unicast instead of a broadcast removes
        // the amplification structurally, without a dedup window. No record ⇒ drop: a
        // blind flood as the fallback would bring back the storm.
        IncomingPacket::LinkProof(lp) => {
            // PKT-F14: VERIFY first, then everything else. Previously the `Responder`-side
            // entry was unconditionally first here, and the one-shot `relay.link_table`
            // record was consumed right after it, both by an UNVERIFIED packet. `link_id`
            // can be computed by anyone who heard the broadcast LR, so one forged LP burned
            // the return path (the genuine one went "no path, drop") and steered the Link's
            // traffic onto the attacker. The responder's key is taken ONLY from RAM (as A6
            // for cards): a synchronous SQLite read on the relay path would cost more than
            // the check itself.
            let transit = relay.link_table.peek(&lp.link_id, now).cloned();
            let responder = transit.as_ref().and_then(|t| {
                path_table
                    .get(&t.dest_hash)
                    .map(|e| e.public_identity.clone())
            });
            match relay_link_proof(lp, transit.as_ref(), responder.as_ref()) {
                LinkProofRelay::Send { lp: r, via } => {
                    // Single use of the record is duplicate-reply suppression; we consume it right
                    // now, once the LP is proven genuine.
                    relay.link_table.take(&lp.link_id, now);
                    // S2: the second half of the Link's path is the neighbour FROM which the
                    // verified LP came.
                    relay
                        .link_paths
                        .record(lp.link_id, LinkSide::Responder, from, now);
                    match transport.send_to(via, r.to_bytes()).await {
                        Ok(()) => tracing::debug!(
                            ?from,
                            ?via,
                            hops = r.hops,
                            "relayed LinkProof (reverse path)"
                        ),
                        Err(e) => tracing::debug!(?via, error = %e,
                            "LinkProof reverse-path send failed"),
                    }
                }
                LinkProofRelay::NoReversePath => tracing::trace!(?from,
                    link_id = %hex::encode(lp.link_id),
                    "LinkProof without a return path, drop"),
                LinkProofRelay::UnknownResponder => tracing::debug!(?from,
                    link_id = %hex::encode(lp.link_id),
                    "F14: no responder keys — LP not forwarded"),
                LinkProofRelay::Unverified => tracing::warn!(?from,
                    link_id = %hex::encode(lp.link_id),
                    "F14: LinkProof signature mismatch — forgery, drop"),
                LinkProofRelay::HopLimit => {
                    note_relay_hop_limit(events_tx, from, RelayHopKind::LinkProof)
                }
            }
        }
        IncomingPacket::Proof(proof) => {
            let prover_of =
                |dest: &[u8; ADDRESS_LEN]| path_table.get(dest).map(|e| e.public_identity.clone());
            match relay_proof(&mut relay.reverse_table, proof, prover_of, now) {
                ProofRelay::Send { proof: r, via } => {
                    match transport.send_to(via, r.to_bytes()).await {
                        Ok(()) => tracing::debug!(
                            ?from,
                            ?via,
                            hops = r.hops,
                            "relayed Proof (reverse path)"
                        ),
                        Err(e) => tracing::debug!(?via, error = %e,
                                "Proof reverse-path send failed"),
                    }
                }
                ProofRelay::NoReversePath => tracing::trace!(?from,
                        packet_hash = %hex::encode(proof.packet_hash),
                        "Proof without a return path, drop"),
                ProofRelay::UnknownProver => tracing::debug!(?from,
                        packet_hash = %hex::encode(proof.packet_hash),
                        "no Data recipient key — Proof not forwarded"),
                ProofRelay::Unverified => tracing::warn!(?from,
                        packet_hash = %hex::encode(proof.packet_hash),
                        "Proof signature mismatch — forgery, drop"),
                ProofRelay::HopLimit => note_relay_hop_limit(events_tx, from, RelayHopKind::Proof),
            }
        }
        // S6-A4c: pre-Link PQ fragments are NOT relayed
        // (point-to-point pre-auth handshake).
        IncomingPacket::PreauthFragment(_) => {}
    }
}

/// `LP-FORGED-DROPS-PENDING-HANDSHAKE`: whether a `LinkProof` matches the
/// pending record that it is about to remove.
///
/// [`min_packet::link::compute_link_id`] is a plain SHA-256 over the fields of
/// the broadcast `LinkRequest`, so anyone who heard the LR can compute the
/// `link_id`. The `remove` sites of the [`IncomingPacket::LinkProof`] arm removed
/// the record BEFORE the signature check, and the `None` branch did not put it
/// back, so one packet with a garbage signature burned someone else's handshake
/// and showed the user an error on behalf of the peer. The gate stands BEFORE
/// all of them and repeats their order; otherwise the answer would concern a
/// different map than the one from which the arm removes the record.
///
/// `true`: the record is in no map (the arm then runs its usual "LP without a
/// match"), or the signature matched the first record found. `false`: the record
/// exists and the signature did not match, so it must not be touched. The honest
/// outcome in that case is given by the TTL sweep, which is where it lives.
fn lp_matches_pending_handshake(
    lp: &min_packet::link::LinkProof,
    pending_ratchet_links: &HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    bundle_pulls: &HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    pending_pq_links: &HashMap<[u8; min_packet::LINK_ID_LEN], crate::link_pq::PendingPqLink>,
    channels: &channel::Channels,
    carry: &crate::pair_carry::CarryLegs,
) -> bool {
    let verifies = |pending: &crate::link_initiator::PendingLink| {
        crate::link_initiator::complete_initiated_link(pending, lp).is_some()
    };
    if let Some(verified) = channels.lp_matches(lp) {
        return verified;
    }
    if let Some(pq) = pending_pq_links.get(&lp.link_id) {
        return verifies(&pq.link);
    }
    if let Some(prl) = pending_ratchet_links.get(&lp.link_id) {
        return verifies(&prl.pending);
    }
    if let Some(pending) = carry.awaiting(&lp.link_id) {
        return verifies(pending);
    }
    if let Some(pull) = bundle_pulls.get(&lp.link_id) {
        return match &pull.phase {
            BundlePullPhase::AwaitingLinkProof(pending) => verifies(pending),
            // A duplicate LP on an already raised Link: the pending record was spent
            // by the first LP, so there is nothing to compare against. The arm
            // handles such an LP idempotently (SIM-FIND-4): the record goes back
            // in place as it is.
            BundlePullPhase::AwaitingBundle { .. } => true,
        };
    }
    true
}

/// NODE-LOOP-IS-THE-ONLY-HUB, phase 1: mutable state that lives across every
/// `node_loop` iteration and is threaded into the helper functions below it.
/// Pure field-access consolidation (Stage 1) — no behavior change, no helper
/// signature changed yet (that is Stage 2). Excludes the ~13 `tokio::time::
/// Interval` timers and `commands` (each touched by exactly one `select!`
/// arm, no benefit to moving them).
struct NodeLoopState {
    path_table: PathTable,
    group_registry: crate::group_session::GroupRegistry,
    store: min_store::Store,
    link_registry: LinkRegistry,
    ratchet_registry: RatchetRegistry,
    resource_links: HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    sync_links: HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState>,
    /// `BOOT-SYNC-FAILURE-NEVER-RETRIED`: whether a mailbox sync is still owed.
    sync_debt: crate::sync_debt::SyncDebt,
    pending_ratchet_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    pq_link_state: crate::pq_link::PqLinkState,
    pending_path: HashMap<[u8; ADDRESS_LEN], PendingResolve>,
    pending_path_answers: HashMap<[u8; ADDRESS_LEN], std::time::Instant>,
    relay: RelayState<TransportAddr>,
    announce_limiter: AnnounceRateLimiter,
    announce_per_source_rl: IncomingPerSourceLimiter,
    announce_verify_budget: AnnounceVerifyBudget,
    held_announces: crate::announce_hold::HeldAnnounces,
    path_answer_rl: IncomingPerSourceLimiter,
    resource_budget: crate::resource_budget::GlobalRxBudget,
    propagation_throttle: crate::propagation::PropagationThrottle,
    nonce_tracker: crate::nonce_cache::NonceTracker,
    tracked_uploads: HashMap<[u8; min_packet::LINK_ID_LEN], TrackedUpload>,
    bundle_pulls: HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    /// `ANNOUNCE-A3b`: "this bundle on this Link has already been handed out".
    ///
    /// The key is the triple `(Link, REQUESTED ADDRESS, part)`, and the address in
    /// it appeared as the tail of `PROP-PEER-KEY-FROM-BUNDLE`: one identity has two
    /// addresses (delivery and storage), one and the same node answers for both,
    /// and the pair `(Link, part)` silently swallowed the second request for part
    /// A under the other address. The asker got nothing and waited for a timeout.
    bundle_served:
        std::collections::HashSet<([u8; min_packet::LINK_ID_LEN], [u8; ADDRESS_LEN], u8)>,
    awaiting_sender_bundle: crate::held_inbound::HeldInbound,
    held_driven_at: tokio::time::Instant,
    blocked_sends: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    blocked_since: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
    delivery_backlog: std::collections::HashSet<[u8; ADDRESS_LEN]>,
    /// §16.4 D4: recipients whose delivery upgrade failed, and the pause the
    /// backlog tick keeps before trying them again. The recipient's announce
    /// and its next successful upgrade clear the entry.
    delivery_retry: HashMap<[u8; ADDRESS_LEN], crate::client_channel::DeliveryRetry>,
    pending_secure_establish: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
    pending_secure_send: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>>,
    background_delivery: bool,
    background_resend: bool,
    /// `TRANSPORT-BATTERY-AWARE`: gentle-relay power state. Mutated only by
    /// `NodeCommand::SetPowerState` (mirror `background_delivery`), read
    /// only by the relay gate (`power::should_relay`).
    power_state: crate::power::PowerState,
    profile_status: String,
    announce_app_data: Vec<u8>,
    delivery_kick: bool,
    /// The start-of-session path request to our propagation node was sent
    /// (`recv_announce::request_node_path_at_start`).
    node_path_requested: bool,
    /// `LINK-PQ-UPGRADE`: pending requests, stage crypto and R's budgets.
    link_pq: crate::link_pq::LinkPqEngine,
    /// `PROP-PEER-PQ-CHANNEL`: the boundary to the peers — which peer has a
    /// session, and what is held for one that has not.
    peer_channels: crate::peer_channel::PeerChannels,
    /// `PROP-PEER-SYNC-ABSENT` layer 2: the neighbours the operator allowed
    /// this node to sync with. Built once at start from the config, and from
    /// `PROP-PEER-SYNC-DRIVER` on it lives here rather than in a local — the
    /// tick, the card arm and side B's admission all read it.
    peer_table: crate::prop_peer::PeerTable,
    /// `PROP-PEER-SYNC-DRIVER`: side A's rounds — a page per peer and where
    /// it stands.
    peer_rounds: crate::peer_sync::PeerRounds,
    /// `PROP-PEER-SYNC-DRIVER` (decision F4(b)): which peer an envelope came
    /// from, in memory only, so it is not offered back to it.
    peer_origins: crate::peer_sync::PeerOrigins,
    /// `LINK-PQ-ALL-LEGS`: the client legs waiting for their Links to become
    /// post-quantum — what each one will do, and nothing it may do before.
    client_legs: crate::client_channel::ClientLegs,
    /// `CHANNEL-S1`: hosted channels and card fetches.
    channels: channel::Channels,
    /// TASK-170: pair secrets both ways and their deferred sidecar write.
    pairs: crate::pair_store::NodePairs,
    /// TASK-170 §3.0 step 4c: this node's own bundle for the push onto its
    /// storage node, and what each node was pushed.
    bundle_relay: crate::bundle_relay::RelayState,
    /// TASK-170 §3.0 step 4c-3: what this node answered about bundles in
    /// the current serve window.
    bundle_serve: crate::bundle_serve::ServeBudget,
}

/// Run the node on `transport` until `ctx`'s cancel token fires or its
/// `seconds` run out. There is no failure exit: trouble inside is logged and
/// counted, and the loop goes on. The error type is `Infallible`, so a caller
/// that joins the task needs no error arm.
pub async fn node_loop<T: Transport>(
    mut transport: T,
    ctx: NodeContext,
) -> Result<(), std::convert::Infallible> {
    let NodeContext {
        identity_name,
        me,
        my_lxmf_dest,
        my_propagation_dest,
        store,
        seconds,
        config,
        events_tx,
        shutdown,
        mut commands,
        clock,
    } = ctx;

    // OPT-2-followup: ratchet operations (MLS crypto + CAS-save) go to
    // spawn_blocking, which needs a 'static clone of the identity. PrivateIdentity
    // is deliberately not Clone (key material): an Arc gives a shared ref without
    // copying the keys; `&me` at the existing call sites coerces to &PrivateIdentity.
    let me = Arc::new(me);

    // PREKEY-ROTATION S2: the seed-derived ML-KEM key is epoch 0 — no longer
    // announced (part B carries the rotating slots below), kept decrypt-only so
    // that envelopes sealed to it before the cutover still open (P3-D).
    // Derived once: keygen is not free.
    let (legacy_offline_dk, _) =
        min_ratchet::pqxdh::derive_static_mlkem_from_seed(&me.mlkem_derivation_seed());

    let self_announce_interval = Duration::from_secs(config.announce.self_interval_secs);
    let path_ttl = Duration::from_secs(config.path.ttl_secs);
    let our_transport_id = me.public().hash();

    // PROD-ASYNC-BLOCKING-IO (boot carry): the boot-time bulk SQLite reads
    // (path-table warm-up + nonce-journal restore + group-session restore)
    // move into ONE spawn_blocking with an owned Store move (the OPT-2 pattern,
    // `df6296a`), otherwise they block the 2-worker mobile executor at node start
    // (not under the FFI lock ⇒ lesser, but the same class). Ownership of the
    // store is returned; the ephemeral on-open purge is a separate spawn_blocking
    // AFTER replay (the purge-after-replay order is preserved, see below).
    let me_boot = Arc::clone(&me);
    let (store, path_table, nonce_load, group_registry, group_restore, own_prekeys, pairs) =
        crate::blocking::join(tokio::task::spawn_blocking(move || {
            // PREKEY-ROTATION S2: own offline prekey slots (sidecar file):
            // load, rotate if due, persist — before anything can serve part B.
            // TASK-170 4g: on a locked store the slots live in memory only
            // until unlock (`own_prekeys_unsaved`).
            let own_prekeys =
                crate::pq_bundle_session::boot_own_prekeys(&store, clock.unix_ms() / 1000);
            let pairs = crate::pair_store::NodePairs::boot(&store, clock.unix_ms() / 1000);
            let mut path_table = PathTable::new();
            warm_up_path_table(clock, &store, &mut path_table);
            let nonce_load = store
                .nonce_journal_load_recent(clock.unix_ms_i64(), crate::nonce_cache::DEFAULT_TTL_MS);
            let mut group_registry = crate::group_session::GroupRegistry::new();
            // TASK-252: group state a dead run journaled while locked.
            let mut store = store;
            crate::group_session::GroupRegistry::apply_journal(&me_boot, &mut store);
            let group_restore = group_registry.restore_from_store(&me_boot, &store);
            (
                store,
                path_table,
                nonce_load,
                group_registry,
                group_restore,
                own_prekeys,
                pairs,
            )
        }))
        .await;
    let mut store = store;
    let (mut own_prekeys, mut own_prekeys_unsaved) = own_prekeys;

    let link_registry = LinkRegistry::new();

    // FT-net4 bug-2/7 (sealed inbound spool): background delivery on/off.
    // ON ⇒ inbound messages with a locked DEK accumulate in the sealed spool and
    // arrive on unlock. Default ON. M3: `NodeCommand::SetBackgroundDelivery`
    // (the Android Privacy toggle) is intercepted in the `cmd` arm below and
    // mutates this loop-local (read only on the receive path, around line ~2224;
    // the &mut is not pulled through the god-signature `handle_command`).
    let background_delivery = true;

    // MSGR-DELIVERY (SIM-FIND-8): mirror of `background_delivery` for OUTGOING.
    // ON ⇒ the delivery tick resends the queue even when the app is minimised
    // (locked DEK): it forwards the stored ciphertext and does not need the key.
    // OFF ⇒ retries wait for the return to the app. A separate toggle (our
    // decision 2026-07-25), default ON; mutated by `NodeCommand::SetBackgroundResend`.
    let background_resend = true;

    // `TRANSPORT-BATTERY-AWARE`: gentle-relay power state, loop-local (mirror
    // `background_delivery`). `config.power.platform` is a platform fact set
    // by the caller (`min-ffi::finalize_start` forces `HasBattery` for
    // Android; every other caller, including `min-cli`, defaults to
    // `NoBattery`), not something read from `config.toml`. Starts with no
    // reading (`PowerState::new`) — a fresh `HasBattery` boot fail-closes
    // until the first `NodeCommand::SetPowerState` push lands; `NoBattery`
    // is unaffected either way (see `power` module doc).
    let power_state = crate::power::PowerState::new(config.power.platform, clock.now());

    // MSGR-PROFILE: self profile (display-name + status) in the announce app_data.
    // `identity_name` is fixed at start; `profile_status` is loop-local, mutated by
    // `NodeCommand::SetProfileStatus` (intercepted in the cmd arm below,
    // mirror `background_delivery`). `announce_app_data` = `profile::encode`,
    // rebuilt when the status changes and used by ALL announce sites
    // (tick / propagation / PathRequest-reply / ResolveContact) ⇒ they are byte-identical.
    // Source of the status: the Android ProfileStore (push after start + on edit).
    //
    // ANNOUNCE-A5: the pre-key in the card is `None` (`prekey_len = 0`). It weighs
    // 1568 B against 175 B of the announce itself, and is needed exactly by those
    // who have already decided to write to us, that is, by those who already pull
    // the PQ bundle (A3b puts the pre-key into it). Broadcasting it periodically to
    // the whole neighbourhood would put back on the wire nine tenths of the weight
    // that the slice removes.
    let profile_status = String::new();
    let announce_app_data = crate::profile::encode_with_endpoint(
        &identity_name,
        &profile_status,
        None,
        config.announce.endpoint.as_ref(),
    );

    // C-S3 SEC-8 anti-replay: in-memory NonceTracker (10k/1h) + persist
    // in `nonce_journal`. On boot the cache is restored for the TTL (loaded in the
    // boot-spawn_blocking above), so a captured replay inside the TTL window is caught
    // even after a restart.
    let mut nonce_tracker = crate::nonce_cache::NonceTracker::new();
    match nonce_load {
        Ok(entries) => {
            let n = entries.len();
            nonce_tracker.populate_from(entries);
            if n > 0 {
                info!(loaded = n, "nonce_journal: restored NonceCache on boot");
            }
        }
        Err(e) => warn!(error = %e, "nonce_journal load_recent failed (continuing)"),
    }
    let mut nonce_persist_tick = tokio::time::interval(Duration::from_millis(500));
    nonce_persist_tick.tick().await; // skip immediate

    // `PKT-F10b`: the policy for accepting into the propagation queue (payment + caps)
    // and the parsed allow-list. Computed once at start: the config does not change
    // over the life of the loop, and hex parsing for every envelope would be work on
    // the incoming packet, exactly what anti-spam avoids.
    let propagation_gate = crate::propagation::PropagationGate::from_config(&config.propagation);
    // `PROP-NO-ADMISSION-NO-THROTTLE` (throttle): a counter of refusals per proven
    // identity. `let mut`, lives in node_loop next to the budget; disabled by default
    // (`throttle_after_rejects = 0`).
    let propagation_throttle =
        crate::propagation::PropagationThrottle::from_config(&config.propagation);

    // `PROP-PEER-SYNC-ABSENT` layer 2: the configured neighbour list is reconciled
    // with the node's own propagation address once, at start (the same pattern as
    // `propagation_gate` / `propagation_throttle` above).
    //
    // `PROP-PEER-SYNC-DRIVER`: the table is built ONLY on a propagation node. A node
    // with `propagation.enabled = false` holds no storage and has nothing to sync;
    // the list is not silently swallowed: a non-empty one goes to a `warn`, otherwise
    // a typo in the config would read as "peering works".
    let peer_table = if config.propagation.enabled {
        crate::prop_peer::PeerTable::from_config(
            &config.propagation.peer_hashes(),
            my_propagation_dest.as_ref().map(|d| &d.hash),
        )
    } else {
        if !config.propagation.peers.is_empty() {
            warn!(
                configured = config.propagation.peers.len(),
                "propagation.peers is set, but propagation.enabled = false — no sync with peers \
                    will happen"
            );
        }
        crate::prop_peer::PeerTable::default()
    };
    tracing::info!(
        peer_count = peer_table.len(),
        "propagation: peer table loaded"
    );

    let deadline =
        (seconds > 0).then(|| tokio::time::Instant::now() + Duration::from_secs(seconds));

    // ANNOUNCE-A6: the announce interval stays a CONSTANT from the config. The
    // adaptive variant (a rest ceiling of 240 s plus acceleration to 60 s while there
    // is unfinished work with peers) was implemented and ROLLED BACK by measurement:
    // at a fixed N=15 the `ble_crowd` delivery was 0.503 [0.437..0.530] against
    // 0.467 [0.387..0.510] for a flat 240 s and 0.477 [0.383..0.607] for a flat 60 s:
    // the three arms overlap completely, while the air used by announces doubled
    // (0.3% → 0.6%). On churn scenes at the same interval p95 moved from 89 s to 85 s
    // (churn_cold) and did not move at all on churn_direct/ring5: a returning peer is
    // repaired by the durable MSGR-DELIVERY queue, not by the announce.
    let mut announce_tick = tokio::time::interval(self_announce_interval);

    let mut watchdog_tick = tokio::time::interval(WATCHDOG_MAX_SLEEP);

    // PKT-F7: the Resource watchdog is a SEPARATE timer (see the docs at
    // [`RESOURCE_WATCHDOG_PERIOD`]). Both RNS constants were transcribed, but only one
    // loop was set up, at the Link's 5 s.
    let mut resource_watchdog_tick = tokio::time::interval(RESOURCE_WATCHDOG_PERIOD);

    let mut path_gc_tick = tokio::time::interval(Duration::from_secs(PATH_GC_INTERVAL_SECS));
    path_gc_tick.tick().await; // skip immediate tick

    let mut outbox_tick =
        tokio::time::interval(Duration::from_secs(config.outbox.tick_interval_secs.max(1)));
    outbox_tick.tick().await;
    // MSGR-DELIVERY (SIM-FIND-8): the reliable 1-1 delivery policy, read once from the
    // config and then passed by value (Copy) into the send path and the delivery tick.
    let delivery_policy = DeliveryPolicy::from_config(&config.outbox);
    let mut proof_gc_tick = tokio::time::interval(Duration::from_secs(60));
    proof_gc_tick.tick().await;
    let mut held_announce_tick =
        tokio::time::interval(crate::announce_hold::HELD_ANNOUNCE_POLL_INTERVAL);
    held_announce_tick.tick().await;
    // `PROP-PEER-SYNC-DRIVER` (decision F3(c)): the peer tick carries a random
    // shift, so it is a moving deadline rather than an `Interval`. The draw is
    // the node's own generator and is not seeded — bit-identical runs are
    // impossible anyway (the crypto layer takes `OsRng`), and a predictable
    // tick is what an observer correlates against the uploads it sees.
    let mut peer_sync_at = tokio::time::Instant::now()
        + Duration::from_millis(crate::peer_sync::tick_interval_ms(peer_sync_roll()));
    let mut ephemeral_tick = tokio::time::interval(Duration::from_secs(EPHEMERAL_SWEEP_SECS));
    ephemeral_tick.tick().await; // skip immediate (startup sweep below)

    // `PREKEY-ROTATION` S3: skip the immediate tick — `boot_own_prekeys`
    // above already rotated/pruned once at `now`, and firing again 0s later
    // adds nothing.
    let mut prekey_rotation_tick =
        tokio::time::interval(Duration::from_secs(PREKEY_ROTATION_TICK_SECS));
    prekey_rotation_tick.tick().await;

    // `ANNOUNCE-CAP-BANDWIDTH`: the limiter's budget is a percentage of the band, and
    // the band can now be named by the transport itself. The choice is named in the
    // log: a silent "taken from somewhere" is exactly the opacity because of which the
    // limiter for years computed from an implied megabit.
    let transport_capacity = transport.capacity_bps();
    let announce_capacity = crate::announce_rate::effective_capacity_bps(
        transport_capacity,
        config.announce.capacity_bps,
    );
    info!(
        from_transport = ?transport_capacity,
        from_config = config.announce.capacity_bps,
        effective = announce_capacity,
        cap_percent = config.announce.rate_cap_percent,
        "ANNOUNCE-CAP-BANDWIDTH: bandwidth for the announce budget"
    );
    let announce_limiter = AnnounceRateLimiter::new(
        announce_capacity,
        config.announce.rate_cap_percent,
        Duration::from_secs(config.announce.window_secs),
    );

    // SEC-10 carry: per-source incoming announce rate limit. It fires BEFORE the
    // Ed25519 verify in `handle_incoming_announce` and BEFORE the relay broadcast,
    // otherwise a flood is amplified through verify CPU and broadcast IO.
    // Defaults: 10/60 s per source, up to 4096 tracked sources (LRU eviction).
    let announce_per_source_rl = IncomingPerSourceLimiter::new();
    // `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`, verify-budget remnant:
    // node-wide axis alongside the per-source gate above — see
    // `AnnounceVerifyBudget`'s doc for why the per-neighbor axis alone does
    // not bound total admitted-path `verify()` work.
    let announce_verify_budget = AnnounceVerifyBudget::new(
        crate::announce_rate::ANNOUNCE_VERIFY_BUDGET_CAPACITY,
        crate::announce_rate::PER_SOURCE_ANNOUNCE_WINDOW,
    );
    // `PATH-REQUEST-REPLY-EATS-ANNOUNCE-BUDGET`: the reply to a `PathRequest` now has
    // its OWN bucket, separate from the budget of our own announces.
    //
    // A reply to someone else's request is the only announce whose rate is set not by
    // our tick but by a stranger. Its gate was exactly one, and SHARED: `announce_limiter`,
    // so the induced replies drank from the same window that feeds our own announce
    // tick, the propagation node's announce and the F15 replies; by exhausting the
    // window the node silently stopped announcing itself. Dedup via `relay.tag_cache`
    // was deliberately rejected for this purpose: the `tag` is 16 random bytes chosen
    // by the sender, so repeating a request costs nothing.
    //
    // ⚠️ This used to say "a `PathRequest` has no per-source limiter by construction
    // (`SEC-10`)". Since 2026-09-04 that is WRONG, and it was removed along with its
    // cause: the RELAY path of a path request is limited by the burst detector
    // (`relay::PathRequestRelayLimiter`, `PATH-REQUEST-RELAY-NOT-RATE-LIMITED`). The
    // bucket below is about the REPLY to the request; it is a different mechanism and
    // a different cost (our signature, not our air), so the relay limiter does not
    // replace it.
    //
    // The bucket stands BEFORE the reply is assembled, and this is the second half of
    // the cure: the card used to be built and **signed** before any gate, so a foreign
    // packet bought a hybrid signature (Ed25519 ∧ ML-DSA-65) from us unconditionally.
    // The keys are the same as for the incoming limiter (`from` plus the address that
    // is asked about), so the axes are the same too: a neighbour relay does not lock
    // out the others, and the total rate of replies about one of our addresses is
    // bounded globally.
    let path_answer_rl = IncomingPerSourceLimiter::new();

    let relay = RelayState::<TransportAddr>::new(our_transport_id);
    // SIM-FIND-13: suppression of relay duplicates of LR, by hops, as for Data and
    // announces. The former 500 ms window (SIM-FIND-4) did NOT hold the loop: a copy
    // goes round the mesh for longer than the window, and on the `ble_sparse` r=30
    // measurement 394 original LRs gave 530 thousand retransmissions (×1346, 72% of
    // the scene's air).
    // SIM-FIND-10: suppression of relay duplicates of Data. Before this, Data was
    // relayed with no dedup at all: the only limiter was MAX_HOPS = 128, and in a
    // topology with cycles a copy lived through 128 retransmissions (measurement: 50%
    // of the air).
    // ANNOUNCE-A6: the same suppression for announces. Their relay arm was the ONLY
    // one without dedup: it was limited only by the per-originator cap of 10/60 s,
    // i.e. each node relayed up to ten copies of each author per minute.
    // Measurement `ble_sparse` r=60 (relay_all, 30 nodes): a 187-byte announce ate
    // 12.4% of the air at a 240 s interval and 28.2% at 60 s. That is duplication,
    // not size. The earlier negative result for this same hypothesis (SIM-FIND-10)
    // was withdrawn on the premise: it was measured on a 7-kilobyte announce that,
    // per SIM-FIND-11, did not survive long enough to be multiplied.
    // SIM-FIND-10: return paths for replies that have NO destination_hash, and which
    // therefore cannot be routed by the path table:
    //   relay.link_table    — link_id of the passed LR → the neighbour to return the LinkProof to;
    //   relay.reverse_table — packet_hash of the passed Data → the neighbour to return the Proof
    // to.
    // Previously both went by flood; the LinkProof alone gave 48% of the air.
    // PKT-F14: the record holds not only the neighbour but also the address of the
    // responder, which is used to check the signature of the returning LinkProof.
    // Without that check, transit would steer routes by a packet that anyone who
    // heard the LR could forge.
    // SIM-FIND-13 S2: the Link's path for ALL of its traffic is a separate table, not
    // an extension of `relay.link_table`. Reason, from measurement: `Data` is 96% of
    // the air of a dense scene, and 100% of this Data is addressed by `link_id`
    // (`DataTarget::Single`, zero forwards), so such a packet is not routable by the
    // path table in principle, while the path has already been laid by the handshake.
    //
    // Why `relay.link_table` is NOT reused: its record is ONE-SHOT, and that one-shot
    // nature serves as reply-duplicate suppression: the first LP takes the record, and
    // copies going round the loop are dropped. The Link's traffic needs the opposite:
    // the record must live for the whole Link. Merging them into one table would mean
    // handing the LP over to amplification (it has no dedup of its own), so the LP's
    // behaviour stayed byte-for-byte as before.
    if config.transport.mode != TransportMode::Off {
        info!(mode = ?config.transport.mode, "transport relay enabled — forwarding packets");
    }

    let pathfinder_cfg = config.pathfinder;
    let pending_path: HashMap<[u8; ADDRESS_LEN], PendingResolve> = HashMap::new();
    // R4b-integ: outgoing Resource-Links awaiting a LinkProof, plus live per-Link
    // Resource contexts (initiator and responder, keyed by link_id).
    // `PROP-DELIVERY-FANOUT-UNCAPPED`: addressees whose cap held back the rest of the
    // queue. The top-up engine is `path_retry_tick`, not the recipient's next announce:
    // the announce has a period of 240 s (`DEFAULT_SELF_ANNOUNCE_INTERVAL_SECS`), and a
    // cap waiting on it turns from a cure into a delivery regression. Measured: 12
    // envelopes out of 50, against 50 out of 50 without the cap, in the same window.
    let delivery_backlog: std::collections::HashSet<[u8; ADDRESS_LEN]> =
        std::collections::HashSet::new();
    // `PKT-F10d` G1 / `LINK-PQ-ALL-LEGS`: the client leg of the sync now waits not for
    // a `LinkProof` but for the upgrade (`client_legs`); the Link moves here already
    // raised and post-quantum, and the registry of the unfinished request lives on it.
    let sync_links: HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState> = HashMap::new();
    let resource_links: HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext> =
        HashMap::new();
    // `LINK-BUDGET-PRODUCT`: the global ceiling on the declared bytes of incoming
    // Resources, on top of the per-Link one. `let mut`, no `Arc`/atomics: node_loop is
    // single-threaded, and a wrapper would hide the link the slice makes visible.
    let resource_budget = crate::resource_budget::GlobalRxBudget::with_refill(
        config.resource.max_incoming_bytes_global,
        config.resource.max_incoming_bytes_per_sec,
    );
    // `PKT-F10b-UPLOAD-REJECT-SILENT`: whose send went out as a Resource on this
    // Link: `(send_id, outbox_id)`.
    //
    // The map is needed precisely because the binding in `ResourceLinkContext`
    // (`outgoing_ids`) is removed BEFORE the application verdict arrives: on the
    // Resource proof `r.delivered` the context is deleted in full (see the
    // `outbox_mark_delivered` arm below). The proof is transport-level ("the bytes are
    // with me"), the refusal is application-level ("the envelope was not accepted"),
    // and the first always overtakes the second: both are born from the same
    // `on_link_packet`, but the proof goes out at assembly, while ingest happens after
    // it. Without this map the refusal would arrive as "nobody's".
    //
    // It lives as long as the Link (cleared where `resource_links` is cleared: LINKCLOSE
    // and STALE teardown), and is also removed by the refusal itself.
    let tracked_uploads: HashMap<[u8; min_packet::LINK_ID_LEN], TrackedUpload> = HashMap::new();
    // ANNOUNCE-A3b: in-flight PQ-bundle fetches, keyed by link_id. One map for both
    // phases (awaiting LP → awaiting Resource): from outside this is one operation,
    // "obtain the peer's PQ keys", and its outcome is also one.
    let bundle_pulls: HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull> = HashMap::new();
    // ANNOUNCE-A5: decrypted LXMFs from senders whose identity cannot yet be checked
    // are held until their PQ bundles arrive. The bounds of the map (depth, number of
    // senders, lifetime) are named and observable, see
    // `crate::held_inbound`.
    let mut awaiting_sender_bundle = crate::held_inbound::HeldInbound::default();
    // `A5-OPPORTUNISTIC-HOLD-LIMITS`: when the held-inbound engine last ran.
    // `- INTERVAL`, so that the first non-empty tick fires at once and not after a
    // pause.
    let held_driven_at = tokio::time::Instant::now() - HELD_INBOUND_DRIVE_INTERVAL;
    // ANNOUNCE-A5: opportunistic sends held until the addressee's bundle is fetched
    // (there is nothing to encrypt with yet: the envelope key is salted with the
    // address). Resolved on `PqBundleBound`.
    let mut blocked_sends: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
    // `A5-OPPORTUNISTIC-HOLD-LIMITS`: when each addressee was first held. A separate
    // map, not a field in `blocked_sends`: the queue's type passes through a dozen or
    // so signatures, and touching all of them for one timestamp is a cost without
    // content. It is maintained by `drive_blocked_sends` alone, which can already see
    // the whole set of keys anyway.
    let mut blocked_since: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant> = HashMap::new();

    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: we raise both queues from the durable
    // mirror (migration 0027).
    //
    // Both lived only in RAM, and a restart took them away without passing through a
    // single loss counter: the release tool had none at all, and all four `dropped`
    // sites were silent. "Nothing was lost" and "the queue vanished along with the
    // process" read the same. For a mobile node this cost the first message to every
    // new correspondent at every kill of the process by the system.
    //
    // The timestamps are restored TOGETHER with the queues: the lifetime of both is
    // measured from an `Instant`, which does not exist after a restart. Without
    // carrying the timestamp across, the restored entry would either live forever
    // (`blocked_sends`: with no mark, `drive_blocked_sends` never recognises it as
    // stale) or get its full lifetime again (`HeldInbound`).
    let restore_now = tokio::time::Instant::now();
    let restore_now_ms = clock.unix_ms_i64();
    match store.blocked_send_load_all() {
        Ok(spooled) => {
            let mut wires = 0usize;
            let mut refused = 0usize;
            for mut q in spooled {
                // The caps hold on the way up too, by the same numbers as on receipt. Otherwise the
                // mirror would bypass them: a spool accumulated over several process lives would
                // raise into RAM more peers and more sends than `send_opportunistic` allows at all,
                // and `QUEUE-1`/`QUEUE-3` would guard only one of the two entries. The excess is
                // DROPPED (as on receipt), not evicted.
                let want = q.wires.len();
                if blocked_sends.len() >= MAX_BLOCKED_SEND_PEERS {
                    q.wires.clear();
                } else {
                    q.wires.truncate(MAX_BLOCKED_SENDS_PER_PEER);
                }
                let got = q.wires.len();
                refused += want - got;
                // The mirror and RAM must match: the `Queued` shown to the user is a promise that a
                // copy will still go, and after a restart that promise holds exactly as far as the
                // DB content matched the restored queue.
                //
                // We TRUNCATE the queue rather than clear it entirely: the survivors are NOT
                // written back, and a full clear would lose durability exactly for the queues the
                // mirror was set up for. Re-appending them is not allowed either:
                // `blocked_send_push` sets the `now_ms` mark and resets the age.
                if got < want {
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_opportunistic_restore_refused(want - got);
                    }
                    if let Err(e) = store.blocked_send_trim_peer(&q.peer, got) {
                        warn!(source = %hex::encode(q.peer), error = %e,
                            "A5-HOLD: mirror not truncated to the ceiling — RAM and disk diverged");
                    }
                }
                if got == 0 {
                    continue;
                }
                wires += got;
                blocked_since.insert(
                    q.peer,
                    wall_mark_as_instant(restore_now, restore_now_ms, q.since_ms),
                );
                blocked_sends.insert(q.peer, q.wires);
            }
            if wires > 0 || refused > 0 {
                info!(
                    peers = blocked_sends.len(),
                    wires, refused, "A5-HOLD: held sends survived a restart"
                );
            }
        }
        Err(e) => warn!(error = %e, "A5-HOLD: held-sends mirror not read"),
    }
    match store.held_inbound_load_all() {
        Ok(spooled) => {
            let mut restored = 0usize;
            let mut refused = 0usize;
            for q in spooled {
                let want = q.wires.len();
                let got = awaiting_sender_bundle.restore(
                    q.peer,
                    q.wires,
                    wall_mark_as_instant(restore_now, restore_now_ms, q.since_ms),
                );
                restored += got;
                refused += want - got;
                // The same as for the outgoing one: truncation to the prefix that fitted, not a
                // full clear. `restore` stops for this at the first record that did not fit: what
                // is kept must be a prefix, otherwise there would be nothing to truncate the
                // mirror by.
                if got < want {
                    if let Some(sink) = events_tx.as_ref() {
                        sink.note_held_inbound_restore_refused(want - got);
                    }
                    if let Err(e) = store.held_inbound_trim_sender(&q.peer, got) {
                        warn!(source = %hex::encode(q.peer), error = %e,
                            "A5-HOLD: inbound mirror not truncated — RAM and disk diverged");
                    }
                }
            }
            if restored > 0 || refused > 0 {
                info!(
                    restored,
                    refused, "A5-HOLD: held inbound survived a restart"
                );
            }
        }
        Err(e) => warn!(error = %e, "A5-HOLD: held-inbound mirror not read"),
    }
    // ANNOUNCE-A3b (the responder's side): on which Links the bundle has already been
    // handed out. A repeat request on the same Link is an idempotent no-op, not a
    // second transfer of 6.9 KB: a loss is repaired by the Resource's own ARQ, not by a
    // repeated request (the same lesson as SIM-FIND-4 about LR and BUNDLE_REQUEST
    // duplicates). It lives exactly as long as the Link itself, cleared where
    // `resource_links`.
    let bundle_served: std::collections::HashSet<(
        [u8; min_packet::LINK_ID_LEN],
        [u8; ADDRESS_LEN],
        u8,
    )> = std::collections::HashSet::new();
    // A-S4c2: secure sessions (PQXDH→MLS) registry + outgoing-Link pre-state.
    let mut ratchet_registry = RatchetRegistry::new(my_lxmf_dest.hash);
    ratchet_registry.set_clock(clock);
    ratchet_registry.set_handshake_fail_fast(config.ratchet.handshake_fail_fast);
    ratchet_registry.set_handshake_stage_grace(std::time::Duration::from_secs(
        config.ratchet.handshake_stage_grace_secs,
    ));
    let pending_ratchet_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink> =
        HashMap::new();
    // S6-A4c: pre-Link PQ-handshake state (fragmentation + DoS guard + initiated-pending).
    // Cookie secret = a fresh 32 B per loop lifetime (rotation = A4c-followup). The
    // transport PQ-Link layer is orthogonal to ratchet/MLS (the in-tunnel PQXDH stays
    // intact, advisor P1-B).
    let pq_link_state = {
        use rand::Rng;
        let mut secret = [0u8; min_crypto::cookie::COOKIE_SECRET_LEN];
        rand::rng().fill_bytes(&mut secret);
        crate::pq_link::PqLinkState::new(secret)
    };
    // A-S4c2-miss-resume: dests with a deferred EstablishSecureSession, waiting for
    // path resolution (MISS). Resumed on AnnounceReceived; TTL eviction in the tick.
    let pending_secure_establish: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant> = HashMap::new();
    // PQ-BODY-1 P1b: the queue of 1-1 LXMF messages waiting for an Established
    // secure-MLS session (the default flipped: the 1-1 body is secure, fail-closed,
    // with no opportunistic fallback). Key = dest_hash. Flushed in `secure_flush_tick`
    // when the session is Established; establish timeout → Failed. Channels and groups
    // do NOT get in here (intercepted only when channel_id_hex == None).
    let pending_secure_send: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>> = HashMap::new();
    // PKT-F19: the session has just come up ⇒ run the delivery tick now, without
    // waiting for its period. `pending_secure_send` is a fast path only for messages
    // OLDER than `SECURE_SEND_ESTABLISH_TTL`; everything that this TTL had already
    // evicted into the durable queue used to wait for the 10-second `outbox_tick`, and
    // with a growing `attempts`, even for an hour's backoff. First contact over a long
    // path exceeds 30 s (two successive PQ-bundle fetches), so ALL messages of first
    // contact get evicted.
    let delivery_kick = false;
    // GROUP-FS F4: the MLS group registry is created and restored (sealed mls_groups →
    // active GroupEntry) in the boot-spawn_blocking above. Without this wiring, groups
    // do not survive a node restart. Skip-tombstone / skip-corrupt policy: warn-log and
    // continue.
    match group_restore {
        Ok(0) => {}
        Ok(n) => tracing::info!(restored = n, "GROUP restored active sessions from store"),
        Err(e) => {
            warn!(error = %e, "GROUP restore_from_store failed (SQL-level); continuing fresh")
        }
    }
    let mut group_pending_tick = tokio::time::interval(Duration::from_secs(60));
    group_pending_tick.tick().await; // skip immediate
    let mut kp_req_retry_tick = tokio::time::interval(KP_REQ_RETRY_INTERVAL);
    kp_req_retry_tick.tick().await; // skip immediate
    let mut blocked_pull_tick = tokio::time::interval(BLOCKED_SEND_PULL_KICK);
    // `A5-PULL-STARTS-ON-A-TIMER`: the first tick is NOT consumed: it IS the early
    // start (the arm is closed by a condition anyway while the queue is empty).
    // `Delay`, not the default `Burst`: while the arm is off the timer is not polled,
    // the deadline slides into the past, and `Burst` would deliver a batch of missed
    // ticks in a row, the same number of extra passes over the queue.
    blocked_pull_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut path_retry_tick = tokio::time::interval(Duration::from_millis(PATH_RETRY_TICK_MS));
    path_retry_tick.tick().await; // skip immediate fire
                                  // PKT-F15: foreign path requests that we are about to answer from
                                  // our own table:
                                  // `target_hash → when to answer`. The pause
                                  // (`PATH_REQUEST_GRACE`) is needed,
                                  // because in the mesh ALL neighbours know the path at once:
                                  // without it they would
                                  // answer in one burst. The entry is removed as soon as the card
                                  // of this addressee
                                  // is heard, whether or not a neighbour answered or the addressee
                                  // itself announced.
                                  // There is no need for a separate timer: the `path_retry_tick`
                                  // tick (500 ms) already
                                  // has a suitable frequency, and its non-synchronisation between
                                  // nodes works as
                                  // jitter and helps one answer win over the others.
    let pending_path_answers: HashMap<[u8; ADDRESS_LEN], std::time::Instant> = HashMap::new();
    // PQ-BODY-1 P1b: flush tick of the queue of deferred secure 1-1 messages.
    let mut secure_flush_tick = tokio::time::interval(Duration::from_millis(SECURE_FLUSH_TICK_MS));
    secure_flush_tick.tick().await; // skip immediate fire

    // Stage-4 Phase 3c: startup replay, raising the outbox after a restart.
    // resurrect_in_flight + list_pending + emit Queued + process_outbox_row
    // on every line. Runs synchronously before the main `select!`: the first
    // `outbox_tick` picks up the tail if there are more than 256 rows.
    // PROD-POLISH: the store leaves and returns by ownership (a round trip through
    // spawn_blocking inside), see the function below.
    store = replay_outbox_at_startup(clock, store, &events_tx).await;

    // MSGR-EPHEMERAL (E1b-node): on-open sweep. Messages that expired while the node
    // was switched off are deleted at once at start (they do not hang until the first
    // periodic tick). It mirrors the startup-replay idiom above. PROD-ASYNC-BLOCKING-IO:
    // the DELETE sweep is in a separate spawn_blocking (owned Store move). The order
    // purge-AFTER-replay is kept: an expired pending outbox row is handled by replay
    // before deletion, as in the source.
    let (store_back, purge_res) = crate::blocking::join(tokio::task::spawn_blocking(move || {
        let r = store.purge_expired(clock.unix_ms_i64());
        (store, r)
    }))
    .await;
    let store = store_back;
    match purge_res {
        Ok(n) if n > 0 => tracing::debug!(purged = n, "MSGR-EPHEMERAL on-open sweep"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "ephemeral on-open purge failed"),
    }

    let mut state = NodeLoopState {
        path_table,
        group_registry,
        store,
        link_registry,
        ratchet_registry,
        resource_links,
        sync_links,
        sync_debt: Default::default(),
        pending_ratchet_links,
        pq_link_state,
        pending_path,
        pending_path_answers,
        relay,
        announce_limiter,
        announce_per_source_rl,
        announce_verify_budget,
        held_announces: crate::announce_hold::HeldAnnounces::default(),
        path_answer_rl,
        resource_budget,
        propagation_throttle,
        nonce_tracker,
        tracked_uploads,
        bundle_pulls,
        bundle_served,
        awaiting_sender_bundle,
        held_driven_at,
        blocked_sends,
        blocked_since,
        delivery_backlog,
        delivery_retry: HashMap::new(),
        pending_secure_establish,
        pending_secure_send,
        background_delivery,
        background_resend,
        power_state,
        profile_status,
        announce_app_data,
        delivery_kick,
        node_path_requested: false,
        link_pq: crate::link_pq::LinkPqEngine::new(crate::link_pq::LinkPqSettings::from_config(
            &config,
        )),
        peer_channels: Default::default(),
        peer_table,
        peer_rounds: Default::default(),
        peer_origins: Default::default(),
        client_legs: Default::default(),
        channels: Default::default(),
        pairs,
        bundle_relay: Default::default(),
        bundle_serve: Default::default(),
    };
    state.bundle_relay.own = Some(crate::bundle_relay::OwnCached::build(
        &me,
        &my_lxmf_dest,
        &own_prekeys,
    ));
    channel::restore(&events_tx, &mut state);

    drain_awaiting_transport_at_startup(
        clock,
        &me,
        &my_lxmf_dest,
        &transport,
        &events_tx,
        &pathfinder_cfg,
        delivery_policy,
        &mut state,
    )
    .await;

    loop {
        let deadline_fut = async {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending::<()>().await,
            }
        };

        let cancel_fut = async {
            match shutdown.as_ref() {
                Some(token) => token.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };

        let cmd_fut = async {
            match commands.as_mut() {
                Some(rx) => rx.recv().await,
                None => std::future::pending::<Option<NodeCommand>>().await,
            }
        };

        state
            .pairs
            .schedule(tokio::time::Instant::now(), state.store.is_locked());
        // TASK-252: group state a locked store refused goes to the spool as a
        // sealed journal row before the loop waits again, so a process death
        // before the unlock does not lose it. Every path that changes a group
        // — inbound, a command, a tick — ends a turn here.
        state.group_registry.journal_unsaved(
            &state.store,
            &me,
            state.background_delivery,
            clock.unix_ms_i64(),
        );
        // Boot, the tick, unlock and serving part B all rotate; reading the
        // epoch here, once per turn, keeps the gauge true for each of them.
        if let Some(sink) = &events_tx {
            sink.set_own_prekey_epoch(u64::from(own_prekeys.current_epoch()));
        }
        let pair_flush_at = state.pairs.flush_deadline();
        let pair_flush_fut = async move {
            match pair_flush_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
        _ = announce_tick.tick() => {
            on_announce_tick(
                clock,
                &config,
                &identity_name,
                &me,
                &my_lxmf_dest,
                &my_propagation_dest,
                &transport,
                &events_tx,
                &mut state,
            )
            .await;
        }

        cmd = cmd_fut => {
            if let Some(command) = cmd {
                // TASK-170 4g: an unlock owes the store the epoch issued while
                // it was locked, and the rotation that waited for it.
                let unlocking = matches!(command, NodeCommand::DekUnlock { .. });
                on_command(
                    command,
                    clock,
                    &config,
                    delivery_policy,
                    &identity_name,
                    &me,
                    &my_lxmf_dest,
                    &my_propagation_dest,
                    &pathfinder_cfg,
                    &transport,
                    &events_tx,
                    &mut state,
                )
                .await;
                if unlocking {
                    on_prekey_rotation(
                        clock,
                        &me,
                        &my_lxmf_dest,
                        &mut own_prekeys,
                        &mut own_prekeys_unsaved,
                        &mut state,
                    );
                }
            } else {
                // Every sender is gone. A closed receiver answers `None` at
                // once, so polling it again would spin the loop: park the arm
                // the way a node without a command channel starts.
                commands = None;
            }
        }

        _ = kp_req_retry_tick.tick() => {
            on_kp_req_retry(clock, &me, &transport, &events_tx, &mut state).await;
        }

        // `A5-PULL-STARTS-ON-A-TIMER`: its own engine for the queue of held sends. The
        // arm's condition is "there is someone to pull, and we are not pulling for them
        // yet": at rest the timer is not polled, and as soon as `send_opportunistic` has
        // held the first send, the pull starts at the nearest iteration, not after
        // `KP_REQ_RETRY_INTERVAL`.
        _ = blocked_pull_tick.tick(),
            if blocked_send_needs_pull(
                &state.blocked_sends,
                &state.bundle_pulls,
                &state.bundle_relay,
                tokio::time::Instant::now(),
            ) => {
            drive_blocked_sends(
                &me,
                &transport,
                &events_tx,
                clock.unix_ms_i64(),
                tokio::time::Instant::now(),
                &mut state,
            )
            .await;
        }

        _ = group_pending_tick.tick() => {
            on_group_pending(clock, &me, &transport, &events_tx, &mut state).await;
        }

        _ = path_retry_tick.tick() => {
            on_path_retry(
                clock,
                &config,
                our_transport_id,
                &me,
                &my_lxmf_dest,
                &transport,
                &events_tx,
                &pathfinder_cfg,
                &mut state,
            )
            .await;
            on_sync_debt(clock, &config, &my_lxmf_dest, &transport, &events_tx, &mut state).await;
        }

        _ = watchdog_tick.tick() => {
            on_watchdog(clock, &transport, &events_tx, &mut state).await;
        }

        _ = resource_watchdog_tick.tick() => {
            on_resource_watchdog(clock, &config, &transport, &events_tx, &mut state).await;
        }

        _ = path_gc_tick.tick() => {
            on_path_gc(clock, path_ttl, &mut state);
        }

        _ = outbox_tick.tick() => {
            on_outbox_tick(
                clock,
                &config,
                delivery_policy,
                &me,
                &my_lxmf_dest,
                &transport,
                &events_tx,
                &mut state,
            )
            .await;
        }

        _ = secure_flush_tick.tick() => {
            on_secure_flush(
                clock,
                &config,
                delivery_policy,
                &me,
                &my_lxmf_dest,
                &transport,
                &events_tx,
                &mut state,
            )
            .await;
        }

        _ = ephemeral_tick.tick() => {
            on_ephemeral(clock, &mut state);
        }

        _ = prekey_rotation_tick.tick() => {
            on_prekey_rotation(
                clock,
                &me,
                &my_lxmf_dest,
                &mut own_prekeys,
                &mut own_prekeys_unsaved,
                &mut state,
            );
            on_pair_prune(clock, &mut state);
        }

        _ = pair_flush_fut => {
            flush_pairs(clock, &mut state).await;
        }

        _ = nonce_persist_tick.tick() => {
            on_nonce_persist(clock, &mut state);
        }

        _ = proof_gc_tick.tick() => {
            on_proof_gc(clock, &config, &mut state);
        }

        // `PROP-PEER-SYNC-DRIVER`: side A's own driver. The guard keeps a node
        // without peers asleep — it has nobody to sync with, and an arm that
        // fires anyway would cost a wake-up per interval on a phone.
        _ = tokio::time::sleep_until(peer_sync_at), if !state.peer_table.is_empty() => {
            peer_sync_at = tokio::time::Instant::now()
                + Duration::from_millis(crate::peer_sync::tick_interval_ms(peer_sync_roll()));
            peer_sync::on_peer_sync_tick(
                clock,
                &my_lxmf_dest,
                &my_propagation_dest,
                &transport,
                &events_tx,
                &mut state,
            )
            .await;
        }

        _ = held_announce_tick.tick() => {
            recv_announce::on_held_announce_release(
                clock, &config, delivery_policy, &me, &my_lxmf_dest, &transport, &events_tx,
                &mut state,
            )
            .await;
        }

        ev = transport.recv() => {
            let Some(event) = ev else {
                // The transport ended: the third way out owes the same
                // write as a cancel (TASK-254).
                flush_pairs(clock, &mut state).await;
                return Ok(());
            };
            match event {
                TransportEvent::PeerConnected(addr) => {
                    info!(?addr, "peer connected");
                    emit(&events_tx, NodeEvent::PeerConnected { addr });
                    request_node_path_at_start(&config, &transport, &mut state).await;
                }
                TransportEvent::PeerDisconnected(addr) => {
                    info!(?addr, "peer disconnected");
                    emit(&events_tx, NodeEvent::PeerDisconnected { addr });
                }
                TransportEvent::Packet { from, packet } => {
                    // SEC-10: pre-verify rate limit on announces per transport source. It stops the
                    // CPU vector (Ed25519 verify) and the IO vector (relay broadcast) before
                    // dispatch.
                    // It does not limit Data/PathRequest/Link*: those have their own defences
                    // (proof_index, LinkRegistry, and for a path request since 2026-09-04
                    // `relay.tag_cache` PLUS the burst detector `relay::PathRequestRelayLimiter`
                    // inside `relay_packet`).
                    if let IncomingPacket::Announce(a) = &*packet {
                        // P0: count BEFORE the limiter, the basis of the share of service traffic.
                        if let Some(sink) = &events_tx {
                            sink.note_announce_rx();
                        }
                        // `SELF-ANNOUNCE-RECORDED-AND-RELAYED`: an announce about OUR OWN address:
                        // either
                        // our own copy that came back round the loop, or a foreign reply to a path
                        // request
                        // about us. It may be neither written into the table nor relayed: the
                        // record takes
                        // a slot and puts on disk a row with a FOREIGN `next_hop` (a path "to self
                        // via a
                        // neighbour"), and the relay is wasted air.
                        //
                        // In RNS these are two independent gates (`Transport.py:1695-1700` on the
                        // relay and
                        // `:1736-1738` on the record). Here there is one, standing BEFORE both
                        // consumers:
                        // `relay_packet` below and `handle_incoming_announce` in the arm. The reply
                        // to a
                        // path request about our address is not affected by this: it lives in the
                        // `PathRequest` arm, not here (checked by hand with
                        // `path_request_answer_2node`).
                        let ours = a.destination_hash == my_lxmf_dest.hash
                            || my_propagation_dest
                                .as_ref()
                                .is_some_and(|d| d.hash == a.destination_hash)
                            || state.channels.hosts(&a.destination_hash);
                        if ours {
                            tracing::debug!(
                                ?from,
                                destination = %hex::encode(a.destination_hash),
                                "card about our address — not written and not relayed"
                            );
                            continue;
                        }
                        // SIM-FIND-5: hybrid per-neighbour + per-originator (destination_hash is
                        // parsed
                        // pre-verify for free).
                        if !state.announce_per_source_rl.allow(
                            from,
                            a.destination_hash,
                            clock.now(),
                        ) {
                            tracing::trace!(?from, "SEC-10: announce rate-limited per-source");
                            if let Some(sink) = &events_tx {
                                sink.note_announce_rx_rate_limited();
                            }
                            recv_announce::hold_refused_announce(a, from, &mut state);
                            continue;
                        }
                        // `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING`,
                        // verify-budget remnant: the per-source gate above
                        // has no node-wide axis, so an attacker presenting N
                        // distinct transport addresses gets N ×
                        // `PER_NEIGHBOR_ANNOUNCE_CAPACITY` worth of verify()
                        // admitted. This checks a SECOND, keyless axis in
                        // addition to (not instead of) the gate above; a
                        // refusal here is held exactly the same way.
                        if !state.announce_verify_budget.try_consume(clock.now()) {
                            tracing::trace!(?from, "ANNOUNCE-VERIFY-BUDGET: node-wide budget spent");
                            if let Some(sink) = &events_tx {
                                sink.note_announce_rx_rate_limited();
                            }
                            recv_announce::hold_refused_announce(a, from, &mut state);
                            continue;
                        }
                    }
                    // `TRANSPORT-BATTERY-AWARE`: `TransportMode::Off` still
                    // wins outright; `On` additionally defers to the gentle-
                    // relay power gate (no-op for `Platform::NoBattery`).
                    if crate::power::should_relay(
                        config.transport.mode,
                        &state.power_state,
                        Duration::from_secs(config.power.stale_after_mins * 60),
                        clock.now(),
                    ) {
                        relay_packet(
                            &transport,
                            &events_tx,
                            from,
                            &packet,
                            clock.now(),
                            &mut state,
                        )
                        .await;
                    }

                    match *packet {
                        IncomingPacket::Announce(announce) => {
                            on_announce(
                                announce,
                                from,
                                clock,
                                &config,
                                delivery_policy,
                                &me,
                                &my_lxmf_dest,
                                &transport,
                                &events_tx,
                                &mut state,
                            )
                            .await;
                        }
                        IncomingPacket::Data(data) => {
                            tracing::debug!(?from, "data from peer");
                            if let Some(link_id) = data.target.as_link().copied() {
                                // `LINK-PQ-UPGRADE`: the quarantine and the
                                // upgrade's own `0x13` come before every
                                // other dispatch (§3.6 I2).
                                if pq_upgrade::intercept(
                                    &data,
                                    link_id,
                                    clock,
                                    &transport,
                                    &events_tx,
                                    &my_propagation_dest,
                                    &mut state,
                                )
                                .await
                                {
                                    // Consumed by the upgrade.
                                // A-S4c2: RATCHET-context peek BEFORE the Resource
                                // (the new dedicated 0x10, which does not overlap).
                                } else if is_ratchet_context(data.context) {
                                    on_ratchet_data(
                                        data, link_id, clock, &me, &transport, &events_tx,
                                        &mut state,
                                    )
                                    .await;
                                } else if is_resource_context(data.context)
                                    && state.resource_links.contains_key(&link_id)
                                {
                                    on_resource_data(
                                        data,
                                        link_id,
                                        clock,
                                        &config,
                                        &me,
                                        &my_propagation_dest,
                                        &legacy_offline_dk,
                                        &own_prekeys,
                                        &propagation_gate,
                                        &transport,
                                        &events_tx,
                                        &mut state,
                                    )
                                    .await;
                                } else {
                                    on_link_data(
                                        data,
                                        from,
                                        clock,
                                        &config,
                                        &me,
                                        &my_lxmf_dest,
                                        &my_propagation_dest,
                                        &mut own_prekeys,
                                        &propagation_gate,
                                        &transport,
                                        &events_tx,
                                        &mut state,
                                    )
                                    .await;
                                }
                            } else {
                                on_nonlink_data(
                                    data,
                                    from,
                                    clock,
                                    &me,
                                    &my_lxmf_dest,
                                    &my_propagation_dest,
                                    &propagation_gate,
                                    &transport,
                                    &events_tx,
                                    &mut state,
                                )
                                .await;
                            }
                        }
                        IncomingPacket::LinkRequest(lr) => {
                            on_link_request(
                                lr,
                                from,
                                clock,
                                &me,
                                &my_lxmf_dest,
                                &my_propagation_dest,
                                &transport,
                                &events_tx,
                                &mut state,
                            )
                            .await;
                        }
                        IncomingPacket::PathRequest(pr) => {
                            on_path_request(
                                pr,
                                from,
                                clock,
                                &config,
                                &identity_name,
                                our_transport_id,
                                &me,
                                &my_lxmf_dest,
                                &my_propagation_dest,
                                &transport,
                                &events_tx,
                                &mut state,
                            )
                            .await;
                        }
                        IncomingPacket::LinkProof(lp) => {
                            on_link_proof(
                                lp,
                                from,
                                clock,
                                &me,
                                &my_lxmf_dest,
                                &transport,
                                &events_tx,
                                &mut state,
                            )
                            .await;
                        }
                        IncomingPacket::Proof(proof) => {
                            on_proof(proof, &events_tx, &mut state);
                        }
                        IncomingPacket::PreauthFragment(frag) => {
                            on_preauth_fragment(
                                frag,
                                from,
                                clock,
                                &me,
                                &my_lxmf_dest,
                                &my_propagation_dest,
                                &transport,
                                &events_tx,
                                &mut state,
                            )
                            .await;
                        }
                    }
                }
            }
        }

        _ = deadline_fut => {
            info!("node-loop window elapsed");
            flush_pairs(clock, &mut state).await;
            return Ok(());
        }

        _ = cancel_fut => {
            info!("node-loop shutdown requested");
            flush_pairs(clock, &mut state).await;
            return Ok(());
        }
                                    }
    }
}

/// Write the pair registry if it changed. Seal on the loop, write off it:
/// no `&Store` across the await. The loop also calls it on the way out, or a
/// pair taken within the debounce before a stop would not survive it.
async fn flush_pairs(clock: Clock, state: &mut NodeLoopState) {
    let now = tokio::time::Instant::now();
    if let Some(sealed) = state.pairs.seal(&state.store, clock.unix_ms() / 1000, now) {
        state.pairs.write(sealed, now).await;
    }
}

/// The store at [`OpenStoreError::path`] did not open.
#[derive(Debug, thiserror::Error)]
#[error("open min-store {}", .path.display())]
pub struct OpenStoreError {
    /// The database file asked for.
    pub path: std::path::PathBuf,
    /// Why it did not open.
    #[source]
    pub source: min_store::StoreError,
}

/// Open the SQLite store at `path` under `dek`, encrypting a plain
/// database on the way; the error carries the path.
pub fn open_store(
    path: &std::path::Path,
    dek: [u8; 32],
) -> Result<min_store::Store, OpenStoreError> {
    min_store::Store::open(path, Some(dek)).map_err(|source| OpenStoreError {
        path: path.to_path_buf(),
        source,
    })
}

/// A-S4c2-link-reuse (lifetime sync): the Link was evicted from the LinkRegistry
/// (local STALE teardown or the peer's LINKCLOSE), so synchronise the RatchetRegistry.
/// A pending handshake → an honest `SecureSessionFailed`; Established → a silent
/// detach (the persisted snapshot stays, and the next send re-establishes via the
/// restore-LR fast path: a `SecureSessionFailed` here would be a false error).
fn note_ratchet_link_closed(
    ratchet_registry: &mut RatchetRegistry,
    link_id: &[u8; 16],
    events_tx: &Option<EventSink>,
) {
    use crate::ratchet_session::LinkClosedOutcome;
    match ratchet_registry.on_link_closed(link_id) {
        Some(LinkClosedOutcome::PendingAborted { dest_hash }) => {
            emit(
                events_tx,
                NodeEvent::SecureSessionFailed {
                    dest_hash,
                    reason: "Link torn down mid-handshake".into(),
                },
            );
        }
        Some(LinkClosedOutcome::EstablishedDetached { dest_hash }) => {
            info!(
                dest = %hex::encode(dest_hash),
                link_id = %hex::encode(link_id),
                "A-S4c2: Link died — Established session unbound (resume via restore-LR)"
            );
        }
        None => {}
    }
}

/// `LINK-COUNT-UNCAPPED`: remove from the `node_loop` maps everything that lives
/// exactly as long as the Link itself.
///
/// `RESOURCE-PROOF-DROPS-WHOLE-LINK-CONTEXT`: whether the Link is empty enough
/// that the per-Link Resource context can be torn down.
///
/// It is asked at the proof of ONE transfer, where an unconditional `remove` used
/// to stand. Both halves are named explicitly:
///
/// · outgoing: [`ResourceLinkContext::has_pending_transfers`];
/// · untracked outgoing — [`ResourceLinkContext::has_outgoing`]: a handshake
///   stage or a bundle answer is in neither of the maps the first predicate
///   reads, and a tracked body proving first used to take the context with
///   the stage unfinished (`RESOURCE-IDLE-BLIND-TO-UNTRACKED`);
/// · incoming: [`ResourceLinkContext::incoming_count`], a **positive** discriminator:
///   the number of live receivers, not "there was no refusal".
///
/// ⚠️ The prediction of this function's author, "they will widen the first
/// predicate, and the second will become redundant but not false", **came true the
/// same day**: `HAS-PENDING-TRANSFERS-BLIND-TO-INBOUND` is closed, and
/// `has_pending_transfers` now itself asks `incoming_count() > 0`.
/// The second term is not removed from here on purpose: it remains the only place
/// where the condition is stated as a NUMBER of live receivers rather than as the
/// boolean answer of someone else's predicate, and it turns red if that predicate
/// is narrowed again. The earlier version of this doc block claimed that
/// `has_pending_transfers` "knows nothing at all about inbound": with the closure of
/// that line the claim became false and was withdrawn.
///
/// Returning `true` for a missing context means not "empty by default" but "there
/// is nothing left to tear down": the caller calls `remove` straight after this.
///
/// The budget is also closed as a side effect: teardown is possible only when
/// `incoming_count() == 0`, and `incoming_declared_bytes()` is the sum over the same
/// receiver map, so on this path it is zero and there is nothing to return. Returning
/// the live budget stays with `forget_link_satellites`, where the Link dies.
fn link_resource_context_is_idle(
    resource_links: &HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    link_id: &[u8; min_packet::LINK_ID_LEN],
) -> bool {
    resource_links
        .get(link_id)
        .map(|c| !c.has_pending_transfers() && !c.has_outgoing() && c.incoming_count() == 0)
        .unwrap_or(true)
}

/// Satellites are created on EVERY established Link (`resource_links`, unconditionally
/// at establish; `bundle_served`, at the first bundle request; `sync_links`, on the
/// client leg of the sync), and have no lifetime of their own: their only collector
/// is the Link's death. Skipping even one map here means leaving a leak that nothing
/// will pick up: the watchdog walks `link_registry`, and a link_id evicted from there
/// does not exist for it.
/// That is exactly how `resource_links` leaked on LINKCLOSE: `registry.close` tore
/// down the session, the arm cleaned the neighbouring maps, and the Resource context
/// stayed hanging forever, one entry for each Link closed by the peer.
#[allow(clippy::too_many_arguments)]
fn forget_link_satellites(
    link_id: &[u8; min_packet::LINK_ID_LEN],
    resource_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    resource_budget: &mut crate::resource_budget::GlobalRxBudget,
    bundle_served: &mut std::collections::HashSet<(
        [u8; min_packet::LINK_ID_LEN],
        [u8; ADDRESS_LEN],
        u8,
    )>,
    sync_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState>,
    tracked_uploads: &mut HashMap<[u8; min_packet::LINK_ID_LEN], TrackedUpload>,
    ratchet_registry: &mut RatchetRegistry,
    link_pq: &mut crate::link_pq::LinkPqEngine,
    store: &min_store::Store,
    events_tx: &Option<EventSink>,
    reason: &str,
) {
    bundle_served.retain(|(l, _, _)| l != link_id);
    // `LINK-PQ-UPGRADE` §5.3 item 6: the stage crypto of an upgrade lives in
    // the engine's map, a satellite like the others. A Link that dies
    // mid-upgrade fails it; after the switch only M4 resends were left.
    if let Some(flight) = link_pq.flights.remove(link_id) {
        if !flight.is_done() {
            pq_upgrade::report_failure(
                events_tx,
                flight.dest,
                Some(*link_id),
                crate::link_pq::LinkPqFailure::LinkClosed,
            );
        }
    }
    // `PKT-F10b-UPLOAD-REJECT-SILENT`: the binding "an upload is flying on this Link"
    // is a fifth satellite of the same class. On a dead Link the refusal will no
    // longer come, and the map has no lifetime of its own. It was set up in wave E
    // separately from the other four, so it was cleaned on only two of the five
    // death paths: exactly the leak the header of this function warns about.
    tracked_uploads.remove(link_id);
    if sync_links.remove(link_id).is_some() {
        emit(
            events_tx,
            NodeEvent::PropagationSyncState {
                status: crate::events::PropagationSyncStatus::Failed {
                    reason: format!("Link to node died ({reason}) before reply"),
                },
            },
        );
    }
    if let Some(mut rctx) = resource_links.remove(link_id) {
        // `LINK-BUDGET-PRODUCT`: return the global budget held by this Link's incoming
        // Resources. The MOST dangerous spot of the slice: without this return an
        // attacker takes the budget 256 times, gets evicted 256 times, and the node
        // stays forever with an exhausted global budget and an empty map. The new
        // ceiling would become a permanent refusal at the cost of 256 packets of
        // 94 B. The return is here, not in `route`: eviction tears down the whole
        // context outside the sans-io path. The watchdog is `GlobalRxBudget::reconcile`
        // on the tick: a skipped return turns red as `drift`.
        resource_budget.release(rctx.incoming_declared_bytes());
        for (sid, oid) in rctx.drain_outgoing() {
            // PKT-F9: the queue row survives a Link drop, but it must not stay silent,
            // otherwise the send hangs in the UI as "in transit" forever.
            fail_upload_attempt(
                store,
                events_tx,
                oid,
                sid,
                &format!("Resource-Link torn down ({reason})"),
                "Resource-Link torn down before delivery",
            );
        }
    }
    note_ratchet_link_closed(ratchet_registry, link_id, events_tx);
}

/// `RELAY-DOES-NOT-CHECK-MTU` (R): the `plain` of this stage is a handshake, and it
/// does not fit into one Link frame (`min_packet::mtu::LINK_MDU`). Kept separate from
/// the app body (`PKT-F12-mtu-policy`, tag `0xC5`): the tag and marker there differ.
fn oversized_handshake_stage(wrapper_flags: u8, plain: &[u8]) -> bool {
    wrapper_flags & min_crypto::wrapper::flags::F_MLS_HANDSHAKE != 0
        && plain.len() > min_packet::mtu::LINK_MDU
}

/// `RELAY-DOES-NOT-CHECK-MTU` (R): send one `RatchetAction::SendOnLink`
/// as a raw frame if it fits, otherwise as a Resource over the already raised Link
/// (the same trick as `PKT-F12-mtu-policy` for the app body, tag `0xC6` instead of
/// `0xC5`). BUNDLE_REQUEST is preceded by an empty raw marker
/// (`F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE`): the only stage for which the receiving side
/// has no `dest_for_link` yet (see `ratchet_session::accepts_resource_handshake`).
/// The common caller for the three production sites (`recv_link_proof.rs`,
/// `recv_data.rs`, `ticks.rs`): the decision "raw or as a Resource" lives in one place.
async fn send_ratchet_stage<T: Transport>(
    transport: &T,
    resource_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    link_id: [u8; 16],
    dir: u8,
    wrapper_flags: u8,
    plain: &[u8],
    link_key: &[u8; 64],
) {
    if !oversized_handshake_stage(wrapper_flags, plain) {
        let wrapped = wrap_for_ratchet(plain, &link_id, dir, wrapper_flags, link_key);
        let pkt = DataPacket::new_for_link(link_id, wrapped, min_packet::CONTEXT_RATCHET);
        transport.broadcast(pkt.to_bytes()).await;
        return;
    }
    if crate::ratchet_session::handshake_stage_needs_announce(plain) {
        let marker = wrap_for_ratchet(
            &[],
            &link_id,
            dir,
            min_crypto::wrapper::flags::F_MLS_HANDSHAKE_RESOURCE_ANNOUNCE,
            link_key,
        );
        let marker_pkt = DataPacket::new_for_link(link_id, marker, min_packet::CONTEXT_RATCHET);
        transport.broadcast(marker_pkt.to_bytes()).await;
    }
    let Some(rctx) = resource_links.get_mut(&link_id) else {
        warn!(
            link_id = %hex::encode(link_id),
            "RELAY-DOES-NOT-CHECK-MTU: oversized handshake stage without Resource context on the \
                Link, drop"
        );
        return;
    };
    let wire = crate::ratchet_session::wrap_handshake_resource(plain);
    let mut adv: Option<(u8, Vec<u8>)> = None;
    for attempt in 0..3 {
        match rctx.start_send_stage(&wire, &random4(), &random4()) {
            Ok(Some(a)) => {
                adv = Some(a);
                break;
            }
            Ok(None) => break,
            Err(e) if attempt < 2 => {
                warn!(error = %e, attempt, "RELAY-DOES-NOT-CHECK-MTU: handshake start_send collision, retry")
            }
            Err(e) => warn!(error = %e, "RELAY-DOES-NOT-CHECK-MTU: handshake start_send failed"),
        }
    }
    if let Some((ctx, payload)) = adv {
        let pkt = DataPacket::new_for_link(link_id, payload, ctx);
        transport.broadcast(pkt.to_bytes()).await;
    }
}

/// `RELAY-DOES-NOT-CHECK-MTU` (R) / ANNOUNCE-A4: the common gate for the
/// single-packet (`on_ratchet_data`) and Resource-delivered (`on_resource_data`)
/// handshake receives. The `link_id` may have just received a fresh binding
/// (`dest_for_link`): if the PQ identity of this peer is not yet verified, remove
/// the just-created `PendingResponder` and fetch the bundle instead of answering
/// with RESPONSE_AND_KP. `drop_pending_responder` is the single self-gate: for
/// PendingInitiator/Established it is `false`, so the call is safe after ANY stage,
/// not only BUNDLE_REQUEST. `true` ⇒ the caller must discard the actions of the
/// parse it has just finished (the record they refer to no longer exists).
async fn announce_a4_gate<T: Transport>(
    link_id: [u8; 16],
    clock: Clock,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let Some(peer) = state.ratchet_registry.dest_for_link(&link_id) else {
        return false;
    };
    let PqReadiness::NeedsBundle(core) = pq_readiness(&peer, &state.path_table, &state.store)
    else {
        return false;
    };
    if !state.ratchet_registry.drop_pending_responder(&peer) {
        return false;
    }
    info!(
        peer = %hex::encode(peer),
        "A4: handshake from an unverified identity — its PQ bundle first"
    );
    // The peer is alive and has just written: the Link must not go stale because we
    // deferred the answer.
    state.link_registry.note_inbound(&link_id, clock.now());
    let noted = note_prekey_intent(&state.store, peer, PullIntent::ToVerify);
    initiate_bundle_pull(
        peer,
        core,
        PqBundleWant::Verify,
        noted,
        transport,
        &state.bundle_relay,
        &mut state.bundle_pulls,
        events_tx,
    )
    .await;
    true
}

/// Apply the actions returned from parsing a ratchet message (single-packet OR
/// Resource-delivered, `RELAY-DOES-NOT-CHECK-MTU` R): the common tail of
/// `on_ratchet_data` and the handshake branch of `on_resource_data`. `rhash_hex` is
/// meaningful only for a completed Resource receive (progress attribution in
/// `ingest_secure_app_body`); `None` for the single-packet path.
#[allow(clippy::too_many_arguments)]
async fn apply_ratchet_actions<T: Transport>(
    actions: Vec<RatchetAction>,
    my_dir: u8,
    link_key: &[u8; 64],
    rhash_hex: Option<String>,
    clock: Clock,
    me: &Arc<PrivateIdentity>,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let mut pending_acks: Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])> = Vec::new();
    for a in actions {
        match a {
            RatchetAction::SendOnLink {
                link_id: lid,
                wrapper_flags,
                plain,
            } => {
                send_ratchet_stage(
                    transport,
                    &mut state.resource_links,
                    lid,
                    my_dir,
                    wrapper_flags,
                    &plain,
                    link_key,
                )
                .await;
            }
            RatchetAction::Established { dest_hash, role } => {
                // MSGR-DELIVERY (SIM-FIND-8): the session with the peer was established
                // AGAIN ⇒ the saved frames were made with the previous ratchet and belong
                // to the past MLS epoch: the recipient will reject them ("Wrong Epoch").
                // We reset them so that the delivery tick re-encrypts the row with the
                // current session.
                if let Err(e) = state.store.outbox_clear_retry_frames(dest_hash) {
                    warn!(error = %e,
                        "MSGR-DELIVERY: frame reset after establish failed");
                }
                // PKT-F19: this peer's rows are sendable again: lift the backoff
                // and push them through with the nearest flush tick.
                redrive_after_session_up(&state.store, dest_hash, clock.unix_ms_i64());
                state.delivery_kick = true;
                emit(
                    events_tx,
                    NodeEvent::SecureSessionEstablished { dest_hash, role },
                );
            }
            RatchetAction::Failed { dest_hash, reason } => {
                emit(
                    events_tx,
                    NodeEvent::SecureSessionFailed { dest_hash, reason },
                );
            }
            RatchetAction::DecryptedApp {
                dest_hash: peer_dest,
                plaintext,
            } => {
                ingest_secure_app_body(
                    clock,
                    &plaintext,
                    peer_dest,
                    rhash_hex.clone(),
                    me,
                    transport,
                    events_tx,
                    &mut pending_acks,
                    state,
                )
                .await;
            }
            RatchetAction::DesyncDetected {
                dest_hash,
                peer_credential_pk,
                own_epoch,
                peer_epoch,
            } => emit_session_desync(
                events_tx,
                dest_hash,
                peer_credential_pk,
                own_epoch,
                peer_epoch,
            ),
            RatchetAction::StaleSender { dest_hash } => {
                start_over_with_stale_sender(dest_hash, me, transport, events_tx, state).await;
            }
        }
    }
    if !pending_acks.is_empty() {
        let (st, reg) = send_delivery_acks(
            pending_acks,
            clock,
            me,
            std::mem::take(&mut state.store),
            std::mem::take(&mut state.ratchet_registry),
            &state.link_registry,
            transport,
        )
        .await;
        state.store = st;
        state.ratchet_registry = reg;
    }
}

/// A-S4c2: the common seam for "bring up a direct Link under the PQXDH→MLS handshake".
/// Called from `EstablishSecureSession` (HIT) and from the MISS resume (after the path
/// resolution on `AnnounceReceived`). On an error, `start_initiator` emits
/// `SecureSessionFailed`. A mirror of the R4b-integ HIT large-attach initiator.
#[allow(clippy::too_many_arguments)]
async fn initiate_ratchet_link<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: PublicIdentity,
    me: &PrivateIdentity,
    ratchet_registry: &mut RatchetRegistry,
    transport: &T,
    pending_ratchet_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    events_tx: &Option<EventSink>,
    // `&mut` (not `&`): Store is not Sync (RefCell), so `&Store` is !Send and the
    // future would be !Send at an await inside node_loop. `&mut Store` is Send (Store: Send).
    store: &mut min_store::Store,
    allow_restore: bool,
    // `PKT-F16`: a fresh RAM table of paths, for the distance to the addressee
    // (`link_budget::hops_to`) and for its key (§16.5 D5).
    path_table: &PathTable,
    client_legs: &crate::client_channel::ClientLegs,
) {
    // §16.5 D5: past its LP the attempt waits for its upgrade in
    // `client_legs`, where the callers' «LR in flight» checks do not look. A
    // second LR here would be a second handshake to the same peer, and the
    // SIM-FIND-9 sweep below would take the first one's `PendingInitiator`
    // for an orphan.
    if client_legs.chat_in_flight(&dest_hash) {
        tracing::debug!(
            dest = %hex::encode(dest_hash),
            "LINK-PQ-DELIVERY-LEGS: chat Link already upgrading — no second LR"
        );
        return;
    }
    // §16.5 D5: the chat's Link carries nothing before its upgrade, so the
    // key of the peer's `lxmf.delivery` is checked before the LR — a refused
    // attempt sends nothing.
    let key = match pq_upgrade::responder_facts(
        &dest_hash,
        crate::link_pq::PqLeg::Delivery,
        path_table,
        store,
    ) {
        Ok(facts) => facts.into_key(),
        Err(reason) => {
            pq_upgrade::report_failure(events_tx, Some(dest_hash), None, reason);
            emit(
                events_tx,
                NodeEvent::SecureSessionFailed {
                    dest_hash,
                    reason: format!("PQ upgrade impossible: {reason:?}"),
                },
            );
            return;
        }
    };
    let hops = crate::link_budget::hops_to(&dest_hash, Some(path_table), Some(&*store));
    let lp_wait = crate::link_budget::link_proof_wait(RATCHET_LINK_TTL_BASE, hops);
    // A-S1 S3c: if a persisted MLS session with the peer exists, try a resume without
    // a BUNDLE, via restore-LR (epoch + fingerprint marker). The responder looks for
    // a match through `resolve_restore_marker`; no match ⇒ silent drop ⇒ no LP ⇒
    // the RATCHET_LINK_TTL falls back to vanilla (allow_restore=false). A locked
    // store or a broken snapshot ⇒ silently vanilla. We do NOT call start_initiator
    // in restore mode (the BUNDLE handshake is not used; on the LP the
    // `restore_established`).
    if allow_restore {
        if let Ok(Some(row)) = store.mls_state_load(&dest_hash) {
            // Session (!Send): drop it right after extracting the fingerprint, otherwise
            // holding it across transport.broadcast().await would make the future !Send.
            let fp_opt = min_ratchet::Session::from_snapshot(&row.blob)
                .ok()
                .map(|s| s.state_fingerprint());
            if let Some(fp) = fp_opt {
                let built = crate::link_initiator::build_restore_link_request(
                    dest_hash,
                    recipient_pub.to_bytes(),
                    fp,
                );
                let expected_link_id = built.pending.expected_link_id;
                let lr_wire = built.lr.to_bytes();
                transport.broadcast(lr_wire.clone()).await;
                let sent_at = tokio::time::Instant::now();
                pending_ratchet_links.insert(
                    expected_link_id,
                    PendingRatchetLink {
                        pending: built.pending,
                        peer_dest_hash: dest_hash,
                        created_at: sent_at,
                        restore: Some(crate::client_channel::RatchetResume {
                            blob: row.blob,
                            version: row.version,
                        }),
                        key,
                        lr_wire,
                        last_lr_sent: sent_at,
                        attempts: 0,
                        lp_wait,
                    },
                );
                info!(
                    dest = %hex::encode(dest_hash),
                    link_id = %hex::encode(expected_link_id),
                    epoch = fp.epoch,
                    hops = ?hops,
                    lp_wait_s = lp_wait.as_secs(),
                    "A-S1 S3c: secure session → restore-Link initiated (resume on match)"
                );
                return;
            }
        }
    }
    // Vanilla path: fresh BUNDLE handshake.
    // SIM-FIND-9: if the previous LR died by TTL (there is no pending_ratchet_links
    // entry for this dest), its pre-LP PendingInitiator in the registry is an orphan
    // (no one left to process the LP) and only blocks start_initiator until the 30 s GC.
    // We remove it.
    let lr_in_flight = pending_ratchet_links
        .values()
        .any(|p| p.peer_dest_hash == dest_hash);
    if !lr_in_flight && ratchet_registry.clear_orphaned_initiator(&dest_hash) {
        tracing::debug!(
            dest = %hex::encode(dest_hash),
            "SIM-FIND-9: orphaned PendingInitiator removed (LR died by TTL)"
        );
    }
    match ratchet_registry.start_initiator(dest_hash, me) {
        Ok(crate::ratchet_session::StartInitiator::Started) => {}
        Ok(crate::ratchet_session::StartInitiator::AlreadyInFlight) => {
            // ANNOUNCE-A5: not a refusal but "already coming up". A second LR here
            // would mean a second handshake to the same peer.
            tracing::debug!(
                dest = %hex::encode(dest_hash),
                "handshake already in flight — repeated establish skipped"
            );
            return;
        }
        Err(e) => {
            emit(
                events_tx,
                NodeEvent::SecureSessionFailed {
                    dest_hash,
                    reason: format!("start_initiator: {e}"),
                },
            );
            return;
        }
    }
    let built_lr =
        crate::link_initiator::build_direct_link_request(dest_hash, recipient_pub.to_bytes());
    let expected_link_id = built_lr.pending.expected_link_id;
    let lr_wire = built_lr.lr.to_bytes();
    transport.broadcast(lr_wire.clone()).await;
    let sent_at = tokio::time::Instant::now();
    pending_ratchet_links.insert(
        expected_link_id,
        PendingRatchetLink {
            pending: built_lr.pending,
            peer_dest_hash: dest_hash,
            created_at: sent_at,
            restore: None,
            key,
            lr_wire,
            last_lr_sent: sent_at,
            attempts: 0,
            lp_wait,
        },
    );
    info!(
        dest = %hex::encode(dest_hash),
        link_id = %hex::encode(expected_link_id),
        hops = ?hops,
        lp_wait_s = lp_wait.as_secs(),
        "A-S4c2: secure session → direct-Link initiated"
    );
}

/// ANNOUNCE-A3b: raise a classic Link for the peer's PQ-bundle fetch.
///
/// A map separate from `pending_ratchet_links`: the post-LP action is different: not a
/// handshake but a request and a wait for the reply.
///
/// The classic Link is sufficient here and creates no chicken-and-egg problem: it
/// rests on X25519 + Ed25519, and ML-DSA is not needed on this path.
/// That is exactly why the bundle can be pulled from a peer about whom ONLY the
/// core keys are known.
/// `BUNDLE-B-LAZY-PULL`: proof that the intent for this peer is already recorded in
/// the Store. Only [`note_prekey_intent`] can construct it, so a new pull site
/// physically cannot "forget" to answer the question "why are we pulling": the type
/// will not compile.
#[derive(Debug, Clone, Copy)]
struct IntentNoted(PullIntent);

/// Record the intent before a bundle pull. **Synchronous, and before any `.await`:**
/// `min_store::Store` is not `Sync`, and a reference to it living across a wait point
/// would make the whole `node_loop` !Send.
///
/// The mark is set BEFORE the idempotent exit of [`initiate_bundle_pull`]: otherwise
/// "already pulling for the signature check" would consume the intent "now I write to
/// him myself", and part B would never arrive.
#[must_use]
fn note_prekey_intent(
    store: &min_store::Store,
    dest_hash: [u8; ADDRESS_LEN],
    intent: PullIntent,
) -> IntentNoted {
    if intent == PullIntent::ToSend {
        if let Err(e) = store.prekey_wanted_mark(dest_hash, min_store::now_ms()) {
            warn!(
                dest = %hex::encode(dest_hash),
                error = %e,
                "BUNDLE-B-LAZY-PULL: intent not saved (locked store?) — part B will arrive at \
                    the next meeting"
            );
        }
    }
    IntentNoted(intent)
}

#[allow(clippy::too_many_arguments)]
async fn initiate_bundle_pull<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    peer_pub: PublicIdentity,
    want: PqBundleWant,
    intent: IntentNoted,
    transport: &T,
    relay: &crate::bundle_relay::RelayState,
    bundle_pulls: &mut HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    events_tx: &Option<EventSink>,
) {
    let IntentNoted(intent) = intent;
    // Idempotence: a second command to the same peer, while the first is in progress,
    // would raise a second Link and a second transfer of 6.9 KB.
    if bundle_pulls.values().any(|p| p.peer == dest_hash) {
        info!(
            dest = %hex::encode(dest_hash),
            "A3b: bundle pull already in progress, idempotent ignore"
        );
        return;
    }
    // TASK-170 (e): the owner said "busy" and is asked again only when it
    // said. Every direct pull starts here, the one-shot ones too; what waits
    // for the bundle meanwhile asks the storage node.
    if relay.is_owner_busy(&dest_hash, tokio::time::Instant::now()) {
        info!(
            dest = %hex::encode(dest_hash),
            "TASK-170: the owner said busy, its bundle is not pulled yet"
        );
        return;
    }
    let built = crate::link_initiator::build_direct_link_request(dest_hash, peer_pub.to_bytes());
    let link_id = built.pending.expected_link_id;
    let lr_wire = built.lr.to_bytes();
    transport.broadcast(lr_wire.clone()).await;
    let sent_at = tokio::time::Instant::now();
    bundle_pulls.insert(
        link_id,
        BundlePull {
            peer: dest_hash,
            want,
            created_at: sent_at,
            phase: BundlePullPhase::AwaitingLinkProof(Box::new(built.pending)),
            lr_wire,
            challenge: crate::pq_bundle_session::new_pull_challenge(),
            last_lr_sent: sent_at,
            last_progress: sent_at,
            part_a: None,
        },
    );
    if let Some(sink) = events_tx.as_ref() {
        sink.note_pq_bundle_pull_started();
    }
    info!(
        dest = %hex::encode(dest_hash),
        link_id = %hex::encode(link_id),
        ?want,
        ?intent,
        "A3b: PQ-bundle pull → direct-Link initiated"
    );
}

/// Whether part B of `peer` is pulled once its part A is proved: the peer
/// serves one, and we mean to write to it (a fresh intent) or the A/B lever
/// `pq_bundle_eager_prekey` is on. One rule for both places part A is proved,
/// a bundle pull and M3 of a Link upgrade.
fn prekey_wanted_after_part_a(
    peer: &[u8; ADDRESS_LEN],
    proved: &PublicIdentity,
    eager: bool,
    store: &min_store::Store,
) -> bool {
    serves_prekey(peer, proved)
        && (eager
            || store
                .prekey_wanted_is_set(*peer, min_store::now_ms(), PREKEY_WANTED_TTL_MS)
                .unwrap_or(false))
}

/// `BUNDLE-B-LAZY-PULL`: we are about to write to this peer, so its offline prekey will
/// be needed. Mark the intent and decide whether part B has to be caught up.
///
/// The synchronous half: all reads of the Store happen before the caller's first `.await`
/// (`Store` is not `Sync`). `Some` ⇒ the peer must be caught up with part B.
///
/// **Why the catch-up stands at send time and not where the envelope is actually
/// brewed.** Both sites of the offline branch (the expiry of
/// [`SECURE_SEND_ESTABLISH_TTL`] and the hand-off on silence after
/// `offline_handoff_after_attempts`) fire exactly when the addressee is ALREADY
/// unreachable: the first by definition (the session did not come up within the
/// window), the second by symptom (no ACKs). There is no one to pull from at that
/// moment, and an attempt would be theatre. Here the peer is reachable exactly as far
/// as the addressee of our message is reachable.
///
/// **The case this catch-up exists for** is the most frequent one on a phone: they
/// wrote to us first, we pulled the bundle only to check the signature
/// ([`PullIntent::ToVerify`] ⇒ part B was not requested), and now we reply ourselves.
/// The usual pull trigger stays silent in that case: the peer is already `Bound`,
/// `pq_readiness` will never return `NeedsBundle`, and without the catch-up an offline
/// envelope to such a correspondent would never be assembled at all.
fn plan_prekey_top_up(
    dest_hash: [u8; ADDRESS_LEN],
    store: &min_store::Store,
    path_table: &PathTable,
    noted: IntentNoted,
) -> Option<(PublicIdentity, IntentNoted)> {
    if store.known_dest_prekey(dest_hash).ok().flatten().is_some() {
        // The key is already there: nothing to catch up.
        return None;
    }
    // The identity is not yet verified ⇒ part B must NOT be requested: `verify` requires
    // a bound identity and would return `PeerNotBound`. It will be brought by the usual
    // pull (`begin_secure_establish` → `NeedsBundle`); the intent is already marked by
    // then, and part B will arrive on the same Link as part A.
    let bound_pub = crate::pq_bundle_session::bound_identity(&dest_hash, path_table, Some(store))?;
    Some((bound_pub, noted))
}

/// How the attempt to start a secure session ([`begin_secure_establish`]) ended.
#[derive(Debug, PartialEq, Eq)]
enum SecureEstablishStart {
    /// The identity is verified: the ratchet `LinkRequest` went out.
    RatchetLink,
    /// Only the core keys are known: a PQ-bundle request went out; the handshake follows
    /// after a successful verification (see the resume on `PqBundleBound`).
    BundlePull,
    /// Nothing is known about the peer: a `PathRequest` is needed, the caller decides.
    Unknown,
}

impl SecureEstablishStart {
    /// Whether the request "bring up the session" is still UNFULFILLED after this attempt.
    ///
    /// `BundlePull` is the second phase of the same request, not its execution: the
    /// handshake starts only after `PqBundleBound`, and the argument of the resumption
    /// there is the record in `pending_secure_establish` (an explicit command has
    /// neither a message in the RAM queue nor a row in the outbox, so there is nothing
    /// else to judge by).
    ///
    /// The rule lives in a method, not in a copy at each site, precisely because
    /// divergent copies were the problem: A5 closed the case in the command arm, while
    /// the announce resume silently dropped the outcome, and an explicit command that
    /// arrived BEFORE the peer's first card hung forever.
    /// (`BUG-ESTABLISH-LOST-ON-PULL`).
    fn keeps_request_pending(self) -> bool {
        matches!(self, SecureEstablishStart::BundlePull)
    }
}

/// ANNOUNCE-A4: the single funnel for "start a secure session with a peer".
///
/// **Gate:** the 1-1 body is encrypted only to someone whose identity is PROVEN, that is,
/// whose address is recomputed from the keys we know (S8c). While the card is thick,
/// all peers are such, and the gate passes silently. After the slim-down (A5) the card
/// stops being verifiable: anyone can publish a foreign address with their own Ed25519,
/// and the handshake's identity binding is checked against exactly that
/// (`ratchet_session::check_identity_binding`), so without this gate the first contact
/// would be steered to an impostor. That is the very hole through which Bridgefy was
/// broken; the bundle pull closes it, so here it is a precondition, not an optimisation.
///
/// The decision is taken by ADDRESS (`pq_readiness`), not by a passed-in
/// `PublicIdentity`: in some places we hold only the 64-byte long-term pub from a
/// `PendingLink`, which is core-only by construction and says nothing about whether
/// the record is verified.
#[allow(clippy::too_many_arguments)]
async fn begin_secure_establish<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    ratchet_registry: &mut RatchetRegistry,
    transport: &T,
    pending_ratchet_links: &mut HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    bundle_relay: &mut crate::bundle_relay::RelayState,
    bundle_pulls: &mut HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    events_tx: &Option<EventSink>,
    store: &mut min_store::Store,
    path_table: &PathTable,
    client_legs: &crate::client_channel::ClientLegs,
    allow_restore: bool,
) -> SecureEstablishStart {
    match pq_readiness(&dest_hash, path_table, store) {
        PqReadiness::Bound(recipient_pub) => {
            initiate_ratchet_link(
                dest_hash,
                recipient_pub,
                me,
                ratchet_registry,
                transport,
                pending_ratchet_links,
                events_tx,
                store,
                allow_restore,
                path_table,
                client_legs,
            )
            .await;
            SecureEstablishStart::RatchetLink
        }
        PqReadiness::NeedsBundle(core_pub) => {
            info!(
                dest = %hex::encode(dest_hash),
                "A4: peer identity not verified — PQ bundle first, handshake after"
            );
            // The storage node is asked about it too once the owner is past
            // (`FIRST-SEND-NEVER-ASKS-STORAGE-NODE`).
            bundle_relay.note_send_waits(dest_hash, tokio::time::Instant::now());
            // Raising a secure session is undertaken for the sake of sending ⇒ the
            // addressee's prekey will be needed once it goes offline.
            let noted = note_prekey_intent(store, dest_hash, PullIntent::ToSend);
            initiate_bundle_pull(
                dest_hash,
                core_pub,
                PqBundleWant::Verify,
                noted,
                transport,
                bundle_relay,
                bundle_pulls,
                events_tx,
            )
            .await;
            SecureEstablishStart::BundlePull
        }
        PqReadiness::Unknown => {
            bundle_relay.note_send_waits(dest_hash, tokio::time::Instant::now());
            SecureEstablishStart::Unknown
        }
    }
}

/// Whether a send to `peer` waits for a secure session: a message in the RAM
/// queue, an unacked row of the durable queue, or an explicit
/// `EstablishSecureSession` (A5), which has neither but asked for the session,
/// and the request outlives the bundle pull.
fn send_waits_for_session(state: &NodeLoopState, peer: &[u8; ADDRESS_LEN]) -> bool {
    state.pending_secure_establish.contains_key(peer)
        || state
            .pending_secure_send
            .get(peer)
            .is_some_and(|q| !q.is_empty())
        || state.store.outbox_has_unacked(*peer).unwrap_or(false)
}

/// ANNOUNCE-A4: the bundle is bound: raise the secure session for which the pull was
/// undertaken.
///
/// The waiting send counts both the RAM queue (`pending_secure_send`) and the row of the
/// long-term queue on disk (`outbox_has_unacked`): after `MSGR-DELIVERY` a message
/// survives both the peer's departure and our restart, so judging by RAM alone would miss
/// exactly the case for which the queue is durable.
///
/// **The establish window starts here.** `SECURE_SEND_ESTABLISH_TTL` measures the time
/// for the handshake, while the bundle pull is a separate preceding phase; without
/// resetting `enqueued_at` we would hand the handshake the remainder of someone else's
/// budget and on a slow link would guaranteed miss it. The reset is one-off by
/// construction: there will be no repeated pull from the same peer, since it is
/// already bound.
#[allow(clippy::too_many_arguments)]
async fn resume_send_after_bundle<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    state.bundle_relay.end_send_wait(&peer);
    let waiting = send_waits_for_session(state, &peer);
    state.pending_secure_establish.remove(&peer);
    if !waiting {
        return;
    }
    if state.ratchet_registry.is_established(&peer)
        || state
            .pending_ratchet_links
            .values()
            .any(|p| p.peer_dest_hash == peer)
    {
        return;
    }
    let now = tokio::time::Instant::now();
    if let Some(queue) = state.pending_secure_send.get_mut(&peer) {
        for item in queue.iter_mut() {
            item.enqueued_at = now;
        }
    }
    info!(
        dest = %hex::encode(peer),
        "A4: identity verified by bundle — raising a secure session for the waiting send"
    );
    begin_secure_establish(
        peer,
        me,
        &mut state.ratchet_registry,
        transport,
        &mut state.pending_ratchet_links,
        &mut state.bundle_relay,
        &mut state.bundle_pulls,
        events_tx,
        &mut state.store,
        &state.path_table,
        &state.client_legs,
        true,
    )
    .await;
}

/// FT-net4 bug-2/7 (sealed inbound spool): on DEK unlock (return to the foreground),
/// print the spool accumulated over the background period and move it into the inbox.
/// Per row: `unseal` with the identity's private key → decode → `inbox_insert`
/// (+meta) → `spool_delete` → emit `LxmfReceived`.
///
/// The insert→delete→emit order is deliberate: `inbox_insert` does NOT dedupe, so the
/// spool row is deleted BEFORE the emit. A failed emit (`try_send` + warn, which may
/// silently drop on overflow) is restored on the next inbox load, whereas a failed
/// delete after a successful insert would give a duplicate on the next drain.
/// A corrupt row (unseal/decode failure) → `spool_delete` (a poison row must not block
/// future drains). `inbox_insert` still `Err` (e.g. Locked again through a race) → the
/// row is LEFT (retry on the next unlock).
/// C1: the synchronous part of the spool drain: `store` unseal + `inbox_insert_full` +
/// `spool_delete` for each row. Heavy blocking IO ⇒ called ONLY from a `spawn_blocking`
/// (see `handle_dek_unlock`), NOT on the node_loop executor thread. Returns
/// `Vec<NodeEvent>` instead of an inline emit: the caller emits after `.await` (emit =
/// non-blocking try_send). Semantics 1:1 with the old inline drain.
fn drain_inbound_spool_sync(store: &min_store::Store, me: &PrivateIdentity) -> Vec<NodeEvent> {
    let mut events = Vec::new();
    let rows = match store.spool_list() {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "FT-net4: spool_list on drain failed — skipped");
            return events;
        }
    };
    if rows.is_empty() {
        return events;
    }
    info!(count = rows.len(), "FT-net4: drain inbound spool on unlock");
    for (id, sealed) in rows {
        let rec = match crate::spool::unseal(me, &sealed) {
            Ok(crate::spool::SpoolEntry::Lxmf(r)) => r,
            Ok(crate::spool::SpoolEntry::Group(g)) => {
                drain_group_row(store, id, &g);
                continue;
            }
            // TASK-252: a journal row is not inbound. The save that lands
            // removes it (`persist_unsaved` right after this drain), and a
            // start applies what a dead run left.
            Ok(crate::spool::SpoolEntry::GroupState(_) | crate::spool::SpoolEntry::Prejoin(_)) => {
                continue
            }
            Err(e) => {
                warn!(error = %e, spool_id = id,
                    "FT-net4: spool unseal/decode failed — deleting poison row");
                if let Err(e2) = store.spool_delete(id) {
                    warn!(error = %e2, spool_id = id, "FT-net4: spool_delete (poison) failed");
                }
                continue;
            }
        };
        let title: Option<&[u8]> = rec.title.as_deref();
        // PROD-STORE-TX: atomic insert. FT-net4 follow-up: inline attachments
        // (SpoolRecord v2) are restored by the same insert as the live receive.
        match store.inbox_insert_full(min_store::inbox::InboxInsertFull {
            from_hash: rec.source_hash,
            title,
            content: &rec.content,
            received_at_ms: rec.received_at,
            expires_at_ms: ttl_deadline(rec.received_at, rec.ttl_secs),
            reply_quote: rec.reply_quote.as_deref(),
            lxmf_timestamp_f64: Some(rec.lxmf_timestamp),
            image_bytes: rec.image.as_ref().map(|(_, b)| b.as_slice()),
            image_type: rec.image.as_ref().map(|(t, _)| t.as_str()),
            file_name: rec.file.as_ref().map(|(n, _)| n.as_bytes()),
            file_bytes: rec.file.as_ref().map(|(_, b)| b.as_slice()),
            msg_hash: rec.msg_hash.as_ref(),
        }) {
            // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: `Ok(None)` means we have already
            // stored this copy (both arrived while the app was minimised). The spool row
            // is deleted all the same and NO event is emitted: it has been dealt with,
            // and otherwise a repeat of the drain would spin on it forever.
            Ok(None) => {
                debug!(
                    spool_id = id,
                    "drain: duplicate incoming — row removed without emit"
                );
                if let Err(e) = store.spool_delete(id) {
                    warn!(error = %e, spool_id = id, "spool_delete (duplicate) failed");
                }
            }
            Ok(Some(_inbox_id)) => {
                // insert→delete→emit (idempotency, see the doc above).
                if let Err(e) = store.spool_delete(id) {
                    warn!(error = %e, spool_id = id,
                        "FT-net4: spool_delete after insert failed (duplicate possible)");
                }
                // reply_quote round trip Vec<u8> → Option<String> for the UI event
                // (persisted above via &[u8], lossless; invalid UTF-8 → None).
                let reply_quote = rec
                    .reply_quote
                    .as_deref()
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(|s| s.to_string());
                events.push(NodeEvent::LxmfReceived {
                    source_hash: rec.source_hash,
                    timestamp: rec.lxmf_timestamp,
                    title: rec.title.unwrap_or_default(),
                    content: rec.content,
                    // SEC invariant: true WITHOUT re-checking Ed25519: the HMAC of the seal
                    // guarantees that this node wrote the record, and spool_append is called
                    // ONLY from the verified branch (spool_locked_inbound inside `if verified`).
                    // If the spool ever starts accepting unverified records, this flag must
                    // become a field of SpoolRecord.
                    verified: true,
                    reply_quote,
                    // FT-net4 follow-up: inline image/file restored from SpoolRecord v2
                    // (the drain yields the same content as the live receive).
                    image: rec.image,
                    files: rec.file.map(|f| vec![f]).unwrap_or_default(),
                    resource_rhash_hex: None,
                    // via_relay was not saved in the spool (cosmetic UX-D-3).
                    via_relay: false,
                });
            }
            Err(e) => {
                warn!(error = %e, spool_id = id,
                    "FT-net4: drain inbox_insert failed — keeping row for retry");
            }
        }
    }
    events
}

/// TASK-219: write a spooled group message into the history. Its event went
/// when it came, so none goes now; a row already there (`Ok(None)`) is a
/// repeat and its spool row is used up the same. A failed insert keeps the
/// spool row for the next unlock.
fn drain_group_row(store: &min_store::Store, id: i64, g: &crate::spool::GroupSpoolRecord) {
    let inserted = store.group_inbox_insert(
        &g.group_id,
        g.author,
        &g.sender_key,
        false,
        &g.body,
        g.msg_ts_ms,
        g.recv_ts_ms,
    );
    if let Err(e) = inserted {
        warn!(error = %e, spool_id = id, "drain: group_inbox_insert failed — the row stays");
        return;
    }
    if let Err(e) = store.spool_delete(id) {
        warn!(error = %e, spool_id = id, "drain: spool_delete (group) failed");
    }
}

/// C1: SEC-9 APPLOCK unlock (`NodeCommand::DekUnlock`), moved out of `handle_command`.
/// After the DEK is restored, the spool accumulated over the background period must be
/// printed (unseal + `inbox_insert_full` + `spool_delete` for each row: heavy synchronous
/// blocking IO). A direct call on the executor thread would freeze the whole node_loop
/// (announce/watchdog/keepalive/dispatch) for hundreds of ms to seconds on a large spool,
/// and links would go STALE. The drain is taken into `spawn_blocking` with an owned Store
/// move (the OPT-2 / PROD-ASYNC-BLOCKING-IO pattern); ownership of the `Store` is returned
/// to the caller. The order "drain before the UI sees unlocked" is kept: `emit` after `.await`.
async fn handle_dek_unlock(
    dek: crate::events::Dek,
    me: Arc<PrivateIdentity>,
    mut store: min_store::Store,
    events_tx: &Option<EventSink>,
) -> min_store::Store {
    // unlock is a cheap in-memory operation (restoring the DEK), safe on the
    // executor thread. The heavy drain goes to spawn_blocking below.
    store.unlock(*dek.expose());
    info!("SEC-9: Store unlocked — at-rest operations resumed");
    let (store, events) = crate::blocking::join(tokio::task::spawn_blocking(move || {
        let evs = drain_inbound_spool_sync(&store, &me);
        (store, evs)
    }))
    .await;
    for ev in events {
        emit(events_tx, ev);
    }
    store
}

/// PQ-BODY-1 P1b: routing of the 1-1 body (`SendLxmf`, `channel_id_hex==None`) through
/// secure MLS: the default flipped (it was opportunistic X25519-only). The intercept in
/// `node_loop` happens before `handle_command` (owned Store/RatchetRegistry for the
/// spawn_blocking encrypt). The logic:
/// 1. Persist to the outbox with an EMPTY payload + promote `in_flight`: a fail-closed
///    anchor. Startup replay `mark_dead`s such a row and does NOT send it
///    opportunistically (the 1-1 body NEVER degrades to classical). The derived fields
///    (title/ttl/reply/attach) go into columns, for the UI history.
/// 2. Established already now → secure send immediately (`handle_send_secure`).
/// 3. Otherwise → enqueue into `pending_secure_send` + auto-establish on the FIRST item
///    for the dest (HIT `initiate_ratchet_link` / MISS PathRequest + `pending_secure_establish`);
///    the flush happens in `secure_flush_tick` on Established.
///
/// There is NO opportunistic fallback for the 1-1 body (fail-closed, PQ-BODY-1 red line).
/// Channels/groups do not get in here (intercepted only for `channel_id_hex==None`).
#[allow(clippy::too_many_arguments)]
async fn handle_send_lxmf_secure_routed<T: Transport>(
    clock: Clock,
    req: SendRequest,
    me: &PrivateIdentity,
    // `store`/`registry` stay owned parameters (not fields of `state`): spawn_blocking
    // inside needs an owned value (Store is not Sync), and the caller always takes them
    // via `mem::take(&mut state.X)` before the call: the same OPT-2-followup idiom as
    // before, except the source is now a struct field.
    mut store: min_store::Store,
    mut registry: RatchetRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    delivery: DeliveryPolicy,
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry) {
    // `link_registry`/`resource_links` are not read here: the only chain that needed
    // them (`handle_send_secure`) now takes `state` as a whole and fetches them itself.
    let pending_secure_send = &mut state.pending_secure_send;
    let pending_ratchet_links = &mut state.pending_ratchet_links;
    let bundle_pulls = &mut state.bundle_pulls;
    let pending_secure_establish = &mut state.pending_secure_establish;
    let path_table = &state.path_table;
    let client_legs = &state.client_legs;
    let SendRequest {
        send_id,
        recipient_hash,
        title,
        content,
        ttl_secs,
        reply_quote,
        image,
        files,
    } = req;
    // `QUEUE-REBUILD-DROPS-FILES-BEYOND-THE-FIRST`: the refusal comes BEFORE the queue
    // row, otherwise the row would be laid down with a silently truncated list, and
    // nobody would learn of the truncation (`SECURE_MULTI_FILE_UNSUPPORTED`).
    if files.len() > 1 {
        warn!(
            files = files.len(),
            send_id = %send_id,
            "QUEUE-REBUILD: attachment list longer than one — the queue will not survive it"
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: SECURE_MULTI_FILE_UNSUPPORTED.into(),
                },
            },
        );
        return (store, registry);
    }
    let now_ms = clock.unix_ms_i64();
    // MSGR-DELIVERY: the wire timestamp is fixed ONCE per message and survives all
    // attempts; see `PendingSecureSend::wire_ts`.
    let wire_ts = clock.unix_secs_f64();
    // 0. Early fail-closed size gate for attachments. `PKT-F12-mtu-policy` moved the
    //    THRESHOLD, but not the meaning: exceeding the single packet now selects a
    //    Resource, and the refusal must sit where even a Resource would fail. The early
    //    refusal itself remains valuable: it does not raise a Link/ratchet for nothing
    //    and does not leave an outbox row behind. The text is always below the ceiling ⇒
    //    gate only when an attachment is present (do not build the wire twice on the
    //    common text path). `handle_send_secure` keeps the same gate as a backstop on the
    //    flush path, and the refusal wording there is THE SAME: a divergence of text
    //    would read as two different causes.
    if image.is_some() || !files.is_empty() {
        let ts = clock.unix_secs_f64();
        let probe = min_lxmf::build_with_attachments(
            me,
            recipient_hash,
            ts,
            &content,
            ttl_secs,
            reply_quote.as_deref(),
            image.as_ref().map(|(t, b)| (t.as_str(), b.as_slice())),
            &files,
        );
        if probe.len() > min_resource::consts::MAX_EFFICIENT_SIZE {
            warn!(
                len = probe.len(),
                "PKT-F12-mtu-policy: 1-1 attachment larger than Resource MAX_EFFICIENT_SIZE"
            );
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed {
                        reason: SECURE_BODY_OVER_RESOURCE_CAP.into(),
                    },
                },
            );
            return (store, registry);
        }
    }
    // 1. Persist + promote in_flight with an ACK deadline (MSGR-DELIVERY).
    let f0 = files.first();
    let outbox_id = match store.outbox_insert_full(min_store::outbox::OutboxInsertFull {
        send_id: &send_id,
        dest_hash: recipient_hash,
        payload: &[],
        payload_kind: min_store::outbox::PayloadKind::Empty,
        title: if title.is_empty() {
            None
        } else {
            Some(&title[..])
        },
        content: &content,
        now_ms,
        expires_at_ms: ttl_deadline(now_ms, ttl_secs),
        reply_quote: reply_quote.as_deref().map(|q| q.as_bytes()),
        // MSGR-DELIVERY: this used to be `None`, which meant the secure rows were not
        // matched by the read-marks cursor (`outbox_mark_read_to` skips rows without a
        // timestamp). Now it is the same ts that goes out on the wire.
        lxmf_timestamp_f64: Some(wire_ts),
        image_bytes: image.as_ref().map(|(_, b)| b.as_slice()),
        image_type: image.as_ref().map(|(t, _)| t.as_str()),
        file_name: f0.map(|(n, _)| n.as_bytes()),
        file_bytes: f0.map(|(_, b)| b.as_slice()),
    }) {
        Ok(id) => id,
        Err(e) => {
            warn!(error = %e, send_id = %send_id, "P1b: secure outbox_insert failed");
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed {
                        reason: format!("store: {e}"),
                    },
                },
            );
            return (store, registry);
        }
    };
    // MSGR-DELIVERY: in_flight with an ACK deadline. The `payload` stays empty (the
    // opportunistic replay will not send such a row: the fail-closed anchor of P1b
    // stays intact), but the bytes for a REPEAT are put into `retry_frame` by
    // `handle_send_secure` right after a successful encrypt. On expiry of the deadline
    // the row is picked up by the delivery tick (`outbox_due_unacked`).
    if let Err(e) =
        store.outbox_promote_to_in_flight_until(outbox_id, delivery.ack_deadline_at(now_ms))
    {
        warn!(error = %e, outbox_id, "P1b: promote_to_in_flight failed");
    }

    // 1b. `BUNDLE-B-LAZY-PULL`: sending is precisely the deliberate action after which
    //     the addressee's offline prekey becomes needed. We mark the intent and (if the
    //     identity is already verified but there is no key) catch up part B while the
    //     addressee is reachable. It stands BEFORE the branch on established/queued: in
    //     the first branch `begin_secure_establish` is not called at all, and a peer to
    //     whom we are replying to its own message would be left without a prekey forever.
    let noted = note_prekey_intent(&store, recipient_hash, PullIntent::ToSend);

    // 2. Established already now → secure send immediately (the same path as P1a
    //    opt-in SendLxmfSecure).
    if registry.is_established(&recipient_hash) {
        // `BUNDLE-B-LAZY-PULL`: the part-B catch-up lives IN THIS branch. Here the session
        // is already up ⇒ (a) the peer is proven to be online, (b) a separate Link for
        // part B competes with nothing. In the branch below the handshake is only
        // starting, and a second pull would share the air with it, while the case the
        // catch-up is for is exactly this one: they wrote to us first, we pulled the
        // bundle only for the signature (`ToVerify`), and now we are replying.
        // For an unverified peer the pull and part B are provided by
        // `begin_secure_establish` along the common path.
        if let Some((bound_pub, noted)) =
            plan_prekey_top_up(recipient_hash, &store, path_table, noted)
        {
            initiate_bundle_pull(
                recipient_hash,
                bound_pub,
                PqBundleWant::Prekey,
                noted,
                transport,
                &state.bundle_relay,
                bundle_pulls,
                events_tx,
            )
            .await;
        }
        return handle_send_secure(
            clock,
            SendRequest {
                send_id,
                recipient_hash,
                title,
                content,
                ttl_secs,
                reply_quote,
                image,
                files,
            },
            me,
            store,
            registry,
            transport,
            events_tx,
            Some(outbox_id),
            Some(wire_ts),
            delivery,
            state,
        )
        .await;
    }

    // 3. Not Established → enqueue + (first item for the dest) auto-establish.
    //
    // PKT-F9: the "this row belongs to the secure queue" mark (`msg_hash`) is set HERE,
    // not at the first successful encryption. By this mark the announce of a returning
    // addressee decides whether to raise a session for the waiting send
    // (`outbox_has_unacked`), and a message to a peer who has never been on the network
    // does not reach encryption before then: `handle_send_secure` is called only after
    // Established. Such a row used to stay without the mark forever: the RAM record was
    // dropped by `SECURE_SEND_ESTABLISH_TTL`, the row honestly lay in the queue, but the
    // addressee's return no longer revived it, and it silently lived out the queue TTL.
    // The cost of the mark is one deterministic signature; the hash will match the one
    // computed at send time, because the wire there is built by the same builder with
    // the same `wire_ts`.
    {
        let queued_wire = min_lxmf::build_with_attachments(
            me,
            recipient_hash,
            wire_ts,
            &content,
            ttl_secs,
            reply_quote.as_deref(),
            image.as_ref().map(|(t, b)| (t.as_str(), b.as_slice())),
            &files,
        );
        let msg_hash = min_identity::truncated_hash(&queued_wire);
        if let Err(e) = store.outbox_set_msg_hash(outbox_id, &msg_hash) {
            warn!(error = %e, outbox_id, "PKT-F9: msg_hash not recorded when queued");
        }
    }
    let evicted = enforce_secure_send_caps(pending_secure_send, recipient_hash);
    if evicted > 0 {
        if let Some(sink) = events_tx {
            sink.note_pending_secure_send_evicted(evicted);
        }
    }
    let queue = pending_secure_send.entry(recipient_hash).or_default();
    let first = queue.is_empty();
    queue.push(PendingSecureSend {
        send_id: send_id.clone(),
        outbox_id,
        title,
        content,
        ttl_secs,
        reply_quote,
        image,
        files,
        enqueued_at: tokio::time::Instant::now(),
        wire_ts,
    });
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Queued,
        },
    );

    // Auto-establish only if the handshake is not already in flight (idempotent guard:
    // repeated sends before Established do NOT spawn duplicate LinkRequests).
    let establish_in_flight = pending_secure_establish.contains_key(&recipient_hash)
        || pending_ratchet_links
            .values()
            .any(|p| p.peer_dest_hash == recipient_hash);
    if first && !establish_in_flight {
        // ANNOUNCE-A4: the funnel decides for itself whether to raise the handshake or
        // first pull the PQ bundle. In both cases the message is already in the queue,
        // and it will go out when the session appears (`secure_flush_tick`).
        let started = begin_secure_establish(
            recipient_hash,
            me,
            &mut registry,
            transport,
            pending_ratchet_links,
            &mut state.bundle_relay,
            bundle_pulls,
            events_tx,
            &mut store,
            path_table,
            client_legs,
            true,
        )
        .await;
        if started == SecureEstablishStart::Unknown {
            broadcast_path_request(recipient_hash, transport).await;
            pending_secure_establish.insert(recipient_hash, tokio::time::Instant::now());
            info!(
                dest = %hex::encode(recipient_hash),
                "P1b: secure 1-1 send, path MISS — PathRequest broadcast, waiting for resolve"
            );
        }
    }
    (store, registry)
}

/// MSGR-DELIVERY: everything needed to resend a saved frame. Assembled synchronously
/// (references to `Store`/`RatchetRegistry` are not `Sync`, and they cannot be held
/// across `.await`), then sent into the broadcast.
struct QueuedResend {
    frame: Vec<u8>,
    flags: u8,
    link_id: [u8; 16],
    link_key: Zeroizing<[u8; 64]>,
    my_dir: u8,
}

/// MSGR-DELIVERY (SIM-FIND-8): how many queue rows we process in one tick. A limit
/// against a long blocking batch at start after a long offline period (each row is an
/// MLS encrypt or a broadcast); the unprocessed ones wait for the next tick, their
/// deadline is already in the past, and the order is kept by
/// `next_attempt_at_ms, id`.
const DELIVERY_TICK_BATCH: usize = 32;

/// MSGR-DELIVERY (SIM-FIND-8): the reliable 1-1 delivery tick.
///
/// It takes the `in_flight` rows that have not received an ACK by their deadline and
/// decides the fate of each:
/// 1. the queue TTL has expired → `dead` + an honest `Failed` (in the UI "not delivered");
/// 2. there is no session with the peer (he is offline) → defer with backoff and name
///    the peer in the returned list: the caller raises the session (`PKT-F19`);
/// 3. there is a session and a saved frame → resend the frame and defer the deadline.
///
/// The saved MLS ciphertext itself is resent, not a fresh encryption: the body lies in
/// a sealed column and is unavailable with the DEK locked, while "Resend in the
/// background" must work with the app minimised. The Link wrapper is rebuilt on the
/// CURRENT Link, since the old one died together with the peer's departure.
///
/// `PKT-F19`: the third element of the result is the peers that have a row past its
/// deadline and NO session. Before this the tick could only resend over an existing
/// session or defer, and there was no one to raise a session again: the only trigger
/// for a repeated establish was the addressee's incoming announce, and that silently
/// vanished if it ran into a dead `Pending*` not yet collected by the gc tick (the
/// window between the expiry of `RATCHET_PENDING_TTL` and the nearest
/// `PATH_RETRY_TICK_MS` tick). The next chance then had to be awaited for a whole
/// `self_announce_interval_secs` (240 s by default), or it never came.
#[allow(clippy::too_many_arguments)]
async fn delivery_tick<T: Transport>(
    clock: Clock,
    delivery: DeliveryPolicy,
    background_resend: bool,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    mut store: min_store::Store,
    mut registry: RatchetRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    propagation_cfg: &crate::config::PropagationConfig,
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry, Vec<[u8; ADDRESS_LEN]>) {
    let mut needs_establish: Vec<[u8; ADDRESS_LEN]> = Vec::new();
    let now_ms = clock.unix_ms_i64();
    let due = match store.outbox_due_unacked(now_ms, DELIVERY_TICK_BATCH) {
        Ok(rows) => rows,
        Err(e) => {
            warn!(error = %e, "MSGR-DELIVERY: fetch of unconfirmed rows failed");
            return (store, registry, needs_establish);
        }
    };
    if due.is_empty() {
        return (store, registry, needs_establish);
    }
    // The app is minimised (DEK locked) and the user has switched off background
    // resend: the tick stays completely silent. The TTL expiry waits too: marking
    // "not delivered" without making a last attempt would be a lie in favour of pessimism.
    if store.is_locked() && !background_resend {
        return (store, registry, needs_establish);
    }
    for row in due {
        // The `state` borrows are not lifted into local variables at all here: the offline
        // leg (`LINK-PQ-ALL-LEGS`) takes `&mut state` as a whole, and a borrow taken above
        // and used below along the same path would, under NLL, count as live across this
        // call. Each field is read where it is needed.
        if delivery.queue_expired(row.created_at_ms, now_ms) {
            if let Err(e) = store.outbox_mark_dead(row.id, DELIVERY_EXPIRED_REASON) {
                warn!(error = %e, outbox_id = row.id, "MSGR-DELIVERY: mark_dead failed");
                continue;
            }
            info!(
                outbox_id = row.id,
                peer = %hex::encode(row.dest_hash),
                attempts = row.attempts,
                "MSGR-DELIVERY: queue term expired — not delivered",
            );
            if let Some(send_id) = row.send_id.clone() {
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: DELIVERY_EXPIRED_REASON.into(),
                        },
                    },
                );
            }
            continue;
        }

        // TASK-170 §7.1: a post's row is sent and resent by the pair funnel
        // and the proof registry; this tick only ages it. A session retry or
        // the offline leg would send it as a 1-1 body and lose its channel
        // (TASK-188), and a session to B is not what the post waits for.
        if row.payload_kind == min_store::outbox::PayloadKind::SignedLxmf {
            let next_at = now_ms.saturating_add(delivery_backoff_ms(row.attempts));
            if let Err(e) = store.outbox_reschedule_unacked(row.id, next_at) {
                warn!(error = %e, outbox_id = row.id, "TASK-170: post reschedule failed");
            }
            continue;
        }

        // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: no ACK came within the allotted number
        // of repeats ⇒ we also hand the message to the offline leg.
        //
        // This branch stands BEFORE the repeat via the session on purpose: for a peer with
        // whom a session already existed, the direct path looks working for as long as you
        // like: `is_established` holds until the Link's teardown, which comes only after
        // `STALE_TIME + STALE_GRACE` = 725 s of silence. The only clue that "he is not
        // there" is silence, and there can be no other trigger here.
        //
        // Further along the loop the message goes out by a direct repeat all the same: two
        // paths do not exclude each other, they back each other up. That is exactly why
        // the dedup on the recipient's side (`inbox_insert_full` by `msg_hash`) is not an
        // ornament to this change, but its precondition.
        //
        // `is_locked` in the condition is not caution but necessity: the body lies in a
        // sealed column, and there is nothing to seal the envelope with while the DEK is
        // locked. Without this check every tick would make a doomed `outbox_get` and
        // write a warning. The message is not lost meanwhile: it goes out by a direct
        // repeat of the saved frame, and the column gets it after unlock.
        // `PKT-F20`: "a transfer is already going" is TWO states, not one.
        // `pending_uploads` covers only the wait for a `LinkProof` (the Link has not come
        // up yet). As soon as the Link is up and the Resource has set off, the row stays
        // `in_flight`, but the old gate no longer sees it, and the repeat below starts a
        // SECOND transfer of the same body on top of the first, without cancelling it.
        //
        // Measurement (`long_body`, 128 KB, single send, 5 seeds): with a transfer of
        // ~87 s and a queue tick of 10 s, the counter of started Resources showed
        // **9 starts per message** for one repeat of the announcement, i.e. the body
        // went out again nine times.
        // `PKT-F21`: the predicate is "a transfer exists", not "it is moving". The second
        // wording was a compensation for a defect in the direct-repeat branch below (a
        // 200 KB frame went out as one Link packet and tore the connection), and it cost
        // an extra full copy of the body for EVERY message: the window between ADV and
        // the first REQ is always non-zero, and a tick that fell into it started a
        // second transfer.
        let resource_in_flight = state
            .resource_links
            .values()
            .any(|rctx| rctx.has_outgoing_for_outbox(row.id));
        // `PROP-UPLOAD-REPEATS-STORED-ENVELOPE`: the upload has THREE states, and the gate
        // knew two. The third begins where the Resource ends: on the proof the binding
        // goes out of `resource_links` (`resource_session.rs:365,764`), while the node's
        // application verdict arrives in a separate packet, arbitrarily later. In this
        // window the row is still `in_flight` (only the verdict moves it to
        // `stored_on_node`), is already overdue, and is covered by nothing: the next
        // tick re-sent the same envelope again.
        //
        // `tracked_uploads` has no lifetime of its own, but there is no leak either:
        // `forget_link_satellites` removes the record when the Link dies, so "the verdict
        // will never come" automatically opens the gate again.
        let awaiting_upload_verdict = state
            .tracked_uploads
            .values()
            .any(|u| u.outbox_id == row.id);
        // `LINK-PQ-ALL-LEGS`: the first of the three states has moved from `pending_links`
        // into `client_legs` together with the wait itself: the upload now waits for an
        // upgrade, not a `LinkProof`. The question of the gate is the same.
        let upload_in_flight =
            resource_in_flight || state.client_legs.is_uploading(row.id) || awaiting_upload_verdict;
        if row.attempts >= delivery.offline_handoff_after_attempts
            && !upload_in_flight
            && !store.is_locked()
        {
            // Read everything before `.await` (Store is not `Sync`); both functions return
            // owned data.
            let target = offline_target(
                row.dest_hash,
                &state.path_table,
                &store,
                propagation_cfg,
                events_tx,
            );
            if let Err(why) = &target {
                // `BUNDLE-B-LAZY-PULL`: the same discriminator as on the establish timeout.
                // `debug!`, not `info!`: we land here on EVERY delivery tick while the row is
                // alive.
                tracing::debug!(
                    outbox_id = row.id,
                    peer = %hex::encode(row.dest_hash),
                    reason = why.as_str(),
                    "hand-off to the propagation node not assembled — row stays queued",
                );
                // `PREKEY-NO-USER-SURFACE`: the same, outwards. Until this line the state
                // "the letter is waiting for the addressee" lived only in `debug!` and in the
                // counter, and the last event remained `Queued`, issued when it was enqueued.
                //
                // Emitted on EVERY refusal, not once: events are transient, and the chat
                // history is rebuilt by the UI from the DB, where a waiting row is
                // indistinguishable from a sending one (both `in_flight`). A repeat is what
                // repairs the bubble after an app restart, and its cost is small: a refusal
                // happens once per attempt of the offline leg (measured: 3 in 45 s), not
                // once per tick.
                if let Some(send_id) = row.send_id.clone() {
                    emit(
                        events_tx,
                        NodeEvent::SendReceipt {
                            send_id,
                            status: SendStatus::WaitingForPeer,
                        },
                    );
                }
                // `OFFLINE-WAIT-NOT-DURABLE`: and the same, into the DB.
                //
                // The repeat of the event above repairs the bubble while the process is alive;
                // a restart does not survive it, because there is nothing to survive: the UI
                // rebuilds history from rows, and there a waiting row is indistinguishable from
                // a sending one (both `in_flight`). Between the restart and the next attempt
                // there is the remainder of the backoff, up to 3600 s for a row that has been
                // lying there, and all that time the bubble shows "sending".
                //
                // The mark is idempotent: we land here on EVERY refusal, and "waiting since"
                // must remain the moment of the FIRST one.
                if let Err(e) = store.outbox_mark_waiting_peer(row.id, clock.unix_ms_i64()) {
                    warn!(outbox_id = row.id, error = %e,
                        "OFFLINE-WAIT: wait mark not written — the bubble will lie after restart");
                }
            } else {
                // The reverse transition is the only one that must clear the mark in place:
                // the hand-off now assembles, the row stays non-terminal, and a left-over mark
                // would go on saying "waiting for the addressee" about a letter that has
                // already gone. The other exits are terminal: the read by the pair
                // (status + mark) screens them out.
                if let Err(e) = store.outbox_clear_waiting_peer(row.id) {
                    warn!(outbox_id = row.id, error = %e,
                        "OFFLINE-WAIT: wait mark not cleared — the bubble will stay stuck waiting");
                }
            }
            let handoff = target.ok().zip(load_queued_message(&store, row.id));
            if let Some((target, msg)) = handoff {
                let pushed = try_pq_offline_propagation(
                    msg.offline_body(),
                    row.dest_hash,
                    target.node_hash,
                    &target.recipient_prekey,
                    clock,
                    me,
                    my_lxmf_dest,
                    &mut store,
                    transport,
                    events_tx,
                    state,
                    propagation_cfg,
                    target.node_stamp_cost,
                )
                .await;
                if pushed {
                    info!(
                        outbox_id = row.id,
                        peer = %hex::encode(row.dest_hash),
                        attempts = row.attempts,
                        "PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: silence ⇒ envelope to the \
                            propagation node",
                    );
                }
            }
        }

        // A repeat RE-ENCRYPTS rather than resending the saved frame, when the key is
        // available. The reason is not convenience: a saved ciphertext occupies a fixed
        // ratchet generation, and while the message sits in the queue, new messages go to
        // the same addressee and the receiver advances its state forward. The old
        // generation falls outside the tolerable out-of-sync window
        // (`out_of_order_tolerance`) and is rejected: in measurements, 282 frame resends
        // gave ~6 deliveries. A fresh encryption always lands at the head of the ratchet.
        // The frame remains the fallback path for a locked key: there is nothing to
        // re-encrypt with there.
        //
        // `PKT-F20`: but not on top of a transfer already going. Re-encrypting makes sense
        // when the previous attempt has ended; while a Resource is pulling parts, a second
        // copy does not speed up delivery, it shares the same air with the first, and both
        // slow down. The row is NOT touched here: it stays `in_flight`, and as soon as the
        // transfer completes or fails, this same tick will process it in the usual order.
        let can_reencrypt =
            !store.is_locked() && registry.is_established(&row.dest_hash) && !resource_in_flight;
        if can_reencrypt {
            let (st, reg) = reencrypt_and_send_queued(
                clock, delivery, row.id, me, store, registry, transport, events_tx, state,
            )
            .await;
            store = st;
            registry = reg;
            // Here stood a `continue`, and it carried the row PAST the reschedule at the
            // bottom (`f1e1932`, SIM-FIND-8). The consequence is not cosmetic: the only place
            // that moves `next_attempt_at_ms` and `attempts` of an `in_flight` row is
            // `outbox_reschedule_unacked`, so a row on the re-encryption path stayed
            // "overdue" forever: EVERY delivery tick (10 s) took it and each time spun the
            // ratchet on a send into nowhere, while `attempts` did not grow at all. The
            // backoff "30 s → 1 h" described in the same comment never applied to this
            // path, not even once. The intent was written in the code ("We defer in any
            // case: both after resending and when there is nothing to resend with"), and
            // the `continue` contradicted it.
        } else {
            // All reads of state happen before `.await`: `&Store`/`&RatchetRegistry` are not
            // `Sync`, and holding a reference across an await would make the future of the
            // node loop !`Send` (it goes into `tokio::spawn`).
            let resend: Option<QueuedResend> = if row.has_retry_frame {
                registry
                    .established_link_id(&row.dest_hash)
                    .and_then(|link_id| {
                        let (frame, flags) = store.outbox_retry_frame(row.id).ok().flatten()?;
                        let key = state.link_registry.derived_key(&link_id)?;
                        let dir = state.link_registry.get(&link_id).map(|s| s.role.tx_dir())?;
                        Some(QueuedResend {
                            frame,
                            flags,
                            link_id,
                            link_key: key,
                            my_dir: dir,
                        })
                    })
            } else {
                None
            };
            // `PKT-F21`: a repeat must choose its transport by the same rules as the first
            // send. The saved frame is the MLS ciphertext of the WHOLE body, and for a long
            // body the first attempt has already sent it into a Resource
            // (`PKT-F12-mtu-policy`). Here this fork did not exist, so before the fix the
            // repeat sent the same hundreds of kilobytes as ONE Link packet.
            //
            // The measurement that revealed this (`attachment_e2e`, 200 KB, the `PKT-F20` gate
            // in its "transfer exists" variant): a 200 358 B frame against a budget of 475
            // went into `broadcast`, and after 4 ms BOTH loopback TCP connections broke,
            // together with the in-flight Resource transfer that this very gate was
            // protecting. From outside this looked like "the first transfer stalled at
            // zero" (filed as `PKT-F21`), but in fact the repeat from this branch was
            // killing it.
            //
            // The refusal here loses nothing: the row stays in the queue, and
            // `reencrypt_and_send_queued` takes it as soon as the Resource leg frees up (or
            // the DEK is unlocked). Having nothing to resend is not the same as "not
            // delivered": the verdict is still passed by the TTL.
            if let Some(r) = resend {
                match crate::sender::build_ratchet_datapacket_checked(
                    &r.frame,
                    &r.link_id,
                    r.my_dir,
                    r.flags,
                    &r.link_key,
                ) {
                    Ok(wire) => {
                        transport.broadcast(wire).await;
                        debug!(
                            outbox_id = row.id,
                            peer = %hex::encode(row.dest_hash),
                            attempts = row.attempts,
                            "MSGR-DELIVERY: send retry",
                        );
                    }
                    Err(e) => debug!(
                        error = %e,
                        outbox_id = row.id,
                        peer = %hex::encode(row.dest_hash),
                        "PKT-F21: saved frame belongs to the Resource path — single-packet retry \
                            cancelled",
                    ),
                }
            } else if !registry.is_established(&row.dest_hash)
                && !needs_establish.contains(&row.dest_hash)
            {
                // PKT-F19: the row has reached its deadline and there is no session: this is
                // itself the request for a new establish. The row's backoff (`attempts`)
                // already limits the frequency, so "the peer offline for a week" does not
                // produce an LR storm: 30 s → 60 s → 120 s … up to an hour.
                needs_establish.push(row.dest_hash);
            }
        }
        // Defer in any case: both after resending (we wait for an ACK) and when there is
        // nothing to resend with (the peer is offline, or the frame was reset by a re-key).
        // The backoff grows by `attempts`, so "the peer offline for a week" does not turn
        // into continuous radio noise.
        let next_at = now_ms.saturating_add(delivery_backoff_ms(row.attempts));
        if let Err(e) = store.outbox_reschedule_unacked(row.id, next_at) {
            warn!(error = %e, outbox_id = row.id, "MSGR-DELIVERY: reschedule failed");
        }
    }
    (store, registry, needs_establish)
}

/// MSGR-DELIVERY (SIM-FIND-8): rebuild the message from the queue row afresh and send
/// it over the current session.
///
/// Needed where the saved ciphertext cannot be resent: the message was queued before a
/// session appeared, or the frame was reset by a re-key. It requires an unlocked device
/// DEK: the body lies in sealed columns.
///
/// The wire is assembled with the ORIGINAL `lxmf_timestamp_f64`, so the repeated
/// assembly is byte-identical to the first (Ed25519 is deterministic): the `msg_hash`
/// will match the old one, and an ACK for either attempt will close the row.
///
/// `QUEUE-REBUILD-DROPS-FILES-BEYOND-THE-FIRST`: the promise above has a second
/// premise, and before this it was false: the queue carries ONE pair of columns per
/// file, but the attachment list was accepted at any length, so rebuilding a message
/// with 2 or more files gave a different wire and a different `msg_hash`. The premise
/// is kept by a gate at the entry (`SECURE_MULTI_FILE_UNSUPPORTED`), not by this function:
/// the hash divergence was measured in
/// `crates/min-node/tests/queue_rebuild_wire_depends_on_all_files.rs`.
#[allow(clippy::too_many_arguments)]
async fn reencrypt_and_send_queued<T: Transport>(
    clock: Clock,
    delivery: DeliveryPolicy,
    outbox_id: i64,
    me: &PrivateIdentity,
    store: min_store::Store,
    registry: RatchetRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry) {
    let Some(msg) = load_queued_message(&store, outbox_id) else {
        return (store, registry);
    };
    handle_send_secure(
        clock,
        SendRequest {
            send_id: msg.send_id,
            recipient_hash: msg.dest_hash,
            title: msg.title,
            content: msg.content,
            ttl_secs: msg.ttl_secs,
            reply_quote: msg.reply_quote,
            image: msg.image,
            files: msg.files,
        },
        me,
        store,
        registry,
        transport,
        events_tx,
        Some(outbox_id),
        Some(msg.wire_ts),
        delivery,
        state,
    )
    .await
}

/// MSGR-DELIVERY: the message restored from a row of the long-term queue, exactly the
/// fields from which the signed LXMF wire is assembled.
///
/// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: the restoration lives in ONE place, because
/// its readers became two: the repeat over a live session ([`reencrypt_and_send_queued`])
/// and the hand-off to the offline leg ([`try_pq_offline_propagation`] in the propagation
/// pass). Two inline copies would silently diverge, and they would diverge precisely in
/// the details (ttl by the inverse operation from `expires_at`, `title` empty by default,
/// the file joined from two columns), and the cost of divergence here is not cosmetic:
/// a different set of fields gives a different wire, a different `msg_hash`, and the ACK
/// stops finding the row.
struct QueuedMessage {
    send_id: String,
    outbox_id: i64,
    dest_hash: [u8; ADDRESS_LEN],
    /// The wire timestamp fixed for the message: the reassembly must be
    /// byte-identical to the first attempt.
    wire_ts: f64,
    title: Vec<u8>,
    content: Vec<u8>,
    ttl_secs: Option<u32>,
    reply_quote: Option<String>,
    image: Option<(String, Vec<u8>)>,
    files: Vec<(String, Vec<u8>)>,
}

/// Read a row of the queue and restore the message from it. `None`: the row is absent,
/// the body is unavailable (locked DEK), or it has no original wire timestamp (legacy,
/// before v20): without it the reassembly would give a different hash and the ACK would
/// no longer find the row, so such rows live out their TTL instead of being sent at random.
fn load_queued_message(store: &min_store::Store, outbox_id: i64) -> Option<QueuedMessage> {
    let row = match store.outbox_get(outbox_id) {
        Ok(Some(r)) => r,
        Ok(None) => return None,
        Err(e) => {
            warn!(error = %e, outbox_id, "MSGR-DELIVERY: queue row unreadable");
            return None;
        }
    };
    let Some(wire_ts) = row.lxmf_timestamp_f64 else {
        debug!(
            outbox_id,
            "MSGR-DELIVERY: row without wire timestamp — skipped"
        );
        return None;
    };
    let content = row.content.clone()?;
    let files = match (row.file_name.clone(), row.file_bytes.clone()) {
        (Some(n), Some(b)) => vec![(String::from_utf8_lossy(&n).into_owned(), b)],
        _ => Vec::new(),
    };
    let image = match (row.image_type.clone(), row.image_bytes.clone()) {
        (Some(t), Some(b)) => Some((t, b)),
        _ => None,
    };
    // ttl is restored from expires_at (the inverse operation of `ttl_deadline`).
    let ttl_secs = row
        .expires_at_ms
        .map(|exp| ((exp - row.created_at_ms).max(0) / 1000) as u32)
        .filter(|t| *t > 0);
    Some(QueuedMessage {
        send_id: row.send_id.clone().unwrap_or_else(generate_replay_send_id),
        outbox_id,
        dest_hash: row.dest_hash,
        wire_ts,
        title: row.title.clone().unwrap_or_default(),
        content,
        ttl_secs,
        reply_quote: row
            .reply_quote
            .as_deref()
            .map(|q| String::from_utf8_lossy(q).into_owned()),
        image,
        files,
    })
}

/// MSGR-DELIVERY: the reason goes into `last_error` and into the `Failed` event on TTL expiry.
/// A user-facing wording, not a technical one: the row travels to the UI.
const DELIVERY_EXPIRED_REASON: &str = "not delivered: wait period expired";

/// MSGR-DELIVERY: the pause until the next attempt. Reuses the existing curve of
/// `min_store::retry::next_backoff` (30 s → 1 h + jitter). There is one difference from its
/// contract: exhausting `MAX_ATTEMPTS` does NOT mean giving up. We give up only by the queue's
/// TTL (otherwise the queue would silently die after ~5 hours instead of the chosen 7 days),
/// so beyond that we simply keep going at the ceiling interval.
fn delivery_backoff_ms(attempts: u32) -> i64 {
    min_store::retry::next_backoff(attempts)
        .unwrap_or(min_store::retry::MAX)
        .as_millis() as i64
}

/// PKT-F9: one transfer attempt did not succeed (no LinkProof came, the Link dropped, the
/// Resource did not assemble). For a one-off send this is an honest end: `dead` + `Failed`
/// in the UI. For a row of the long-term 1-1 queue it is NOT: it has `queue_ttl_secs` ahead
/// of it and the repeats of the delivery tick, and the former unconditional `mark_dead`
/// cancelled them. That is exactly why a configured propagation node LOWERED reliability:
/// without it the message waited seven days for the addressee to return; with it, it died
/// 10 s after one lost `LinkProof`, and over BLE that LinkProof arrives in ~77% of cases
/// (measurement `SIM-FIND-13`).
///
/// Telling one from the other is the job of [`min_store::Store::outbox_mark_dead_unless_queued`]
/// (the condition in SQL), so that a new failing path does not have to be remembered afresh.
/// The queue row is not touched in the UI at all: it stays `Sending`, and "not delivered" is
/// given by the delivery tick on TTL expiry: the only place entitled to decide it.
fn fail_upload_attempt(
    store: &min_store::Store,
    events_tx: &Option<EventSink>,
    outbox_id: i64,
    send_id: String,
    store_reason: &str,
    ui_reason: &str,
) {
    match store.outbox_mark_dead_unless_queued(outbox_id, store_reason) {
        Ok(true) => emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: ui_reason.to_string(),
                },
            },
        ),
        Ok(false) => debug!(
            outbox_id,
            reason = store_reason,
            "PKT-F9: transfer attempt failed — row stays queued",
        ),
        // The fate of the row is unknown ⇒ stay silent: a `Failed` on a live queue row would
        // be a lie in the UI, while a "Sending" on a dead one will be corrected by the outbox tick.
        Err(e) => warn!(error = %e, outbox_id,
            "PKT-F9: outbox_mark_dead_unless_queued failed"),
    }
}

/// `PKT-F10b-UPLOAD-REJECT-SILENT` (**node**): name for the uploader the reason why its
/// envelope was not accepted.
///
/// The refusal travels as a separate packet over the same Link, as with LXMF
/// (`LXMRouter.py:2136-2138`) and for the same reason: an upload has no REQUEST, hence no
/// `request_id` by which the `/get` mechanism (`serve_sync_request`) answers. The Link is
/// NOT torn down here, unlike the reference (`packet.link.teardown()`): on our side one Link
/// carries exactly one upload, and it has already ended, so there is nothing to tear down,
/// and an extra teardown would cost the client a repeated handshake for nothing.
async fn send_upload_verdict<T: Transport>(
    link_registry: &link_state::LinkRegistry,
    transport: &T,
    link_id: [u8; min_packet::LINK_ID_LEN],
    verdict: crate::propagation::UploadVerdict,
) {
    let (Some(dk), Some(session)) = (
        link_registry.derived_key(&link_id),
        link_registry.get(&link_id),
    ) else {
        warn!(
            link_id = %hex::encode(link_id),
            "PKT-F10b: upload verdict reached, but the Link is already dead — nobody to tell"
        );
        return;
    };
    let pkt = crate::propagation::build_upload_verdict_packet(
        link_id,
        &dk,
        session.role.tx_dir(),
        verdict,
    );
    transport.broadcast(pkt.to_bytes()).await;
    info!(
        link_id = %hex::encode(link_id),
        code = format!("0x{:02X}", verdict.to_byte()),
        "PKT-F10b: upload outcome reported to the client"
    );
}

/// An upload to a propagation node, which we follow up to its application verdict
/// (`PKT-F10b-UPLOAD-REJECT-SILENT`).
///
/// `bytes_delivered` is the only thing that distinguishes "the node could accept" from
/// "the node could only say so". The record is created BEFORE the broadcast of the Resource
/// ADV (the `to_propagation_node` branch), and the flag is set by the node's own Resource
/// proof, that is, the evidence that the envelope bytes are physically there.
/// `PROP-VERDICT-ACCEPTED-ENDS-DIRECT-DELIVERY`: without it `Accepted` was a verdict about an
/// envelope not yet sent.
struct TrackedUpload {
    send_id: String,
    outbox_id: i64,
    bytes_delivered: bool,
}

/// `PKT-F10b-UPLOAD-REJECT-SILENT` (**client**): the node named the reason for refusing
/// our upload.
///
/// The difference from [`fail_upload_attempt`] (LP timeout, the recipient's RCL) is that
/// there SILENCE came and the fate of the attempt is unknown, which is why `PKT-F9` forbids
/// burying a row of the long-term queue. Here an **answer** came: it is terminal for this
/// leg (a repeat of the same upload to the same node will be refused the same way), but not
/// for the message: direct delivery to the addressee remains possible. Hence the division:
/// - the queue row is still NOT buried (`outbox_mark_dead_unless_queued`);
/// - but the reason is emitted **always**, not only when the row has died. Its absence is
///   exactly the defect being closed: the client could not tell "did not arrive" from
///   "not paid".
///
/// A caveat about the first point, so that it does not read stronger than it is: on today's
/// single upload path the call is ALWAYS a no-op. The offline leg is fed only by rows of the
/// secure queue, and those have `msg_hash` set (`handle_send_lxmf_secure_routed`,
/// `delivery_tick`), and the condition `msg_hash IS NULL` in SQL does not take them. The call
/// is kept as an expression of policy, not as a working branch: should a one-off row appear
/// here, it must be buried correctly. The acceptance, on the other hand, is terminal in the
/// other direction and does NOT mean delivery to the addressee: only "the envelope lies on
/// the node". What the queue's bookkeeping does with that is decided by
/// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`; here there is only the parsing of the verdict.
fn apply_upload_verdict(
    store: &min_store::Store,
    events_tx: &Option<EventSink>,
    tracked_uploads: &mut HashMap<[u8; min_packet::LINK_ID_LEN], TrackedUpload>,
    link_id: [u8; min_packet::LINK_ID_LEN],
    verdict: crate::propagation::UploadVerdict,
) {
    // `PROP-VERDICT-ACCEPTED-ENDS-DIRECT-DELIVERY`: we look at acceptance BEFORE the record
    // is removed. Only the verdict we have accepted removes the record: a premature
    // `Accepted` must remain without consequences and must not consume the right of an
    // honest verdict to arrive later.
    let Some(tracked) = tracked_uploads.get(&link_id) else {
        debug!(
            link_id = %hex::encode(link_id),
            "PKT-F10b: verdict on a Link without our upload — nothing to attribute it to"
        );
        return;
    };
    // A node cannot store what it has not received. `bytes_delivered` is set by the node's
    // Resource proof, while the record in the map is created BEFORE the broadcast of the ADV:
    // without this check `Accepted` was taken from the moment the transfer was announced,
    // and a single Link packet carried the row from `in_flight` to `stored_on_node`, from
    // where none of the six queue engines picks it up. Direct delivery to the addressee
    // ended along with the re-upload: `Delivered` would never arrive, nor would `Failed`.
    if verdict == crate::propagation::UploadVerdict::Accepted && !tracked.bytes_delivered {
        warn!(
            link_id = %hex::encode(link_id),
            outbox_id = tracked.outbox_id,
            "PKT-F10b: `Accepted` before the upload's Resource proof — bytes not yet handed to \
                the node, row stays scheduled"
        );
        return;
    }
    let TrackedUpload {
        send_id, outbox_id, ..
    } = tracked_uploads
        .remove(&link_id)
        .expect("the record was just read under this same key");
    let reject = match verdict {
        crate::propagation::UploadVerdict::Accepted => {
            // The terminal of the offline path, and it is NOT `Delivered`: the envelope lies on
            // the node, and the addressee has not yet seen it. The row leaves `in_flight` so
            // that the delivery tick does not re-upload what has already been accepted, but it
            // is NEVER promoted into `delivered_*`: the sender will get no evidence of handover.
            match store.outbox_mark_stored_on_node(outbox_id) {
                Ok(moved) => info!(
                    outbox_id,
                    send_id = %send_id,
                    moved,
                    "node accepted the upload for storage"
                ),
                Err(e) => warn!(error = %e, outbox_id,
                    "outbox_mark_stored_on_node failed"),
            }
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::StoredOnNode,
                },
            );
            return;
        }
        crate::propagation::UploadVerdict::Rejected(r) => r,
    };
    match store.outbox_mark_dead_unless_queued(outbox_id, reject.reason()) {
        Ok(dead) => debug!(
            outbox_id,
            dead, "PKT-F10b: upload rejected by the node — fate of the queue row"
        ),
        Err(e) => warn!(error = %e, outbox_id,
            "PKT-F10b: outbox_mark_dead_unless_queued failed"),
    }
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Failed {
                reason: reject.reason().to_string(),
            },
        },
    );
}

/// MSGR-DELIVERY (SIM-FIND-8): the peer has appeared, so pull its queue rows forward
/// IMMEDIATELY, without waiting for the backoff. Without this a message deferred for an hour
/// would lie for an hour although the addressee returned to the network a minute ago: that
/// is exactly what the "loss" looked like in the churn scenarios of the simulation.
///
/// The same trick as SIM-FIND-9 applied to in-flight LRs (`d3905e9`), only for the message
/// queue.
///
/// `DELIVERY-REDRIVE-POLICY`: the breadth of the capture is a knob (`[outbox]
/// redrive_on_announce`), because a wide capture also takes rows whose ACK window is still
/// open, and that is a second instance of the message on the wire.
///
/// The order of calls inside the wide branch is not cosmetic: the narrow `UPDATE` goes first
/// and shifts its rows to "now", so the wide one, selecting by `next_attempt_at_ms > now`, no
/// longer sees them. This way two ordinary requests give the re-drive breakdown without a
/// remainder, with no third SQL method and no subtraction that would drift apart in a race
/// with the delivery tick.
fn redrive_delivery_queue(
    store: &min_store::Store,
    peer_dest: [u8; ADDRESS_LEN],
    now_ms: i64,
    policy: DeliveryPolicy,
    events_tx: &Option<EventSink>,
) {
    use crate::config::RedriveOnAnnounce;
    if policy.redrive_on_announce == RedriveOnAnnounce::Off {
        return;
    }
    let backoff = match store.outbox_redrive_retried(peer_dest, now_ms) {
        Ok(n) => n,
        Err(e) => {
            warn!(error = %e, "MSGR-DELIVERY: queue re-drive failed");
            return;
        }
    };
    let ack_window = if policy.redrive_on_announce == RedriveOnAnnounce::All {
        match store.outbox_redrive_unacked(peer_dest, now_ms) {
            Ok(n) => n,
            Err(e) => {
                warn!(error = %e, "MSGR-DELIVERY: queue re-drive failed");
                0
            }
        }
    } else {
        0
    };
    if let Some(sink) = events_tx.as_ref() {
        sink.note_delivery_redrive(backoff, ack_window);
    }
    if backoff + ack_window > 0 {
        debug!(
            peer = %hex::encode(peer_dest),
            rows_backoff = backoff,
            rows_ack_window = ack_window,
            "MSGR-DELIVERY: peer is back — queue pulled up",
        );
    }
}

/// PKT-F19: a session with the peer has appeared ⇒ lift the backoff from its rows, so that
/// the nearest flush tick pushes them through rather than waiting for the next window
/// (30 s → … → 1 h).
///
/// The difference from [`redrive_delivery_queue`]: the ACK window is not touched. The moment
/// a session appears can also be a resumption of a session with a peer to whom we have only
/// just sent, and an unconditional shift would produce duplicates on the wire
/// ([`min_store::Store::outbox_redrive_retried`]).
fn redrive_after_session_up(store: &min_store::Store, peer_dest: [u8; ADDRESS_LEN], now_ms: i64) {
    match store.outbox_redrive_retried(peer_dest, now_ms) {
        Ok(0) => {}
        Ok(n) => debug!(
            peer = %hex::encode(peer_dest),
            rows = n,
            "PKT-F19: session up — queue removed from backoff",
        ),
        Err(e) => warn!(error = %e, "PKT-F19: re-drive after establish failed"),
    }
}

/// MSGR-DELIVERY (SIM-FIND-8): send the accumulated delivery confirmations over the same
/// secure sessions along which the confirmed messages arrived.
///
/// An ACK is an ordinary "empty" LXMF message with `min:ack`, encrypted by the same ratchet
/// as the body ⇒ to an observer on the wire it is indistinguishable from a short message, and
/// the address and the content of the confirmation do not leak.
///
/// Best-effort by construction: a lost ACK does not lose the message, the sender simply
/// repeats at the deadline, and the recipient answers the duplicate with a new ACK
/// (`outbox_mark_delivered` is idempotent). Therefore any failure here is a `warn`, not an
/// error: the only consequence is an extra repeat.
async fn send_delivery_acks<T: Transport>(
    acks: Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])>,
    clock: Clock,
    me: &PrivateIdentity,
    mut store: min_store::Store,
    mut registry: RatchetRegistry,
    link_registry: &LinkRegistry,
    transport: &T,
) -> (min_store::Store, RatchetRegistry) {
    for (peer_dest, msg_hash) in acks {
        if !registry.is_established(&peer_dest) {
            debug!(
                peer = %hex::encode(peer_dest),
                "MSGR-DELIVERY: session went away before ACK was sent — sender will retry",
            );
            continue;
        }
        let ack_wire =
            min_lxmf::build_delivery_ack(me, peer_dest, clock.unix_secs_f64(), &msg_hash);
        let (res, st_back, reg_back) =
            crate::blocking::join(tokio::task::spawn_blocking(move || {
                let r = registry.encrypt_app(&peer_dest, &ack_wire, &mut store);
                (r, store, registry)
            }))
            .await;
        store = st_back;
        registry = reg_back;
        let Ok(RatchetAction::SendOnLink {
            link_id,
            wrapper_flags,
            plain,
        }) = res
        else {
            warn!(
                peer = %hex::encode(peer_dest),
                "MSGR-DELIVERY: encrypt ACK did not yield SendOnLink — skipped",
            );
            continue;
        };
        let (Some(link_key), Some(my_dir)) = (
            link_registry.derived_key(&link_id),
            link_registry.get(&link_id).map(|s| s.role.tx_dir()),
        ) else {
            warn!(
                link = %hex::encode(link_id),
                "MSGR-DELIVERY: Link died before ACK was sent — sender will retry",
            );
            continue;
        };
        let wire = crate::sender::build_ratchet_datapacket(
            &plain,
            &link_id,
            my_dir,
            wrapper_flags,
            &link_key,
        );
        transport.broadcast(wire).await;
        debug!(
            peer = %hex::encode(peer_dest),
            msg_hash = %hex::encode(msg_hash),
            "MSGR-DELIVERY: ACK sent",
        );
    }
    (store, registry)
}

/// A-S4c2 secure send (`NodeCommand::SendLxmfSecure`), moved out of `handle_command`:
/// MLS encrypt + CAS-save are synchronous and heavy ⇒ they go into `spawn_blocking`, which
/// needs owned `Store`/`RatchetRegistry` (OPT-2-followup). It is called from the cmd arm of
/// `node_loop` (intercepted before dispatch, a mirror of `SetBackgroundDelivery`); ownership
/// is returned to the caller. Inline await ⇒ the save-before-send order (A-S1-persist S3) is kept.
///
/// PQ-BODY-1 P1a: full wire parity of the 1-1 body with the opportunistic `SendLxmf`
/// (ttl/reply/a small attachment via `build_with_attachments`). `title` does NOT go on the
/// wire, as on the single-packet path (title = the local field of the outbox).
/// **`PKT-F12-mtu-policy`:** raw `lxmf_wire` >
/// [`crate::sender::SECURE_BODY_LXMF_MAX`] selects the TRANSPORT: the body travels as a
/// Resource over the same secure Link, with the same MLS ciphertext; there is still no silent
/// opportunistic fallback (fail-closed is intact), and the honest `Failed` remained beyond the
/// `MAX_EFFICIENT_SIZE` ceiling. Strict-explicit: requires Established, NoSession → Failed;
/// auto-routing lives on `SendLxmf` (P1b).
///
/// P1a scope fence: WITHOUT outbox persist/receipts. Persisting the secure body is tied to
/// the retransmit design (MLS ciphertext cannot be stored for replay: the ratchet advances
/// per encrypt), so it goes into P1b together with the default flip. Here (the opt-in path)
/// the persist behaviour is as before A-S4c2 (none), with zero regression.
#[allow(clippy::too_many_arguments)]
async fn handle_send_secure<T: Transport>(
    clock: Clock,
    req: SendRequest,
    me: &PrivateIdentity,
    store: min_store::Store,
    registry: RatchetRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    // MSGR-DELIVERY: the queue row that this send serves.
    // `None`: the explicit path `NodeCommand::SendLxmfSecure` (P1a opt-in), which does not
    // create an outbox row, so there is nothing to repeat.
    outbox_id: Option<i64>,
    // MSGR-DELIVERY: the fixed wire timestamp (see `PendingSecureSend`).
    // `None` ⇒ take the current time (the explicit path without a queue).
    wire_ts: Option<f64>,
    delivery: DeliveryPolicy,
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry) {
    let SendRequest {
        send_id,
        recipient_hash,
        title: _title,
        content,
        ttl_secs,
        reply_quote,
        image,
        files,
    } = req;
    if !registry.is_established(&recipient_hash) {
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: "no secure session to recipient \
                             (call EstablishSecureSession)"
                        .into(),
                },
            },
        );
        return (store, registry);
    }
    // Build the signed LXMF wire: the same builder as the opportunistic path
    // (`build_with_attachments`) ⇒ a byte-identical symmetric wire (the receive-side
    // `ingest_link_lxmf` already parses ttl/reply/attach).
    let timestamp = wire_ts.unwrap_or_else(|| clock.unix_secs_f64());
    let lxmf_wire = min_lxmf::build_with_attachments(
        me,
        recipient_hash,
        timestamp,
        &content,
        ttl_secs,
        reply_quote.as_deref(),
        image.as_ref().map(|(t, b)| (t.as_str(), b.as_slice())),
        &files,
    );
    transmit_secure_lxmf(
        clock,
        send_id,
        recipient_hash,
        lxmf_wire,
        image.is_some() || !files.is_empty(),
        store,
        registry,
        transport,
        events_tx,
        outbox_id.map(|id| (id, delivery)),
        state,
    )
    .await
}

/// Encrypts an already signed LXMF wire for an Established peer and puts it on
/// the secure Link: one packet up to [`crate::sender::SECURE_BODY_LXMF_MAX`],
/// a Resource over the same Link above it (same MLS ciphertext either way).
///
/// Shared tail of [`handle_send_secure`] and of meta pushes that must never go
/// opportunistic (`NodeCommand::SendRosterInvite`, PQ-BODY-1). The caller has
/// already checked `is_established`. `outbox` is the queue row this send serves
/// together with its delivery policy; `None` means an untracked send, whose
/// outcome is final and reported only through `SendReceipt`.
#[allow(clippy::too_many_arguments)]
async fn transmit_secure_lxmf<T: Transport>(
    clock: Clock,
    send_id: String,
    recipient_hash: [u8; ADDRESS_LEN],
    lxmf_wire: Vec<u8>,
    has_attach: bool,
    mut store: min_store::Store,
    mut registry: RatchetRegistry,
    transport: &T,
    events_tx: &Option<EventSink>,
    outbox: Option<(i64, DeliveryPolicy)>,
    state: &mut NodeLoopState,
) -> (min_store::Store, RatchetRegistry) {
    let link_registry = &mut state.link_registry;
    let resource_links = &mut state.resource_links;
    let outbox_id = outbox.map(|(id, _)| id);
    // `PKT-F12-mtu-policy` (decision 2026-07-31): the size selects the TRANSPORT,
    // not a verdict. What did not fit into a single packet goes as a Resource over the
    // SAME secure Link: a Resource has per-part ARQ, and a loss is repaired by
    // retransmitting one part, whereas a large packet on BLE falls apart into fragments
    // where the loss of any one kills the whole (measurement `SIM-FIND-11`).
    //
    // The crypto class is NOT lowered by this, and that is the main requirement of the
    // edit: the Resource carries the same MLS ciphertext (`encrypt_app` below), not the
    // open body. Otherwise a long text would travel weaker than a short one, which
    // directly contradicts `PQ-BODY-1 P1b` (the 1-1 body is fail-closed secure-MLS).
    let via_resource = lxmf_wire.len() > crate::sender::SECURE_BODY_LXMF_MAX;
    // The Resource ceiling is checked BEFORE the handshake and BEFORE the encrypt,
    // otherwise `ResourceSender::new` would fail internally at a not-so-nice boundary
    // (the same checkpoint as on the opportunistic R4b path).
    if via_resource && lxmf_wire.len() > min_resource::consts::MAX_EFFICIENT_SIZE {
        warn!(
            len = lxmf_wire.len(),
            has_attach, "PKT-F12-mtu-policy: body larger than Resource MAX_EFFICIENT_SIZE"
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: SECURE_BODY_OVER_RESOURCE_CAP.into(),
                },
            },
        );
        return (store, registry);
    }
    // MSGR-DELIVERY: the key matching a delivery ACK to the queue row. Computed BEFORE
    // the encrypt (afterwards `lxmf_wire` goes into spawn_blocking); the recipient
    // derives the same hash from the decrypted body.
    let msg_hash = min_identity::truncated_hash(&lxmf_wire);
    // We write the hash AT ONCE, without waiting for a successful encryption: it also
    // marks the row as belonging to the secure queue, and by this mark the announce of a
    // returning addressee decides whether to raise the session. While the write stood
    // after the encrypt, messages from the offline window stayed without a mark, and the
    // queue to a returning addressee did not revive at all.
    if let Some(id) = outbox_id {
        if let Err(e) = store.outbox_set_msg_hash(id, &msg_hash) {
            warn!(error = %e, outbox_id = id, "MSGR-DELIVERY: msg_hash not recorded");
        }
    }
    // MSGR-DELIVERY (SIM-FIND-8): the Link to the addressee is dead (he has left the
    // network) ⇒ we do NOT encrypt. The same principle as the size gate above:
    // `encrypt_app` advances the ratchet, and a generation spent on sending into nowhere
    // is later skipped by the recipient. While the addressee is absent, dozens of such
    // generations push the sides beyond the window of tolerable desynchronisation, and
    // even a ciphertext that arrives later no longer opens. Exactly this left churn
    // messages undelivered. The queue row simply waits: the delivery tick will encrypt it
    // with the current session when the addressee returns.
    let link_alive = registry
        .established_link_id(&recipient_hash)
        .is_some_and(|lid| link_registry.derived_key(&lid).is_some());
    if !link_alive && outbox_id.is_some() {
        debug!(
            peer = %hex::encode(recipient_hash),
            "MSGR-DELIVERY: Link dead — deferring encryption until the recipient returns",
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Sending,
            },
        );
        return (store, registry);
    }
    // Length of the signed body, for the log, after `lxmf_wire` has moved by value
    // into the blocking task.
    let lxmf_len = lxmf_wire.len();
    let (res, st_back, reg_back) = crate::blocking::join(tokio::task::spawn_blocking(move || {
        let r = registry.encrypt_app(&recipient_hash, &lxmf_wire, &mut store);
        (r, store, registry)
    }))
    .await;
    let store = st_back;
    let registry = reg_back;
    let action = match res {
        Ok(a) => a,
        Err(e) => {
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Failed {
                        reason: format!("ratchet encrypt: {e}"),
                    },
                },
            );
            return (store, registry);
        }
    };
    let RatchetAction::SendOnLink {
        link_id,
        wrapper_flags,
        plain,
    } = action
    else {
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: "ratchet encrypt: unexpected action".into(),
                },
            },
        );
        return (store, registry);
    };
    // MSGR-DELIVERY (SIM-FIND-8): we save everything needed for a repeat AT ONCE after a
    // successful encryption, before the Link liveness checks. The order is essential: in
    // exactly the churn scenario the Link is already dead (the addressee has left), and
    // if the save came "before the broadcast", the function would exit at the guard
    // before the frame reached the row. The ratchet has already advanced at that point,
    // so the message was lost irrecoverably: exactly the "45/45 silently" of the simulation.
    //
    // `plain` = the MLS PrivateMessage, already a ciphertext for the addressee, so the
    // column is not sealed and is readable with the DEK locked (background resend).
    // The Link wrapper (`wrap_for_ratchet`) is deliberately NOT saved: it is bound to a
    // concrete `link_id` and dies with the Link; the repeat will assemble it on the
    // current one. `msg_hash` is computed from the signed LXMF wire, that is, the
    // recipient derives the same hash from the decrypted body and returns it in the ACK.
    if let Some((id, delivery)) = outbox {
        if let Err(e) = store.outbox_set_retry_frame(id, &plain, wrapper_flags, &msg_hash) {
            warn!(error = %e, outbox_id = id, "MSGR-DELIVERY: retry frame not saved — retry will require re-encrypt");
        }
        // The move to in_flight is needed for rows from the `pending_secure_send` queue
        // (they have stayed pending since they were enqueued); for freshly promoted ones it
        // is a no-op by `WHERE status='pending'`.
        let deadline = delivery.ack_deadline_at(clock.unix_ms_i64());
        if let Err(e) = store.outbox_promote_to_in_flight_until(id, deadline) {
            warn!(error = %e, outbox_id = id, "MSGR-DELIVERY: promote failed");
        }
    }
    // The Link is dead (teardown / the addressee has left). For a queue row this is NOT
    // a failure: the frame is saved, and the delivery tick will raise the session on the
    // addressee's announce and resend it. An honest `Failed` remains only for the explicit
    // path without a row: there is truly nothing to repeat.
    //
    // `PKT-F12-mtu-policy`: the role in the Link for the Resource context is taken from
    // here too, with one lookup, not a second. The AAD of the outer layer is directional
    // (anti-reflection); a guessed role would mean the peer opens none of the parts. A
    // separate check "is there a session" would be an unreachable branch: this guard has
    // already done it.
    let link_alive = link_registry.derived_key(&link_id).zip(
        link_registry
            .get(&link_id)
            .map(|s| (s.role.tx_dir(), s.role)),
    );
    let Some((link_key, (my_dir, link_role))) = link_alive else {
        let status = if outbox_id.is_some() {
            SendStatus::Sending
        } else {
            SendStatus::Failed {
                reason: format!(
                    "link {} session is not active (teardown?)",
                    hex::encode(link_id)
                ),
            }
        };
        emit(events_tx, NodeEvent::SendReceipt { send_id, status });
        return (store, registry);
    };
    // TASK-233: a queued message waits for its delivery ACK, so the Link
    // probes on the scale of its RTT until something comes back.
    if outbox_id.is_some() {
        link_registry.note_awaiting_reply(&link_id, clock.now());
    }
    if via_resource {
        // `PKT-F12-mtu-policy`: the same ciphertext, a different transport.
        let payload = crate::ratchet_session::wrap_secure_resource(&plain);
        let rctx = resource_links
            .entry(link_id)
            .or_insert_with(|| ResourceLinkContext::new(link_key, link_id, link_role));
        rctx.set_rtt(link_registry.rtt(&link_id));
        // Collision retry ≤2 s with a new `resource_random`: the same invariant as on the
        // opportunistic Resource path (advisor R4a).
        let mut adv: Option<(u8, Vec<u8>)> = None;
        // RES-OUTGOING-NOT-SERIALIZED dimension: under serialize_outgoing `start_send_*` may
        // return `Ok(None)`: the Link is busy with another outgoing transfer, and this one
        // is queued at `rctx` and starts by itself on the next tick. This is neither a
        // failure nor a collision: a queue row / receipt must not go to fail_upload_attempt.
        let mut queued = false;
        for attempt in 0..3 {
            // A queue row exists ⇒ tracked: its fate is decided by the proof and the timeout.
            // The explicit path (`SendLxmfSecure` without a queue) is untracked: there is
            // nothing to mark as delivered and nothing to repeat, and a sentinel id in the
            // `outgoing_ids` map would mean `fail_upload_attempt` on a non-existent row.
            let started = match outbox_id {
                Some(id) => {
                    rctx.start_send_tracked(&payload, &random4(), &random4(), send_id.clone(), id)
                }
                None => rctx.start_send_untracked(&payload, &random4(), &random4()),
            };
            match started {
                Ok(Some(a)) => {
                    // PKT-F20: we count only a successful start, so that the `resource_adv` on the
                    // wire decomposes without a remainder into "started a transfer" + "repeated the
                    // announcement". Failed collision attempts produce no ADV and do not enter the
                    // decomposition.
                    if outbox_id.is_some() {
                        if let Some(sink) = events_tx {
                            sink.note_resource_tx_started();
                        }
                    }
                    adv = Some(a);
                    break;
                }
                Ok(None) => {
                    queued = true;
                    break;
                }
                Err(e) if attempt < 2 => {
                    warn!(error = %e, attempt, "PKT-F12-mtu-policy: start_send collision, retry")
                }
                Err(e) => warn!(error = %e, "PKT-F12-mtu-policy: start_send failed"),
            }
        }
        if queued {
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Sending,
                },
            );
            return (store, registry);
        }
        let Some((ctx, adv_payload)) = adv else {
            // `PKT-F9`: a failed attempt is not a verdict on the queue row.
            if let Some(id) = outbox_id {
                fail_upload_attempt(
                    &store,
                    events_tx,
                    id,
                    send_id,
                    "secure resource start_send failed",
                    "resource init failed",
                );
            } else {
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id,
                        status: SendStatus::Failed {
                            reason: "secure resource start_send failed".into(),
                        },
                    },
                );
            }
            return (store, registry);
        };
        let pkt = DataPacket::new_for_link(link_id, adv_payload, ctx);
        transport.broadcast(pkt.to_bytes()).await;
        info!(
            send_id = %send_id,
            link_id = %hex::encode(link_id),
            body = lxmf_len,
            ct = plain.len(),
            "PKT-F12-mtu-policy: long body → Resource over secure Link"
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Sending,
            },
        );
        return (store, registry);
    }
    let wire =
        crate::sender::build_ratchet_datapacket(&plain, &link_id, my_dir, wrapper_flags, &link_key);
    transport.broadcast(wire).await;
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Sending,
        },
    );
    (store, registry)
}

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: turns a pushed invite into a
/// `RosterInviteReceived` prompt, or drops it without a trace for the UI.
///
/// Three drops, each closing its own hole:
/// - the blob does not parse or its owner signature fails (`parse_invite`
///   verifies it) — a forgery;
/// - the LXMF sender is not the owner named inside the blob — a valid invite
///   a member or a relayer forwards is not the owner's push, and the owner-only
///   rule of v1 would be void if anyone holding a blob could prompt anyone;
/// - the roster is already held locally — a repeated push must not prompt
///   again for something already joined.
///
/// Past these, the open questions decide (TASK-209,
/// [`crate::roster_prompts`]): a repeat of an open one and a question past
/// the bounds raise nothing.
fn apply_incoming_roster_invite(
    tx: &Option<EventSink>,
    store: &min_store::Store,
    source_hash: [u8; ADDRESS_LEN],
    blob: &[u8],
    now_ms: i64,
) {
    let invite = match min_store::roster_invite::parse_invite(blob) {
        Ok(invite) => invite,
        Err(err) => {
            warn!(error = %err, "roster invite: parse_invite failed (drop)");
            return;
        }
    };
    // `parse_invite` has verified the signature against this identity, so a
    // blob whose identity bytes do not decode never reaches this point.
    let Ok(owner_pub) = min_identity::PublicIdentity::from_hybrid_bytes(&invite.owner_identity)
    else {
        warn!("roster invite: owner identity does not decode (drop)");
        return;
    };
    if lxmf_dest_hash_of(&owner_pub) != source_hash {
        warn!(
            sender = %hex::encode(source_hash),
            "roster invite: sender is not the roster owner (drop)"
        );
        return;
    }
    match store.roster_get(&invite.roster_id) {
        Ok(None) => {}
        Ok(Some(_)) => {
            debug!(
                roster = %hex::encode(invite.roster_id),
                "roster invite: roster already held, no prompt"
            );
            return;
        }
        Err(e) => {
            warn!(error = %e, "roster invite: roster_get failed (drop)");
            return;
        }
    }
    let Some(sink) = tx.as_ref() else { return };
    let held = |id: &[u8; 16]| matches!(store.roster_get(id), Ok(Some(_)));
    let verdict = sink.admit_roster_prompt(source_hash, invite.roster_id, now_ms, held);
    if verdict != crate::roster_prompts::RosterPrompt::Ask {
        debug!(
            roster = %hex::encode(invite.roster_id),
            ?verdict,
            "roster invite: no prompt"
        );
        return;
    }
    emit(
        tx,
        NodeEvent::RosterInviteReceived {
            roster_id_hex: hex::encode(invite.roster_id),
            name: invite.name,
            policy: invite.policy,
            invite_bytes: blob.to_vec(),
        },
    );
}

/// TASK-200: the sender's stamp (`msg_ts_ms`, TASK-170 §5), never later
/// than our clock. A message "from the future" otherwise sat above every
/// real one in the history and outlived it in `group_inbox_gc`.
fn group_recv_ts_ms(msg_ts_ms: i64, now_ms: i64) -> i64 {
    msg_ts_ms.min(now_ms)
}

/// GROUP-FS F4: the LXMF dest_hash of our identity (a helper for the GroupCreated event).
fn my_lxmf_dest_hash(me: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    lxmf_dest_hash_of(&me.public())
}

/// The LXMF delivery-destination hash of an arbitrary public identity. It matches what now
/// travels in `lxmf.source_hash` (see `min_lxmf::lxmf_source_hash`) and the announce
/// destination_hash of this node. It is used for the sender check of channel-post and
/// roster-leave (source_hash is compared with the dest-hash, NOT the identity-hash).
/// Fail-closed: an invalid pubkey ⇒ zeros (matches nothing).
fn lxmf_dest_hash_of(pub_id: &min_identity::PublicIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(pub_id, "lxmf", &["delivery"])
        .map(|d| d.hash)
        .unwrap_or([0u8; ADDRESS_LEN])
}

/// Send one PathRequest to `dest_hash` with a fresh random_tag.
async fn broadcast_path_request<T: Transport>(dest_hash: [u8; ADDRESS_LEN], transport: &T) {
    let tag = random_tag();
    let pr = PathRequest::new(dest_hash, tag);
    let n = transport.broadcast(pr.to_bytes()).await;
    tracing::info!(
        target = %hex::encode(dest_hash),
        tag = %hex::encode(tag),
        receivers = n,
        "PathRequest broadcast"
    );
}

/// Advance the pending_path state machine on a tick wake-up.
/// AwaitingResponse expired → Grace (if retries remain) or removal with Failed.
/// Grace expired → the next PR attempt, AwaitingResponse.
async fn drive_pending_path<T: Transport>(
    pathfinder_cfg: &PathfinderConfig,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let pending_path = &mut state.pending_path;
    let store = &mut state.store;
    if pending_path.is_empty() {
        return;
    }
    let now = tokio::time::Instant::now();
    let mut to_broadcast: Vec<[u8; ADDRESS_LEN]> = Vec::new();
    let mut to_fail: Vec<[u8; ADDRESS_LEN]> = Vec::new();

    for (dest, wait) in pending_path.iter_mut() {
        match wait.phase {
            PathPhase::AwaitingResponse { deadline } if deadline <= now => {
                if wait.attempt < pathfinder_cfg.retries {
                    let jitter_ms = if pathfinder_cfg.retry_jitter_ms == 0 {
                        0
                    } else {
                        rand::rng().random_range(0..=pathfinder_cfg.retry_jitter_ms)
                    };
                    let grace = Duration::from_secs(pathfinder_cfg.retry_grace_secs)
                        + Duration::from_millis(jitter_ms);
                    wait.phase = PathPhase::Grace {
                        retry_at: now + grace,
                    };
                } else {
                    to_fail.push(*dest);
                }
            }
            PathPhase::Grace { retry_at } if retry_at <= now => {
                wait.attempt += 1;
                let new_deadline = now + Duration::from_secs(pathfinder_cfg.request_timeout_secs);
                wait.phase = PathPhase::AwaitingResponse {
                    deadline: new_deadline,
                };
                to_broadcast.push(*dest);
            }
            _ => {}
        }
    }

    for dest in to_broadcast {
        broadcast_path_request(dest, transport).await;
    }

    for dest in to_fail {
        if let Some(resolve) = pending_path.remove(&dest) {
            let attempt = resolve.attempt;
            // `PKT-F18`: here stood a classic fallback to the propagation node (an envelope
            // `ver=2`). It was REMOVED, not replaced: a 1-1 message does not reach here at all
            // (it is intercepted into secure MLS before the pathfinder), and whatever did reach
            // here was undeliverable by construction: the recipient opens only `ver=3` (the
            // delivery Resource, P3-D), and that is also the only envelope the live offline
            // path `try_pq_offline_propagation` can seal. There is no path to offline from
            // here any more, and there was none before either; only it did not say so.
            for waiter in resolve.waiters {
                if let Err(e) = store.outbox_mark_dead(waiter.outbox_id, "NoPath exhausted") {
                    warn!(error = %e, outbox_id = waiter.outbox_id,
                        "outbox_mark_dead failed on pathfinder exhaustion");
                }
                info!(
                    send_id = %waiter.send_id,
                    dest = %hex::encode(dest),
                    attempts = attempt + 1,
                    "pathfinder exhausted — emitting Failed{{NoPath}}"
                );
                emit(
                    events_tx,
                    NodeEvent::SendReceipt {
                        send_id: waiter.send_id,
                        status: SendStatus::Failed {
                            reason: "NoPath".to_string(),
                        },
                    },
                );
            }
        }
    }
}

/// The prerequisites of the offline leg at the level of the ADDRESSEE (unlike
/// [`OfflineBody`], which is about a concrete message): where to upload and what to seal with.
/// It is assembled in one place, because there are two callers: the expiry of
/// `SECURE_SEND_ESTABLISH_TTL` for a peer with whom there was no session, and the delivery
/// tick for a peer with whom there is a session (`PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`).
/// Had the two diverged, two copies would give "the offline leg works only from one side",
/// and the difference would hide in the order of the lookup's fallbacks.
#[derive(Debug)]
struct OfflineTarget {
    node_hash: [u8; ADDRESS_LEN],
    /// PREKEY-ROTATION S2: the recipient's signed prekey as bound from part B
    /// ver=3 — both halves the envelope is sealed to.
    recipient_prekey: min_ratchet::pq_bundle::SignedPrekey,
    /// `PKT-F10d` **G6**: the stamp cost, DECLARED by the node in its card.
    /// `None`: the node said nothing about itself (a card without PN fields), in which case
    /// we pay by the config, as before G6.
    /// Previously there was no number at all: the client always took `config.stamp_cost`,
    /// and a node that raised its price silently rejected everyone who had not edited
    /// their config by hand.
    node_stamp_cost: Option<u32>,
}

/// Why the offline leg did not assemble.
///
/// Before `BUNDLE-B-LAZY-PULL` all causes collapsed into one `None`, and from outside they
/// looked the same: the message stayed in the queue, and the log had a `debug!` without a
/// cause. The breakdown was needed because the lazy pull of part B added a NEW cause
/// ([`Self::NoPrekey`]), and it must not be confused with "the node is not configured":
/// the first is a deliberate price of the slice, the second is the config. An unsplit
/// counter answers neither question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OfflineDecline {
    /// The propagation node is not configured, or it coincided with the addressee.
    NoNode,
    /// The node is configured, but there is no path to it at the moment.
    NodeUnreachable,
    /// `PKT-F10d` G6: the node declared in its card that it does not store mail.
    NodeDeclines,
    /// Not even the X25519 key of the addressee is known.
    RecipientUnknown,
    /// **The cost of `BUNDLE-B-LAZY-PULL`, named explicitly.** The identity of the
    /// addressee is verified, but there is no offline prekey: we did not request part B
    /// from him (we did not intend to write) or did not manage to before he left.
    /// There is nothing to seal with.
    ///
    /// The message is NOT lost: the row stays in the long-term queue and will go out by
    /// the direct path when the addressee returns (`MSGR-DELIVERY`). What is deferred is
    /// the delivery, not a letter thrown away.
    NoPrekey,
}

impl OfflineDecline {
    /// A short reason for the log: a stable string by which the refusal can be grepped
    /// without parsing the structure.
    fn as_str(self) -> &'static str {
        match self {
            Self::NoNode => "propagation node not configured",
            Self::NodeUnreachable => "no path to the propagation node",
            Self::NodeDeclines => "node announced propagation as disabled",
            Self::RecipientUnknown => "no keys known for the addressee",
            Self::NoPrekey => "no offline prekey for the addressee (part B not fetched)",
        }
    }
}

/// Assemble the prerequisites (a mirror of the `drive_pending_path` lookup): `node_pub` from
/// `path_table`, the addressee is known from `path_table` OR `known_destinations`, the prekey
/// from `known_dest_prekey` (PREKEY-ROTATION S2: both halves of the signed prekey from part B
/// ver=3). `Err` = there is nothing to seal with or nowhere to upload: the caller must leave
/// the message on the direct path rather than lose it.
fn offline_target(
    dest: [u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: &min_store::Store,
    propagation_cfg: &crate::config::PropagationConfig,
    events_tx: &Option<EventSink>,
) -> Result<OfflineTarget, OfflineDecline> {
    let out = offline_target_inner(dest, path_table, store, propagation_cfg);
    // `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`: we count HERE, not at the callers. The
    // reason is exactly the same as why the selection of prerequisites itself lives in one
    // function (see the doc above): there are two callers, and a count distributed between
    // them is forgotten at the third. So "every refusal is counted" is a property of the
    // construction, not of a convention.
    if let Err(why) = &out {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_offline_decline(*why);
        }
    }
    out
}

fn offline_target_inner(
    dest: [u8; ADDRESS_LEN],
    path_table: &PathTable,
    store: &min_store::Store,
    propagation_cfg: &crate::config::PropagationConfig,
) -> Result<OfflineTarget, OfflineDecline> {
    let (node_hash, node_stamp_cost) = propagation_node(dest, path_table, propagation_cfg)?;
    // PREKEY-ROTATION S2: the envelope no longer takes the identity X25519 key,
    // but a recipient we know nothing about stays its own decline, ahead of
    // "no prekey".
    path_table
        .get(&dest)
        .map(|e| e.public_identity.clone())
        .or_else(|| {
            // `OFFLINE-TARGET-SCANS-ALL-KNOWN-DESTS`: a point query instead of loading the WHOLE
            // table into memory for the sake of one card, the same `known_dest_get` with which
            // the neighbouring `authorize_sync_dest` of this same frame looks it up. The row
            // holds `identity_pub` (up to 2016 B) and the prekey (1568 B), and there is no
            // reason to pay for them in full each time for every offline message.
            store.known_dest_get(dest).ok().flatten().and_then(|kd| {
                min_identity::PublicIdentity::from_stored_bytes(&kd.identity_pub).ok()
            })
        })
        .ok_or(OfflineDecline::RecipientUnknown)?;
    let recipient_prekey = store
        .known_dest_prekey(dest)
        .ok()
        .flatten()
        .and_then(|p| {
            Some(min_ratchet::pq_bundle::SignedPrekey {
                valid_until: p.valid_until,
                x25519_pub: p.x25519_pub,
                mlkem_ek: p.mlkem_ek.as_slice().try_into().ok()?,
            })
        })
        .ok_or(OfflineDecline::NoPrekey)?;
    Ok(OfflineTarget {
        node_hash,
        recipient_prekey,
        node_stamp_cost,
    })
}

/// The storage node mail to `dest` is uploaded to, and the stamp cost it
/// announced (`None` when its announce says nothing of it).
fn propagation_node(
    dest: [u8; ADDRESS_LEN],
    path_table: &PathTable,
    propagation_cfg: &crate::config::PropagationConfig,
) -> Result<([u8; ADDRESS_LEN], Option<u32>), OfflineDecline> {
    // A node that coincides with the addressee is not a node: the message would go to itself.
    let node_hash = propagation_cfg
        .node_dest()
        .filter(|h| *h != dest)
        .ok_or(OfflineDecline::NoNode)?;
    let node_entry = path_table
        .get(&node_hash)
        .ok_or(OfflineDecline::NodeUnreachable)?;
    // `PKT-F10d` G6: the node could have declared that it does not store mail. Uploading to
    // such a node wastes both air and seconds of PoW on a certain refusal.
    let node_pn = crate::pn_announce::decode(&node_entry.app_data);
    if let Some(pn) = &node_pn {
        if !pn.enabled {
            return Err(OfflineDecline::NodeDeclines);
        }
    }
    Ok((node_hash, node_pn.map(|pn| pn.stamp_cost)))
}

/// What the offline leg needs from the message, **regardless of where it came from**: from
/// the RAM queue `pending_secure_send` (a peer with whom there was no session) or from a row
/// of the long-term queue (a peer with whom there is a session, but who has left:
/// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`). A borrowing view, not a copy: the body can be
/// close to a megabyte, and `try_pq_offline_propagation` only reads it.
struct OfflineBody<'a> {
    send_id: &'a str,
    outbox_id: i64,
    /// The wire timestamp fixed for the message: see `build_with_attachments` below; it is
    /// precisely this that makes the offline copy byte-identical to the direct one.
    wire_ts: f64,
    content: &'a [u8],
    ttl_secs: Option<u32>,
    reply_quote: Option<&'a str>,
    image: Option<&'a (String, Vec<u8>)>,
    files: &'a [(String, Vec<u8>)],
}

impl PendingSecureSend {
    fn offline_body(&self) -> OfflineBody<'_> {
        OfflineBody {
            send_id: &self.send_id,
            outbox_id: self.outbox_id,
            wire_ts: self.wire_ts,
            content: &self.content,
            ttl_secs: self.ttl_secs,
            reply_quote: self.reply_quote.as_deref(),
            image: self.image.as_ref(),
            files: &self.files,
        }
    }
}

impl QueuedMessage {
    fn offline_body(&self) -> OfflineBody<'_> {
        OfflineBody {
            send_id: &self.send_id,
            outbox_id: self.outbox_id,
            wire_ts: self.wire_ts,
            content: &self.content,
            ttl_secs: self.ttl_secs,
            reply_quote: self.reply_quote.as_deref(),
            image: self.image.as_ref(),
            files: &self.files,
        }
    }
}

/// PQ-BODY-1 **P3-C.2**: the secure-MLS establish timed out (the recipient is offline), but
/// its static ML-KEM prekey is known (announce v2 → persisted P3-C.1) and a propagation node
/// is configured. Instead of a classic-opportunistic leak (the red line) or a bare `Failed`,
/// we seal the 1-1 body into a **post-quantum** offline envelope (ver=3, hybrid
/// X25519∧ML-KEM to the static prekey; the node CANNOT read it) and upload it to the node
/// through Link+Resource (the same upload transport as P2-A.1). Fail-closed is kept: PQ-seal,
/// there is no classic leg any more (`PKT-F18`). Returns `true` if the envelope was uploaded
/// (outbox alive + `Sending`); `false`: assembly failed (the caller → an honest `Failed` +
/// `mark_dead`).
#[allow(clippy::too_many_arguments)]
async fn try_pq_offline_propagation<T: Transport>(
    item: OfflineBody<'_>,
    recipient: [u8; ADDRESS_LEN],
    node_dest: [u8; ADDRESS_LEN],
    recipient_prekey: &min_ratchet::pq_bundle::SignedPrekey,
    clock: Clock,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    // `&mut`, not `&`: `Store` is not `Sync`, and a shared reference to it is not `Send`.
    // This is NOT `state.store`: in `delivery_tick` the real store is taken out of the loop
    // state (`std::mem::take`), and the node must be judged by it.
    store: &mut min_store::Store,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
    propagation_cfg: &crate::config::PropagationConfig,
    // `PKT-F10d` G6: the price declared by the node ITSELF (`OfflineTarget::node_stamp_cost`).
    // `None`: the node said nothing about itself ⇒ we pay by the config.
    node_stamp_cost: Option<u32>,
) -> bool {
    // The full 1-1 wire (ttl/reply/attachments) is byte-symmetric with the secure single
    // packet (`handle_send_secure` builds it with the same builder). The sender's signature
    // is inside the body (sender-auth is not the job of the offline seal layer).
    //
    // `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: the timestamp is taken FIXED per message, not a
    // fresh one. Here stood `clock.unix_secs_f64()`, and because of it the offline copy differed
    // from the direct one in every byte of the signature: a different `msg_hash` ⇒ the
    // recipient's dedup does not recognise it, and in the chat it lands at the time of sealing
    // rather than the time of sending. While the offline leg served only unknown peers, there
    // was nothing to diverge with; now both copies of one message may arrive, and the
    // byte-identity IS what "show it once" rests on.
    let lxmf_wire = min_lxmf::build_with_attachments(
        me,
        recipient,
        item.wire_ts,
        item.content,
        item.ttl_secs,
        item.reply_quote,
        item.image.map(|(t, b)| (t.as_str(), b.as_slice())),
        item.files,
    );

    // PQ offline envelope: hybrid X25519∧ML-KEM to the recipient's static prekey.
    // The node sees only dest_hash (routing), the token is opaque.
    //
    // `PKT-F10b`: what we pay for the right to upload, work or a name.
    // `stamp` (default): an envelope `ver=4` + PoW, we are anonymous to the node;
    // `identify`: `ver=3` for free, but the node learns our key (`LINKIDENTIFY` goes over the
    // established Link, the LP branch).
    //
    // PREKEY-ROTATION S2: both halves come from the signed prekey bound from
    // part B ver=3; the identity X25519 key is not part of the envelope.
    let recipient_x25519_pub = &recipient_prekey.x25519_pub;
    let recipient_mlkem_ek = &recipient_prekey.mlkem_ek;
    let stamped_upload = propagation_cfg.upload_auth == crate::config::UploadAuth::Stamp;
    let sealed = if stamped_upload {
        min_ratchet::offline_envelope::seal_offline_envelope_stamped_body(
            &recipient,
            recipient_x25519_pub,
            recipient_mlkem_ek,
            &lxmf_wire,
        )
    } else {
        min_ratchet::offline_envelope::seal_offline_envelope(
            &recipient,
            recipient_x25519_pub,
            recipient_mlkem_ek,
            &lxmf_wire,
        )
    };
    let envelope = match sealed {
        Ok(e) => e,
        Err(e) => {
            warn!(send_id = %item.send_id, error = %e,
                "P3-C.2: seal_offline_envelope failed — honest Failed");
            return false;
        }
    };
    // PoW takes seconds and must go off the runtime: exactly the case for which
    // `spawn_blocking` exists. The envelope is already assembled, so the work is computed over
    // its final bytes and the tail is appended to them.
    let envelope = if stamped_upload {
        // G6: the PRICE is set by the NODE, not by our config. The config remains the fallback
        // for nodes whose card carries no PN fields (an old node or another implementation).
        let cost = node_stamp_cost.unwrap_or(propagation_cfg.stamp_cost);
        // `OFFLINE-STAMP-COST-FROM-NODE-UNBOUNDED`: the price is declared by a FOREIGN node
        // (`pn_announce::decode` takes the `u32` as it is), and until this check nothing bounded
        // it. Above 256 a stamp does not exist at all (`stamp::stamp_valid` is unconditionally
        // false), and `generate_envelope_stamp` is a `loop` without an iteration limit: a pool
        // thread would burn the core forever, and `node_loop` would stall on its `.await`. The
        // `spawn_blocking` cannot be cancelled, so the ENTRY is cured, not the call: above the
        // ceiling we simply do not upload, and the caller tells the user an honest `Failed`.
        if cost > crate::config::MAX_ACCEPTED_STAMP_COST {
            warn!(
                send_id = %item.send_id,
                announced = cost,
                max = crate::config::MAX_ACCEPTED_STAMP_COST,
                "PKT-F10d G6: node asks a price above the ceiling — upload not made"
            );
            return false;
        }
        if node_stamp_cost.is_some_and(|c| c != propagation_cfg.stamp_cost) {
            info!(
                announced = cost,
                configured = propagation_cfg.stamp_cost,
                "PKT-F10d G6: paying the price the node announced, not our own"
            );
        }
        let material = crate::stamp::envelope_stamp_material(&envelope);
        let stamp = match tokio::task::spawn_blocking(move || {
            crate::stamp::generate_envelope_stamp(&material, cost)
        })
        .await
        {
            Ok(s) => s,
            Err(e) => {
                warn!(send_id = %item.send_id, error = %e,
                        "P3-C.2: stamp generation join failed — honest Failed");
                return false;
            }
        };
        let mut stamped = envelope;
        stamped.extend_from_slice(&stamp);
        stamped
    } else {
        envelope
    };
    if envelope.len() > min_resource::consts::MAX_EFFICIENT_SIZE {
        warn!(send_id = %item.send_id, len = envelope.len(),
            "P3-C.2: PQ envelope exceeds Resource MAX_EFFICIENT_SIZE — honest Failed");
        return false;
    }

    // Upload leg (a mirror of P2-A.1): the outbox payload = the live PQ envelope, promote
    // in_flight, a direct Link to node_dest; the `client_legs` leg sends the Resource ADV after
    // the upgrade. TTL RESOURCE_LINK_TTL: no LP → an honest Failed (GC tick), NOT a
    // classic-opportunistic leak.
    if let Err(e) = store.outbox_update_payload(
        item.outbox_id,
        &envelope,
        min_store::outbox::PayloadKind::PropagationEnvelope,
    ) {
        warn!(error = %e, outbox_id = item.outbox_id,
            "P3-C.2: outbox_update_payload failed");
    }
    if let Err(e) = store.outbox_promote_to_in_flight(item.outbox_id) {
        warn!(error = %e, outbox_id = item.outbox_id,
            "P3-C.2: outbox_promote_to_in_flight failed");
    }

    // `LINK-PQ-ALL-LEGS` (2026-09-19):
    // the upload is a leg with the content AND the metadata (the recipient's address,
    // the stamp, the uploader's name), and it no longer relies on a classic Link.
    // Fail-closed: the envelope waits for the upgrade and does not go out at all if
    // the upgrade did not happen.
    //
    // `identify_on_up` went with the LR: the node now takes the uploader's name from M3, not
    // from `LINKIDENTIFY`. The stamp does not touch this: it pays for storage, not for the
    // name (`PKT-F10b`), and `stamped_upload` above decides the very same question it decided
    // before.
    //
    // `PROP-NODE-KEY-TOFU`: the node's key is read BEFORE anything is sent, and a node whose
    // address does not match its ML-DSA key is refused here (`ResponderAddrMismatch`), while
    // an unknown one gets `PeerUnknown`. `hops_to` here is by the same storage: the RAM table
    // of `delivery_tick` is live, and the row on disk is in the `store` we were handed.
    let facts = pq_upgrade::responder_facts(
        &node_dest,
        crate::link_pq::PqLeg::Client,
        &state.path_table,
        store,
    );
    let send_id = item.send_id.to_string();
    let leg = crate::client_channel::ClientLeg::Upload {
        envelope,
        send_id: send_id.clone(),
        outbox_id: item.outbox_id,
    };
    match client_channel::open(
        node_dest,
        leg,
        facts,
        clock,
        my_lxmf_dest,
        transport,
        events_tx,
        state,
    )
    .await
    {
        Ok(link_id) => {
            info!(
                %send_id,
                dest = %hex::encode(recipient),
                node = %hex::encode(node_dest),
                link_id = %hex::encode(link_id),
                "P3-C.2: secure timeout → PQ offline envelope → propagation upload (PQ Link)"
            );
            emit(
                events_tx,
                NodeEvent::SendReceipt {
                    send_id,
                    status: SendStatus::Sending,
                },
            );
            true
        }
        // The queue row stays `in_flight` and comes back on the next tick: a refusal of the leg
        // buries the attempt, not the message (`PKT-F9`).
        Err(reason) => {
            info!(
                %send_id,
                node = %hex::encode(node_dest),
                ?reason,
                "P3-C.2: PQ channel to the node not raised — envelope not sent"
            );
            false
        }
    }
}

/// Pathfinder resume: the path has been resolved (an Announce for the needed destination was
/// received), so the channel post goes through the funnel (TASK-170 §7.1).
#[allow(clippy::too_many_arguments)]
async fn resume_pending_send<T: Transport>(
    clock: Clock,
    waiter: PathWaiter,
    attempt: u32,
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: &PublicIdentity,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    info!(
        send_id = %waiter.send_id,
        dest = %hex::encode(dest_hash),
        attempts = attempt + 1,
        "pathfinder resolved — resuming a channel post"
    );
    send_signed_row(
        waiter.send_id,
        waiter.outbox_id,
        dest_hash,
        recipient_pub,
        waiter.post,
        me,
        transport,
        events_tx,
        clock.unix_ms_i64(),
        state,
    )
    .await;
}

/// `PROP-DELIVERY-FANOUT-UNCAPPED`: the `transient_id`s of the envelopes that the node is
/// holding right now, in BOTH phases: a Link waiting for the upgrade (`ClientLeg::Deliver`,
/// §16.4) and the Resource started on it.
///
/// Both, not the first: the stored row is removed only by the recipient's proof, so an envelope
/// already moving as a Resource is still in the queue, and by the first phase alone it would
/// look not yet started.
fn delivery_in_flight_transient_ids(
    client_legs: &crate::client_channel::ClientLegs,
    resource_links: &HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
) -> std::collections::HashSet<Vec<u8>> {
    client_legs
        .delivering()
        .map(<[u8]>::to_vec)
        .chain(
            resource_links
                .values()
                .flat_map(|r| r.delivery_in_flight_ids().map(|t| t.to_vec())),
        )
        .collect()
}

/// Deliver the queued propagation messages to the recipient `dest_hash` (called on its
/// Announce, if this node is a propagation node).
///
/// **PQ-BODY-1 P2-A.2 (Link+Resource):** previously the envelope went out as one `DataPacket`
/// broadcast, with an optimistic `propagation_delete` straight away. This (1) did not work for
/// the PQ ver=3 envelope (the ML-KEM CT of 1568 B exceeds the single-packet MDU), and (2) lost
/// the message on the loss of one packet (delete before confirmation). Now for each envelope
/// we initiate a **direct Link** to the recipient (it is online: it sent an Announce); with
/// `LINK-PQ-DELIVERY-LEGS` (§16.4) the Link is upgraded before anything is carried, and the
/// envelope goes as a **Resource** on `Upgraded` (`client_channel`), while the stored record
/// is deleted **only on the recipient's Resource proof** (delete-on-proof). The node CANNOT
/// read the envelope (opaque `0xC0`). Dedup: we skip `transient_id`s already in flight
/// (awaiting the upgrade or `resource_links`-delivery), so that a repeat Announce does not
/// spawn duplicate Links.
///
/// `PROP-DELIVERY-FANOUT-UNCAPPED`: not the whole queue is started at once, but as many as
/// `propagation.max_concurrent_deliveries` allows. It returns **whether a held-back remainder
/// exists**: the caller keeps `delivery_backlog` by this flag and tops up the remainder on a
/// tick, without waiting for the recipient's next announce. Hence the second caller besides
/// the announce arm.
#[allow(clippy::too_many_arguments)]
async fn deliver_propagation_queue<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    clock: Clock,
    my_lxmf_dest: &Destination,
    transport: &T,
    // A snapshot of both phases, taken by the CALLER. A reference to `resource_links` cannot
    // be passed here: `ResourceLinkContext` is not `Sync` (a `Cell` inside `ProofEcho`), and
    // holding it across an `.await` would make the whole `node_loop` !`Send`. The snapshot
    // loses nothing: only this loop adds to the set, and it is the one that maintains it.
    mut in_flight: std::collections::HashSet<Vec<u8>>,
    propagation_cfg: &crate::config::PropagationConfig,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let cap = propagation_cfg.max_concurrent_deliveries;
    // `PROP-BACKLOG-TICK-REREADS-WHOLE-QUEUE`: we read not the whole queue but as many rows as
    // this iteration can use at all: the ones already in flight (the dedup below removes them)
    // + the free slots of the ceiling + ONE more, which is how the held-back remainder, for
    // whose sake the function returns a `bool`, becomes visible. Without a limit, the top-up
    // tick (500 ms) raised into memory and decrypted the bodies of the WHOLE queue of the
    // addressee, and took no more than the slots allow.
    // `max_concurrent_deliveries` = 4.
    //
    // `cap == 0`: there is no ceiling, so everything has to be taken: nothing to limit by.
    let fetch_limit = if cap == 0 {
        0
    } else {
        in_flight.len().saturating_add(cap).saturating_add(1)
    };
    let queued = match state
        .store
        .propagation_list_for_dest_limited(&dest_hash, fetch_limit)
    {
        Ok(q) if !q.is_empty() => q,
        Ok(_) => return false,
        Err(e) => {
            warn!(error = %e, "propagation_list_for_dest_limited failed");
            return false;
        }
    };
    info!(
        dest = %hex::encode(dest_hash),
        n = queued.len(),
        limit = fetch_limit,
        "propagation delivery: recipient online, initiating Link+Resource per envelope"
    );
    // `PROP-DELIVERY-FANOUT-UNCAPPED`: one set for both the dedup and the ceiling.
    //
    // Both phases of the envelope, not only the Link awaiting `LinkProof`. The former dedup
    // looked only at `pending_delivery_links`, and that was not caution but a hole: the stored
    // row is removed only by the proof, so an envelope already moving as a Resource is still in
    // `propagation_list_for_dest`, and the next announce would raise it a SECOND Link. With the
    // ceiling this would become doubly costly: the duplicate would take a slot that an unsent
    // envelope is waiting for.
    if let Some(sink) = events_tx.as_ref() {
        sink.note_prop_delivery_eligible(
            queued
                .iter()
                .filter(|entry| !in_flight.contains(&entry.transient_id))
                .count(),
        );
    }
    let mut deferred = 0u64;
    for entry in queued {
        if in_flight.contains(&entry.transient_id) {
            continue;
        }
        // `0` = no ceiling (the behaviour before the row). Otherwise the envelope waits for a
        // freed slot; the queue row meanwhile stays intact (it is removed only by
        // proof), and the top-up goes on its own tick, see `delivery_backlog`.
        if cap > 0 && in_flight.len() >= cap {
            deferred += 1;
            continue;
        }
        // `LINK-PQ-DELIVERY-LEGS` §16.4: the envelope rides a Link to the
        // recipient's `lxmf.delivery` that is upgraded before it carries
        // anything; the Resource starts on `Upgraded` (`client_channel`).
        // The recipient's key is read before the Link, so a recipient whose
        // address is not its key gets nothing, and nothing is sent.
        let facts = pq_upgrade::responder_facts(
            &dest_hash,
            crate::link_pq::PqLeg::Delivery,
            &state.path_table,
            &state.store,
        );
        let leg = crate::client_channel::ClientLeg::Deliver {
            envelope: entry.payload.clone(),
            transient_id: entry.transient_id.clone(),
            dest_hash,
        };
        let link_id = match client_channel::open(
            dest_hash,
            leg,
            facts,
            clock,
            my_lxmf_dest,
            transport,
            events_tx,
            state,
        )
        .await
        {
            Ok(link_id) => link_id,
            // Refused before any Link, and the next envelope to the same
            // recipient would be refused for the same reason: stop, and let
            // the recipient's next announce try again (§16.4 D4).
            Err(_) => return false,
        };
        in_flight.insert(entry.transient_id.clone());
        // `PROP-DELIVERY-FANOUT-UNCAPPED`: the peak is taken INSIDE the loop, not after it.
        // Outside it would coincide with the peak only while the map has no foreign entries.
        // The map is shared by all destinations, so such a coincidence would be a property
        // of the scene, not of the code.
        //
        // Two quantities, not one: `links` answers the question of the row ("how many
        // LinkRequests went out at once"), `inflight` answers the question of the ceiling
        // ("how many envelopes the node is carrying"). Merged into one number they answer
        // neither: a LinkProof comes back faster than a Resource travels, so phase 1 empties
        // while phase 2 grows.
        if let Some(sink) = events_tx.as_ref() {
            sink.note_prop_delivery_inflight(
                state.client_legs.delivering().count(),
                in_flight.len(),
            );
        }
        info!(
            dest = %hex::encode(dest_hash),
            tid = %hex::encode(&entry.transient_id),
            link_id = %hex::encode(link_id),
            "P2-A.2: propagation delivery → PQ Link initiated (Resource on Upgraded, delete-on-proof)"
        );
    }
    if deferred > 0 {
        if let Some(sink) = events_tx.as_ref() {
            sink.note_prop_delivery_deferred(deferred);
        }
        info!(
            dest = %hex::encode(dest_hash),
            deferred,
            cap,
            "PROP-DELIVERY-FANOUT-UNCAPPED: queue deeper than the ceiling — remainder waits for \
                a slot"
        );
    }
    deferred > 0
}

/// `PKT-F10d` **G6**: `app_data` for the propagation destination's announce.
///
/// Previously this carried `profile::encode`, the USER's card (name, status, ML-KEM prekey).
/// For an address to which other people's mail is uploaded these were not the right fields:
/// the client knew neither the stamp price (it took its own number from the config, and a node
/// that had raised the price silently rejected its uploads), nor whether the node stores mail
/// at all. A prekey on the propagation address is moreover pointless: envelopes are sealed
/// not to the node but to the recipient.
fn propagation_app_data(
    cfg: &crate::config::PropagationConfig,
    node_name: &str,
    clock: Clock,
) -> Vec<u8> {
    crate::pn_announce::encode(
        cfg.enabled,
        clock.unix_secs_f64().max(0.0) as u64,
        cfg.stamp_cost,
        node_name,
    )
}

// ─────────────────────── `PKT-F10d` G1: client sync ───────────────────────

/// Client leg: bring up a Link to a propagation node in order to "collect my mail".
///
/// The direction here is the reverse of the push: the **client** initiates the Link, so the
/// node does not need a path to the recipient. Exactly this was the price of G1: a recipient
/// that the node could not reach (its LR is lost, it sits behind a one-way channel) received
/// nothing stored at all, although it could have been uploaded to.
async fn begin_propagation_sync<T: Transport>(
    clock: Clock,
    my_lxmf_dest: &Destination,
    propagation_cfg: &crate::config::PropagationConfig,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    // `PROPAGATION-SYNC-UNREACHABLE-FROM-APP`: the gate lives HERE, not only at the caller.
    // The function has several callers (the manual `NodeCommand::SyncPropagation`, the
    // auto-trigger on `AnnounceReceived`, and with `BOOT-SYNC-FAILURE-NEVER-RETRIED` also the
    // retry from `on_sync_debt`), and the function itself had no gate. A regression caught by
    // a run of `propagation_pull_e2e.rs` when the gate was moved only to the new call site: the
    // auto-trigger brought up the first Link on Announce, and the manual command of the same
    // test brought up a SECOND one. The test
    // `a_queue_deeper_than_one_response_is_drained_by_a_single_sync`
    // saw `[(16,16),(16,16),(2,2),(2,2)]` instead of `[(16,16),(2,2)]` (two independent sync
    // rounds instead of one).
    //
    // `LINK-PQ-ALL-LEGS`: the first half of the gate moved from `pending_sync_links` to
    // `client_legs` together with the wait itself: the leg now waits not for `LinkProof` but
    // for the upgrade. The question is the same, "is a round already under way?", and the
    // price of the second one grew from 212 B to 16.5 KB.
    if state.client_legs.is_syncing() || !state.sync_links.is_empty() {
        debug!("PKT-F10d G1: sync to the propagation node already running, not starting a second");
        return;
    }
    let no_node = |reason: &str| {
        emit(
            events_tx,
            NodeEvent::PropagationSyncState {
                status: crate::events::PropagationSyncStatus::NoNode {
                    reason: reason.to_string(),
                },
            },
        );
    };
    let Some(node_dest) = propagation_cfg.node_dest() else {
        no_node("propagation.node_dest_hex not set");
        return;
    };
    // There is no path to the node: its announce has not been heard yet. We do NOT send a
    // path request from here: we have neither the node's identity nor a reason to think it
    // exists at all. G6: the node could have declared that it no longer stores mail; going
    // to it means spending air on a certain refusal.
    let node_known = match state.path_table.get(&node_dest) {
        None => {
            no_node("path to the propagation node unknown (no card for it)");
            return;
        }
        Some(entry) => crate::pn_announce::decode(&entry.app_data).map(|pn| pn.enabled),
    };
    if node_known == Some(false) {
        no_node("node announced it does not store mail (PN app_data enabled=false)");
        return;
    }
    // `LINK-PQ-ALL-LEGS` (decision 2026-09-19): fail-closed. Collecting mail is the
    // `LINKIDENTIFY` key to the mailbox, plus the list and the bodies, that is, the content
    // and the metadata at once, and this leg no longer relies on a classic Link. The node's
    // key and the wait deadline are read BEFORE `&mut state`: both values are owned, and the
    // shared borrow ends here.
    let facts = pq_upgrade::responder_facts(
        &node_dest,
        crate::link_pq::PqLeg::Client,
        &state.path_table,
        &state.store,
    );
    let response_wait = crate::link_budget::link_proof_wait(
        RESOURCE_LINK_TTL_BASE,
        crate::link_budget::hops_to(&node_dest, Some(&state.path_table), Some(&state.store)),
    );
    // From here on the sync is owed until the node says there is no more.
    state.sync_debt.started();
    let leg = crate::client_channel::ClientLeg::Sync {
        my_dest: my_lxmf_dest.hash,
        node: node_dest,
        response_wait,
    };
    match client_channel::open(
        node_dest,
        leg,
        facts,
        clock,
        my_lxmf_dest,
        transport,
        events_tx,
        state,
    )
    .await
    {
        Ok(link_id) => {
            info!(
                node = %hex::encode(node_dest),
                link_id = %hex::encode(link_id),
                "PKT-F10d G1: sync Link to the propagation node initiated (PQ, fail-closed)"
            );
            emit(
                events_tx,
                NodeEvent::PropagationSyncState {
                    status: crate::events::PropagationSyncStatus::Linking,
                },
            );
        }
        // A node whose address is not bound to its ML-DSA key does not hand over its mail at
        // all: `PROP-NODE-KEY-TOFU` is a refusal here, not a bundle fetch.
        Err(reason) => no_node(&format!("PQ upgrade to the node impossible: {reason:?}")),
    }
}

/// Send a `/get` request over the live sync Link and remember its `request_id`.
/// Returns `false` if the Link is already gone (the key cannot be obtained).
async fn send_sync_request<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    req: &crate::propagation_sync::SyncRequest,
    transport: &T,
    clock: Clock,
    state: &mut NodeLoopState,
) -> bool {
    let (Some(dk), Some(session)) = (
        state.link_registry.derived_key(&link_id),
        state.link_registry.get(&link_id),
    ) else {
        return false;
    };
    let (pkt, request_id) = crate::link_state::build_request_packet(
        link_id,
        &dk,
        session.role.tx_dir(),
        clock.unix_secs_f64(),
        crate::propagation_sync::sync_path_hash(),
        Some(req.encode()),
    );
    transport.broadcast(pkt.to_bytes()).await;
    if let Some(sync_state) = state.sync_links.get_mut(&link_id) {
        sync_state.awaiting = request_id;
        // `PKT-F10d-G1-SYNC-NO-TIMEOUT`: the wait window is counted from the moment the request
        // leaves, not from the Link coming up. Otherwise the second phase (the bodies) would get
        // the budget already spent by the first.
        sync_state.awaiting_since = tokio::time::Instant::now();
        // `SYNC-IDENTIFY-RETRY`: we remember the request that went out. If the answer is
        // `NoIdentity`, it is THAT request that must be repeated, not the list and the bodies
        // from scratch.
        sync_state.last_request = Some(req.clone());
    }
    true
}

/// Node: check that the declared address belongs to the one who named itself via
/// `LINKIDENTIFY`.
///
/// The `dest_hash` in the request is itself a **claim**. The address cannot be derived from the
/// proven 64 bytes (`X25519 ‖ Ed25519`): the address of a PQ-bound identity is computed TOGETHER
/// with the ML-DSA key, which is not in `LINKIDENTIFY` (the same boundary as
/// `PropagationGate::for_uploader`). Hence the link "address ↔ key set" is taken from where its
/// author signed it, from the author's card: a live `path_table` record or its `known_dest`
/// snapshot. This is the same `RNS.Identity.recall` that `message_get_request` uses in LXMF,
/// except that for us it is also mandatory because of the address width.
///
/// The price is stated honestly: a client whose card the node has never heard will get
/// [`crate::propagation_sync::SyncStatus::NotFound`] and must announce itself first. Reachability
/// in the other direction is not required for this: the card goes from the client outward, in
/// the same direction as its Link.
///
/// `LINK-PQ-UPGRADE` §5.4: on an upgraded Link `verified_peer_address` is the
/// address the upgrade proved, and the mailbox is checked against it rather
/// than against a visiting card.
fn authorize_sync_dest(
    claimed: [u8; ADDRESS_LEN],
    verified_identity: Option<[u8; 64]>,
    verified_peer_address: Option<[u8; ADDRESS_LEN]>,
    path_table: &PathTable,
    store: &min_store::Store,
    gate: &crate::propagation::PropagationGate,
) -> crate::propagation_sync::SyncStatus {
    use crate::propagation_sync::SyncStatus;
    let Some(proven) = verified_identity else {
        return SyncStatus::NoIdentity;
    };
    // `PROP-NO-ADMISSION-NO-THROTTLE`: a private node hands its mail only to admitted senders.
    // This is checked before address ownership: "you are not admitted here" is a separate
    // reason from "this address is not yours", and it is fixed by the list, not by an announce.
    if !gate.admits_sync(verified_identity) {
        return SyncStatus::NoAccess;
    }
    if let Some(proved) = verified_peer_address {
        return if claimed == proved {
            SyncStatus::Ok
        } else {
            SyncStatus::NoAccess
        };
    }
    let known: Option<[u8; 64]> = path_table
        .get(&claimed)
        .map(|e| e.public_identity.to_bytes())
        .or_else(|| {
            store
                .known_dest_get(claimed)
                .ok()
                .flatten()
                .and_then(|kd| PublicIdentity::from_stored_bytes(&kd.identity_pub).ok())
                .map(|id| id.to_bytes())
        });
    match known {
        None => SyncStatus::NotFound,
        Some(core) if core == proven => SyncStatus::Ok,
        Some(_) => SyncStatus::NoAccess,
    }
}

/// Node: serve a client's `/get` request.
///
/// The bodies are **not** sent in the RESPONSE: an envelope weighs kilobytes (ML-KEM ct), and
/// the response is one packet. Each requested envelope goes out as a separate **Resource over
/// the same Link** via [`ResourceLinkContext::start_send_delivery`], and the stored record is
/// deleted by its proof: the same delete-on-proof as for the push (`P2-A.2`). Hence there is
/// no separate `haves` phase (LXMF `:1450-1463`): the acknowledgement already exists at the
/// transport level.
async fn serve_sync_request<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    request_id: [u8; min_packet::request::TRUNCATED_HASH_LEN],
    req: &min_packet::request::Request,
    transport: &T,
    gate: &crate::propagation::PropagationGate,
    now: f64,
    state: &mut NodeLoopState,
) {
    let link_registry = &state.link_registry;
    let resource_links = &mut state.resource_links;
    // `&mut` for the same reason as `begin_propagation_sync`: `&Store` is not `Send`.
    let store = &mut state.store;
    let path_table = &state.path_table;
    // `SYNC-REJECTS-DO-NOT-FEED-THROTTLE`: `&mut`, because this leg not only reads the counter
    // but feeds it. Otherwise the operator's only lever on the frequency of `/get` would not
    // act at all.
    let throttle = &mut state.propagation_throttle;
    use crate::propagation_sync::{
        SyncEntry, SyncOp, SyncRequest, SyncResponse, SyncStatus, MAX_SYNC_IDS, TRANSIENT_ID_LEN,
    };

    let (Some(dk), Some(session)) = (
        link_registry.derived_key(&link_id),
        link_registry.get(&link_id),
    ) else {
        return;
    };
    let dir = session.role.tx_dir();
    let our_role = session.role;
    let payload = req.data.clone().unwrap_or_default();
    // Identity is needed before parsing: an unparseable payload is also a refusal, and the
    // counter must see it on a par with the rest.
    let vi = link_registry.verified_identity(&link_id);
    let peer_address = link_registry.verified_peer(&link_id).map(|p| p.address);

    let respond = |resp: SyncResponse| {
        crate::link_state::build_response_packet(link_id, &dk, dir, request_id, Some(resp.encode()))
    };

    let parsed = match SyncRequest::decode(&payload) {
        Ok(p) => p,
        Err(e) => {
            warn!(link_id = %hex::encode(link_id), error = %e,
                "PKT-F10d G1: /get payload not parsed");
            throttle.record_reject(vi, now);
            let op = SyncRequest::peek_op(&payload).unwrap_or(SyncOp::List);
            transport
                .broadcast(respond(SyncResponse::error(op, SyncStatus::InvalidData)).to_bytes())
                .await;
            return;
        }
    };

    // `PROP-NO-ADMISSION-NO-THROTTLE`: a throttled identity is also answered by sync with
    // `0xF6` (by the same counter that the push refusals feed). The `Throttled` refusal itself
    // does NOT feed the counter: it is not about a new attempt to get through, but about a
    // verdict already issued.
    if throttle.is_throttled(vi, now) {
        warn!(
            link_id = %hex::encode(link_id),
            "PROP throttle: /get rejected — identity temporarily limited"
        );
        transport
            .broadcast(respond(SyncResponse::error(parsed.op, SyncStatus::Throttled)).to_bytes())
            .await;
        return;
    }

    let auth = authorize_sync_dest(parsed.dest_hash, vi, peer_address, path_table, store, gate);
    if auth != SyncStatus::Ok {
        warn!(
            link_id = %hex::encode(link_id),
            dest = %hex::encode(parsed.dest_hash),
            status = ?auth,
            "PKT-F10d G1: /get rejected — address ownership not proven"
        );
        throttle.record_reject(vi, now);
        transport
            .broadcast(respond(SyncResponse::error(parsed.op, auth)).to_bytes())
            .await;
        return;
    }

    match parsed.op {
        SyncOp::List => {
            // `PKT-F10d-G1-SYNC-CAP`: what is already flying over this Link does not get into the
            // next page. Only the proof removes the row, and the list is sorted by size. Without
            // this filter a repeated `List` would return the SAME 16 records, and the continuation
            // of the sync would be stuck on the first page.
            let in_flight: std::collections::HashSet<Vec<u8>> = resource_links
                .get(&link_id)
                .map(|rctx| rctx.delivery_in_flight_ids().map(|t| t.to_vec()).collect())
                .unwrap_or_default();
            // Ask for more `in_flight`: only they can be filtered out, and then a full page will
            // still be filled if the queue is deeper.
            let fetch_limit = MAX_SYNC_IDS.saturating_add(in_flight.len());
            let index = match store.propagation_index_for_dest(
                &parsed.dest_hash,
                TRANSIENT_ID_LEN,
                fetch_limit,
            ) {
                Ok(i) => i,
                Err(e) => {
                    warn!(error = %e, "PKT-F10d G1: propagation_index_for_dest failed");
                    transport
                        .broadcast(
                            respond(SyncResponse::error(SyncOp::List, SyncStatus::InvalidData))
                                .to_bytes(),
                        )
                        .await;
                    return;
                }
            };
            if index.skipped_foreign_width > 0 {
                // After the cutover `0026_propagation_transient_id_cutover` there must be no such
                // rows at all: a non-zero value means a new producer of a foreign width appeared
                // (`PROP-SYNC-LEGACY-TID`).
                warn!(
                    skipped = index.skipped_foreign_width,
                    "PKT-F10d G1: queue rows with a foreign transient_id width — sync does not \
                        address them"
                );
            }
            let entries: Vec<SyncEntry> = index
                .entries
                .iter()
                .filter(|(tid, _)| !in_flight.contains(tid))
                .filter_map(|(tid, size)| {
                    Some(SyncEntry {
                        transient_id: <[u8; TRANSIENT_ID_LEN]>::try_from(tid.as_slice()).ok()?,
                        size: (*size).clamp(0, u32::MAX as i64) as u32,
                    })
                })
                .take(MAX_SYNC_IDS)
                .collect();
            info!(
                link_id = %hex::encode(link_id),
                dest = %hex::encode(parsed.dest_hash),
                n = entries.len(),
                in_flight = in_flight.len(),
                "PKT-F10d G1: /get list handed to the client"
            );
            transport
                .broadcast(respond(SyncResponse::list(entries)).to_bytes())
                .await;
        }
        SyncOp::Want => {
            // `PROP-SYNC-WANT-RESTARTS-BODIES`: a mirror of the filter from the `List` arm, which
            // was
            // missing here. The stored row is removed only by the proof, so the envelope stays
            // available indefinitely, and every repeated `want` for the same `transient_id` opened
            // ONE MORE transfer under a new `rhash`: a copy of the envelope and its bz2 stream in
            // `self.outgoing` (there is no cap there) live until `TxTick::Failed`, that is, a whole
            // retry cycle. A request for 16 ids weighs ~92 B and raised up to 16 transfers of
            // ~1 MiB each.
            let in_flight: std::collections::HashSet<Vec<u8>> = resource_links
                .get(&link_id)
                .map(|rctx| rctx.delivery_in_flight_ids().map(|t| t.to_vec()).collect())
                .unwrap_or_default();
            let mut to_send: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            for tid in &parsed.want {
                if in_flight.contains(tid.as_slice()) {
                    tracing::debug!(
                        tid = %hex::encode(tid),
                        "PKT-F10d G1: envelope already flying over this Link — not queuing a \
                            repeat"
                    );
                    continue;
                }
                match store.propagation_get_for_dest(tid, &parsed.dest_hash) {
                    Ok(Some(envelope)) => to_send.push((tid.to_vec(), envelope)),
                    Ok(None) => tracing::debug!(
                        tid = %hex::encode(tid),
                        "PKT-F10d G1: requested envelope absent (or foreign)"
                    ),
                    Err(e) => warn!(error = %e, "PKT-F10d G1: propagation_get_for_dest failed"),
                }
            }
            // The response goes out BEFORE the bodies: the client needs to know how long to wait,
            // and the Resource ADVs after it are already the transfer itself.
            transport
                .broadcast(respond(SyncResponse::accepted(to_send.len() as u16)).to_bytes())
                .await;

            let rctx = resource_links
                .entry(link_id)
                .or_insert_with(|| ResourceLinkContext::new(dk, link_id, our_role));
            rctx.set_rtt(link_registry.rtt(&link_id));
            for (tid, envelope) in to_send {
                match rctx.start_send_delivery(&envelope, &random4(), &random4(), tid.clone()) {
                    Ok(Some((ctx, adv))) => {
                        let pkt = DataPacket::new_for_link(link_id, adv, ctx);
                        transport.broadcast(pkt.to_bytes()).await;
                        info!(
                            link_id = %hex::encode(link_id),
                            tid = %hex::encode(&tid),
                            "PKT-F10d G1: envelope handed over on client request (Resource, \
                                delete-on-proof)"
                        );
                    }
                    // RES-OUTGOING-NOT-SERIALIZED measurement: the Link is busy, the envelope
                    // was queued at rctx and starts on its own at the next tick, not a failure.
                    Ok(None) => tracing::debug!(
                        tid = %hex::encode(&tid),
                        "PKT-F10d G1: start_send_delivery deferred (serialize_outgoing, Link busy)"
                    ),
                    Err(e) => warn!(error = %e, tid = %hex::encode(&tid),
                        "PKT-F10d G1: start_send_delivery on the sync Link did not assemble"),
                }
            }
        }
    }
}

/// Client: advance the sync from the RESPONSE that arrived.
async fn advance_sync_response<T: Transport>(
    link_id: [u8; min_packet::LINK_ID_LEN],
    resp: &min_packet::request::Response,
    transport: &T,
    events_tx: &Option<EventSink>,
    clock: Clock,
    me: &PrivateIdentity,
    state: &mut NodeLoopState,
) {
    use crate::events::PropagationSyncStatus;
    use crate::propagation_sync::{
        SyncOp, SyncRequest, SyncResponse, SyncStatus, MAX_SYNC_IDS, MAX_SYNC_ROUNDS,
    };

    let Some(sync_state) = state.sync_links.get(&link_id) else {
        return;
    };
    if resp.request_id != sync_state.awaiting {
        // A late answer to the previous phase: without this check it would restart the sync from
        // the beginning (and so on in a loop).
        tracing::debug!(
            link_id = %hex::encode(link_id),
            "PKT-F10d G1: RESPONSE with a foreign request_id — drop"
        );
        return;
    }
    let my_dest = sync_state.my_dest;
    // `SYNC-IDENTIFY-RETRY`: taken BEFORE any `&mut state` below, the same idiom as `my_dest`
    // above.
    let identify_retried = sync_state.identify_retried;
    let last_request = sync_state.last_request.clone();
    let fail = |reason: String| NodeEvent::PropagationSyncState {
        status: PropagationSyncStatus::Failed { reason },
    };

    let decoded = resp
        .response
        .as_deref()
        .ok_or_else(|| "node replied with an empty body".to_string())
        .and_then(|b| SyncResponse::decode(b).map_err(|e| e.to_string()));
    let parsed = match decoded {
        Ok(p) => p,
        Err(reason) => {
            state.sync_links.remove(&link_id);
            emit(events_tx, fail(reason));
            return;
        }
    };
    if parsed.status != SyncStatus::Ok {
        // `SYNC-IDENTIFY-RETRY`: `NoIdentity` is not a refusal by the node but the loss of OUR
        // OWN LINKIDENTIFY on the wire (the node cannot verify ownership of the address, because
        // it has learned nothing about us). The narrow cure is an idempotent resend: identify on
        // the same Link plus a repeat of THE SAME `SyncRequest`, not a replay of the sync from the
        // beginning. Exactly once: a second `NoIdentity` in a row is no longer packet loss
        // (identify went out, the node honestly did not acknowledge it), and the ordinary
        // `Failed` remains there.
        if parsed.status == SyncStatus::NoIdentity && !identify_retried {
            if let (Some(dk), Some(req)) = (state.link_registry.derived_key(&link_id), last_request)
            {
                match crate::link_state::build_identify_packet(link_id, &dk, me) {
                    Ok(pkt) => {
                        transport.broadcast(pkt.to_bytes()).await;
                        if let Some(sync_state) = state.sync_links.get_mut(&link_id) {
                            sync_state.identify_retried = true;
                        }
                        if send_sync_request(link_id, &req, transport, clock, state).await {
                            info!(
                                link_id = %hex::encode(link_id),
                                "SYNC-IDENTIFY-RETRY: LINKIDENTIFY lost, re-sent, sync retried"
                            );
                            return;
                        }
                        state.sync_links.remove(&link_id);
                        emit(
                            events_tx,
                            fail("Link vanished before the repeated request".into()),
                        );
                        return;
                    }
                    Err(e) => warn!(error = %e,
                        "SYNC-IDENTIFY-RETRY: build_identify_packet failed — an honest Failed"),
                }
            }
        }
        // `PKT-F10d-G1-NOTFOUND`: what goes OUT is an ACTION, not the name of the variant.
        // `NotFound` read in the UI as "a refusal without a reason", although the reason is known
        // exactly and is cured by an announce. The machine name stays in the log.
        warn!(
            link_id = %hex::encode(link_id),
            status = ?parsed.status,
            "PKT-F10d G1: node refused the sync"
        );
        state.sync_links.remove(&link_id);
        emit(events_tx, fail(parsed.status.reason().to_string()));
        return;
    }

    match parsed.op {
        SyncOp::List => {
            let available = parsed.entries.len() as u32;
            // A FULL page is the only signal of "possibly there is more": the wire has no field
            // for "how many are left" (see `MAX_SYNC_ROUNDS`).
            let page_was_full = parsed.entries.len() >= MAX_SYNC_IDS;
            let (want, is_continuation): (Vec<_>, bool) = {
                let Some(sync_state) = state.sync_links.get(&link_id) else {
                    return;
                };
                (
                    parsed
                        .entries
                        .iter()
                        .map(|e| e.transient_id)
                        .filter(|tid| !sync_state.requested.contains(tid))
                        .take(MAX_SYNC_IDS)
                        .collect(),
                    sync_state.list_rounds > 0,
                )
            };
            if want.is_empty() {
                // Either the queue is empty, or the node repeated a page already requested (an old
                // node does not exclude what is in flight). In both cases there is nothing to ask
                // for, and the sync is finished at this point.
                state.sync_links.remove(&link_id);
                state.sync_debt.finished();
                // An empty CONTINUATION page is an artifact of the protocol, not news: it arrives
                // exactly when the queue depth is a multiple of the page ceiling, and "0 available"
                // would appear in the UI right after the mail was collected successfully. The FIRST
                // page with the same zero is genuine news ("nothing for you").
                if is_continuation && available == 0 {
                    return;
                }
                emit(
                    events_tx,
                    NodeEvent::PropagationSyncState {
                        status: PropagationSyncStatus::Offered {
                            available,
                            wanted: 0,
                        },
                    },
                );
                return;
            }
            let wanted = want.len() as u32;
            let req = SyncRequest::want(my_dest, want);
            if !send_sync_request(link_id, &req, transport, clock, state).await {
                state.sync_links.remove(&link_id);
                emit(
                    events_tx,
                    fail("Link vanished before the bodies request".into()),
                );
                return;
            }
            if let Some(sync_state) = state.sync_links.get_mut(&link_id) {
                // Remember exactly what went out on the wire (`SyncRequest::want` cuts to its own
                // ceiling itself); otherwise the client would count as requested what it did not
                // ask
                // for.
                //
                // An honest boundary: if the node could not hand over part of the page
                // (`start_send_delivery` did not assemble, the row was already deleted), those ids
                // are
                // no longer requested in THIS sync. Which ones exactly cannot be said: the reply to
                // `want` carries only a counter (`accepted`), without a list. A blind reset of the
                // whole
                // page against a node that does not exclude what is in flight would mean a repeat
                // request for bodies already on their way. What was not handed over will go in the
                // next sync.
                sync_state.requested.extend(req.want.iter().copied());
                sync_state.more_expected = page_was_full;
            }
            info!(
                available,
                wanted, page_was_full, "PKT-F10d G1: list received → bodies requested"
            );
            emit(
                events_tx,
                NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Offered { available, wanted },
                },
            );
        }
        SyncOp::Want => {
            info!(
                accepted = parsed.accepted,
                "PKT-F10d G1: node accepted the body request — waiting for Resource"
            );
            // `PKT-F10d-G1-SYNC-CAP`: the bodies are already travelling as Resources and will
            // become
            // ordinary `LxmfReceived`. If the previous page was full, the queue on the node has not
            // ended here: we ask for the next page over the same Link, rather than leaving the rest
            // for the next call of the sync.
            //
            // An honest boundary: the next page is requested by the reply to `want`, NOT by the
            // arrival
            // of the bodies, because there is nothing to wait for them with: an incoming Resource
            // has
            // no `transient_id` written on it. So the page request shares the Link with the
            // transfers of
            // the previous page, and on a slow interface a delayed RESPONSE will hit the common
            // window
            // `response_wait` (the same one that waited for LinkProof): the sync will say `Failed`,
            // although
            // the bodies that have already arrived will remain. How many transfers may fly at the
            // same
            // time is limited by [`MAX_SYNC_ROUNDS`].
            let (more, rounds) = match state.sync_links.get(&link_id) {
                Some(sync_state) => (sync_state.more_expected, sync_state.list_rounds),
                None => return,
            };
            if !more {
                state.sync_links.remove(&link_id);
                state.sync_debt.finished();
                return;
            }
            if rounds >= MAX_SYNC_ROUNDS {
                warn!(
                    rounds,
                    cap = MAX_SYNC_ROUNDS,
                    "PKT-F10d G1: page ceiling of one sync — the remainder will be taken by the \
                        continuation"
                );
                state.sync_links.remove(&link_id);
                state.sync_debt.cut_by_cap(tokio::time::Instant::now());
                return;
            }
            // The page count is kept HERE, where a page is actually requested, and not in the List
            // arm.
            // The leg is selected by `op` from the node's REPLY, that is, by a field the node fills
            // in
            // itself: a node that answers `op=Want` also to a list would keep the client in this
            // leg with a
            // counter stuck at zero forever, and the continuation would become endless.
            if let Some(sync_state) = state.sync_links.get_mut(&link_id) {
                sync_state.list_rounds = sync_state.list_rounds.saturating_add(1);
            }
            let req = SyncRequest::list(my_dest);
            if !send_sync_request(link_id, &req, transport, clock, state).await {
                state.sync_links.remove(&link_id);
                emit(
                    events_tx,
                    fail("Link vanished before the next page request".into()),
                );
                return;
            }
            info!(rounds, "PKT-F10d G1: page was full → next one requested");
            emit(
                events_tx,
                NodeEvent::PropagationSyncState {
                    status: PropagationSyncStatus::Requested,
                },
            );
        }
    }
}

/// Note an outgoing packet in `proof_index`.
fn record_outgoing_lxmf(
    outbox_id: i64,
    dest_hash: [u8; ADDRESS_LEN],
    packet_hash: [u8; 16],
    store: &mut min_store::Store,
    now_ms: i64,
) {
    if let Err(e) = store.proof_record_outgoing(packet_hash, outbox_id, dest_hash, now_ms) {
        warn!(error = %e, outbox_id, "proof_record_outgoing failed");
    }
}

/// `PKT-F12-mtu-policy`: the common tail of receiving a decrypted 1-1 body, the same for BOTH
/// secure paths: the single packet (`DecryptedApp` on `CONTEXT_RATCHET`) and a Resource over the
/// same secure Link.
///
/// Factored out not for beauty's sake. The paths differ exactly in transport; everything that
/// follows decryption (delivery acknowledgement, channel relay, group metadata, spooling while
/// the DEK is locked) must match. A second inline copy would diverge from the first at the next
/// edit, and would diverge silently.
///
/// `rhash_hex` is `Some` only on the Resource leg (the UI matches the receive progress bar
/// against `ResourceReceiveProgress`); the single packet has none.
///
/// The ACK is not sent here but accumulated in `pending_acks`: `encrypt_app` requires an owned
/// `store`/`registry`, and at both call sites they are occupied by the walk over actions.
#[allow(clippy::too_many_arguments)]
async fn ingest_secure_app_body<T: Transport>(
    clock: Clock,
    plaintext: &[u8],
    peer_dest: [u8; ADDRESS_LEN],
    rhash_hex: Option<String>,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    pending_acks: &mut Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])>,
    state: &mut NodeLoopState,
) {
    let path_table = &state.path_table;
    let store = &mut state.store;
    let group_registry = &mut state.group_registry;
    let blocked_sends = &mut state.blocked_sends;
    let background_delivery = state.background_delivery;
    // MSGR-DELIVERY: the hash of exactly that signed wire which the sender hashed.
    let msg_hash = min_identity::truncated_hash(plaintext);
    let Some(lxmf) = crate::handlers::ingest_link_lxmf(
        clock,
        plaintext,
        path_table,
        Some(store),
        me,
        background_delivery,
        rhash_hex,
    ) else {
        return;
    };
    // `A5-OPPORTUNISTIC-HOLD-LIMITS`: this must not happen on the secure path: a session is raised
    // only after the peer is bound (A4). But "must not" and "does not" are different claims. We do
    // not hand an unverifiable outcome upward (an empty bubble), and we do not drop it silently: if
    // it got here, an invariant is broken, not the message.
    if lxmf.needs_bundle {
        warn!(
            peer = %hex::encode(peer_dest),
            "A5-HOLD: secure path handed over an unverifiable sender — A4 invariant broken, \
                message NOT accepted"
        );
        return;
    }
    // MSGR-DELIVERY (SIM-FIND-8): the message landed on disk (the inbox or the sealed spool while
    // the DEK is locked) ⇒ we acknowledge it. Conditions: the body is non-empty (meta — read,
    // react,
    // typing — does not sit in the sender's queue), the signature is verified, and this is not the
    // ACK itself (otherwise an acknowledgement loop).
    let is_body = !(lxmf.content.is_empty() && lxmf.title.is_empty());
    if is_body && lxmf.verified && lxmf.delivery_ack.is_none() {
        pending_acks.push((peer_dest, msg_hash));
    }
    let relay_copies = prepare_relay_copies(clock, &lxmf, store, me);
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resource_links,
        &mut state.pairs,
    );
    let consumed = handle_incoming_group_meta_pushing(
        clock,
        events_tx,
        me,
        transport,
        &lxmf,
        &mut GroupMetaCtx {
            store: &mut *store,
            path_table,
            group_registry: &mut *group_registry,
            blocked_sends: &mut *blocked_sends,
            background_delivery,
            from_storage_node: false,
        },
        &mut push,
    )
    .await;
    if !consumed {
        // FT-net4 bug-2/7: spooled (locked DEK, background) ⇒ a notification instead of
        // `LxmfReceived` (the drain emits it on unlock).
        if let Some(src) = lxmf.spooled_sender {
            emit(
                events_tx,
                NodeEvent::BackgroundMessageSpooled { source_hash: src },
            );
        } else {
            emit_lxmf_or_apply_receipt(clock, events_tx, store, me, lxmf);
        }
    }
    send_relay_copies(
        relay_copies,
        me,
        transport,
        events_tx,
        clock.unix_ms_i64(),
        store,
        blocked_sends,
        &mut push,
    )
    .await;
}

/// MSGR-GROUP G-S1: if an incoming channel post contains `rel_from`, and we are the owner of
/// the corresponding roster, we re-fan the post out to the remaining members (except self and
/// `rel_from`).
///
/// `CHANNEL-RELAY-TRUSTS-CLAIMED-AUTHOR`: the previous revision of this header claimed that
/// sender-verify had already been done above and only the membership check remained here. The
/// first half is wrong: the `source_hash` of the signer comes up, but `rel_from` is set by the
/// sender itself (`min-lxmf/src/build.rs`), and the function did not compare them: the count of
/// `source_hash` in its body was **0**. The comparison is now here, and it stands BEFORE the
/// fan-out.
/// SYNC phase of the relay: prepare the copies for distribution. The store is `!Send`, so
/// everything that needs a reference to it is done before the `.await`.
fn prepare_relay_copies(
    clock: Clock,
    lxmf: &crate::events::LxmfOutcome,
    store: &min_store::Store,
    me: &PrivateIdentity,
) -> Vec<RelayCopy> {
    // The author check below: `source_hash` is proven by the signature. For an unverified
    // outcome, `LxmfOutcome::from_parsed` zeroes both `channel_id` and `relayed_from` (SEC-5), so
    // today it does not reach here at all, but the invariant on which the attribution rests is
    // named here, not in a comment on a neighbouring module.
    if !lxmf.verified {
        return Vec::new();
    }
    let Some(roster_id_hex) = lxmf.channel_id.as_deref() else {
        return Vec::new();
    };
    let Some(rel_from_hex) = lxmf.relayed_from.as_deref() else {
        return Vec::new();
    };
    if roster_id_hex.len() != 32 || rel_from_hex.len() != 64 {
        return Vec::new();
    }
    let mut rid = [0u8; 16];
    if hex::decode_to_slice(roster_id_hex, &mut rid).is_err() {
        return Vec::new();
    }
    let me_identity = me.public().to_bytes();
    let row = match store.roster_get(&rid) {
        Ok(Some(r)) => r,
        _ => return Vec::new(),
    };
    // S8c: owner_identity is stored as a 2016 B hybrid; the membership match goes by the core
    // prefix [..64] (stable in the 64 B core and the 2016 B hybrid). Addressing is separate, by
    // the full hybrid (see the relay loop below).
    if row.owner_identity.get(..64) != Some(&me_identity[..]) {
        return Vec::new();
    }
    // rel_from = the 32 B Ed25519 verifying key of the author (REL_FROM_HEX_LEN=64 hex, guard
    // above).
    // The membership match goes by the Ed25519 half of member_identity
    // (core-layout = X25519[0..32] || Ed25519[32..64]); Ed25519-pub
    // uniquely identifies a member.
    let mut rel_from_bytes = [0u8; 32];
    if hex::decode_to_slice(rel_from_hex, &mut rel_from_bytes).is_err() {
        return Vec::new();
    }
    let members = match store.roster_list_members(&rid) {
        Ok(m) => m,
        Err(e) => {
            warn!(error = %e, "relay: roster_list_members failed");
            return Vec::new();
        }
    };
    // rel_from must be a real member (forgery protection). We compare the 32 B Ed25519 against
    // the Ed25519 half of member_identity ([32..64] of the core).
    let Some(author_member) = members
        .iter()
        .find(|m| m.member_identity.get(32..64) == Some(&rel_from_bytes[..]))
    else {
        warn!(roster = %roster_id_hex, "relay: rel_from ∉ members — drop");
        return Vec::new();
    };
    // `CHANNEL-RELAY-TRUSTS-CLAIMED-AUTHOR`: the check above answers the question "does such an
    // author exist", not "is it he who sent this", and nobody asked the second. The message itself
    // names the author, and it was signed by the one whose `source_hash` is in the wire; the owner,
    // however, rebuilt the post with HIS signature (`build_channel_post_relayed`) under a foreign
    // attribution and distributed it to all members. So any member could impersonate any other, and
    // moderation (`roster_is_blocked`) was bypassed by changing the claimed author.
    //
    // The author's address is derived from the same `member_identity` by which the fan-out
    // addressing is built below, so neither path_table nor the Store is needed for the comparison.
    let author_delivery =
        min_identity::PublicIdentity::from_hybrid_bytes(&author_member.member_identity)
            .ok()
            .and_then(|p| min_identity::Destination::single_input(&p, "lxmf", &["delivery"]).ok())
            .map(|d| d.hash);
    if author_delivery != Some(lxmf.source_hash) {
        warn!(
            roster = %roster_id_hex,
            source = %hex::encode(lxmf.source_hash),
            "relay: the claimed author did not sign this message — drop"
        );
        return Vec::new();
    }
    // A-S4-group-wire S3 (D4): owner-only moderation of the channel. If the author is blocked in
    // this roster, we do NOT relay the post (the block check comes BEFORE the re-fan-out). A read
    // error of the block table ⇒ fail-closed drop (like the other store errors in this function).
    match store.roster_is_blocked(&rid, &rel_from_bytes) {
        Ok(true) => {
            warn!(roster = %roster_id_hex, "relay: author blocked by the owner — drop");
            return Vec::new();
        }
        Ok(false) => {}
        Err(e) => {
            warn!(error = %e, "relay: roster_is_blocked failed — drop");
            return Vec::new();
        }
    }
    let timestamp = clock.unix_secs_f64();

    let mut out = Vec::new();
    for member in members {
        // We skip ourselves (the owner, 64 B core) and the author (rel_from, 32 B Ed25519 against
        // [32..64]): we do not relay the post to them.
        if member.member_identity.get(..64) == Some(&me_identity[..])
            || member.member_identity.get(32..64) == Some(&rel_from_bytes[..])
        {
            continue;
        }
        // S8c: member_identity = hybrid (2016 B) ⇒ BOUND ⇒ dest = the binding address on which
        // the member actually listens.
        let member_pub =
            match min_identity::PublicIdentity::from_hybrid_bytes(&member.member_identity) {
                Ok(p) => p,
                Err(e) => {
                    warn!(error = %e, "relay: member identity invalid");
                    continue;
                }
            };
        let dest = match min_identity::Destination::single_input(&member_pub, "lxmf", &["delivery"])
        {
            Ok(d) => d,
            Err(e) => {
                warn!(error = %e, "relay: dest build failed");
                continue;
            }
        };
        let lxmf_bytes = min_lxmf::build_channel_post_relayed(
            me,
            dest.hash,
            timestamp,
            &lxmf.content,
            roster_id_hex,
            rel_from_hex,
        );
        out.push(RelayCopy {
            dest: dest.hash,
            identity: member_pub,
            wire: lxmf_bytes,
        });
    }
    out
}

/// One member's copy of a relayed channel post: the owner-signed LXMF.
struct RelayCopy {
    dest: [u8; ADDRESS_LEN],
    identity: PublicIdentity,
    wire: Vec<u8>,
}

/// ASYNC phase: TASK-170 §7.1 — the relayed copies go through the funnel; a
/// member with no prekey fit waits for its part B. A copy that went under a
/// pair or on an SPK keeps its wire, which a dead pair or a stale SPK sends
/// again (§7.3).
#[allow(clippy::too_many_arguments)]
async fn send_relay_copies<T: Transport>(
    copies: Vec<RelayCopy>,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    store: &mut min_store::Store,
    blocked: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    push: &mut MetaResourcePush<'_>,
) {
    for copy in copies {
        send_kept(
            transport,
            me,
            copy.dest,
            &copy.identity,
            copy.wire,
            events_tx,
            now_ms,
            store,
            blocked,
            push,
        )
        .await;
    }
}

/// TASK-170 §7.1, §7.3: send one signed LXMF through the funnel and keep it
/// as the resend payload of what went under the pair, so a dead pair sends
/// it again.
#[allow(clippy::too_many_arguments)]
async fn send_kept<T: Transport>(
    transport: &T,
    me: &PrivateIdentity,
    dest: [u8; ADDRESS_LEN],
    identity: &PublicIdentity,
    signed_lxmf: Vec<u8>,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    store: &mut min_store::Store,
    blocked: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    push: &mut MetaResourcePush<'_>,
) -> OpportunisticSend {
    let outcome = send_opportunistic(
        transport,
        me,
        dest,
        identity,
        &signed_lxmf,
        blocked,
        events_tx,
        store,
        now_ms,
        &mut *push,
    )
    .await;
    let key = min_identity::full_hash(&signed_lxmf);
    let payload = crate::pair_wait::WaitPayload::Wire(Arc::from(signed_lxmf));
    let recorded = push.pairs.proofs.attach_resend(&dest, &key, payload);
    if let Some(sink) = events_tx {
        sink.note_unproven(&recorded, push.pairs.proofs.bytes());
    }
    outcome
}

/// TASK-170 §7.1: send the signed LXMF of outbox row `outbox_id` through the
/// funnel. A packet under the pair is proved like a classic one — its hash
/// goes to `proof_index` — and a send the bundle wait drops kills the row.
#[allow(clippy::too_many_arguments)]
async fn send_signed_row<T: Transport>(
    send_id: String,
    outbox_id: i64,
    dest: [u8; ADDRESS_LEN],
    identity: &PublicIdentity,
    signed_lxmf: Vec<u8>,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    state: &mut NodeLoopState,
) {
    match state.store.outbox_promote_to_in_flight(outbox_id) {
        Ok(true) => {}
        Ok(false) => {
            debug!(outbox_id, "signed row: not pending — skipped");
            return;
        }
        Err(e) => {
            warn!(error = %e, outbox_id, "signed row: promote_to_in_flight failed");
            return;
        }
    }
    let key = min_identity::full_hash(&signed_lxmf);
    let outcome = send_kept(
        transport,
        me,
        dest,
        identity,
        signed_lxmf,
        events_tx,
        now_ms,
        &mut state.store,
        &mut state.blocked_sends,
        &mut MetaResourcePush::new(
            &state.ratchet_registry,
            &state.link_registry,
            &mut state.resource_links,
            &mut state.pairs,
        ),
    )
    .await;
    for packet in state.pairs.proofs.packets_of(&dest, &key) {
        record_outgoing_lxmf(outbox_id, dest, packet, &mut state.store, now_ms);
    }
    let status = match outcome {
        OpportunisticSend::Sent => SendStatus::Sending,
        // `Queued` went out with the row.
        OpportunisticSend::Held => return,
        OpportunisticSend::Dropped => {
            if let Err(e) = state
                .store
                .outbox_mark_dead(outbox_id, "the bundle wait is full")
            {
                warn!(error = %e, outbox_id, "signed row: mark_dead failed");
            }
            SendStatus::Failed {
                reason: "bundle-wait-full".into(),
            }
        }
    };
    emit(events_tx, NodeEvent::SendReceipt { send_id, status });
}

/// The outbox tick's half of [`OutboxRowStep::Seal`]: B's key from the path
/// table or the store; without one the row stays `pending` for a later
/// tick.
async fn send_sealed_row<T: Transport>(
    row: SealRow,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    state: &mut NodeLoopState,
) {
    let Some(identity) =
        crate::pq_bundle_session::bound_identity(&row.dest, &state.path_table, Some(&state.store))
    else {
        debug!(
            outbox_id = row.outbox_id,
            dest = %hex::encode(row.dest),
            "signed row: no key for its peer yet — stays pending"
        );
        return;
    };
    send_signed_row(
        row.send_id,
        row.outbox_id,
        row.dest,
        &identity,
        row.signed_lxmf,
        me,
        transport,
        events_tx,
        now_ms,
        state,
    )
    .await;
}

/// MSGR-EDITDEL B4: the common handler of SendEdit/SendDelete. `new_content=Some` ⇒ edit,
/// `None` ⇒ delete. HIT-only first cut: on a path miss we emit SendStatus::Failed(reason="no
/// path").
/// In parallel it is applied to our outbox row via `outbox_set_edit`/`outbox_set_deleted` — the
/// owner-side mirror of what the recipient will get through the B3 dispatcher.
#[allow(clippy::too_many_arguments)]
async fn handle_send_edit_or_delete<T: Transport>(
    clock: Clock,
    send_id: String,
    recipient_hash: [u8; ADDRESS_LEN],
    target_ts_f64: f64,
    new_content: Option<String>,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let path_table = &state.path_table;
    let store = &mut state.store;
    let now_ms = clock.unix_ms_i64();
    // Self-apply to our outbox first (UX: the user sees "(edited)" instantly, even if it is a
    // path miss, since that is his own intention).
    if let Some(text) = new_content.as_deref() {
        if let Err(e) =
            store.outbox_set_edit(recipient_hash, target_ts_f64, text.as_bytes(), now_ms)
        {
            warn!(error = %e, "outbox_set_edit self-apply failed");
        }
    } else if let Err(e) = store.outbox_set_deleted(recipient_hash, target_ts_f64, now_ms) {
        warn!(error = %e, "outbox_set_deleted self-apply failed");
    }

    let Some(path_entry) = path_table.get(&recipient_hash) else {
        warn!(
            send_id = %send_id,
            dest = %hex::encode(recipient_hash),
            "edit/delete: no path — MISS resume = carry"
        );
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: "no path".into(),
                },
            },
        );
        return;
    };
    let recipient_pub = path_entry.public_identity.clone();
    let timestamp = clock.unix_secs_f64();

    let signed_lxmf = if let Some(text) = new_content.as_deref() {
        min_lxmf::build_edit_message(me, recipient_hash, timestamp, target_ts_f64, text)
    } else {
        min_lxmf::build_delete_message(me, recipient_hash, timestamp, target_ts_f64)
    };
    let outcome = send_kept(
        transport,
        me,
        recipient_hash,
        &recipient_pub,
        signed_lxmf,
        events_tx,
        now_ms,
        &mut state.store,
        &mut state.blocked_sends,
        &mut MetaResourcePush::new(
            &state.ratchet_registry,
            &state.link_registry,
            &mut state.resource_links,
            &mut state.pairs,
        ),
    )
    .await;
    tracing::info!(
        send_id = %send_id,
        ?outcome,
        kind = if new_content.is_some() { "edit" } else { "delete" },
        "edit/delete sent"
    );
    if outcome == OpportunisticSend::Dropped {
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed {
                    reason: "the bundle wait is full".into(),
                },
            },
        );
        return;
    }
    emit(
        events_tx,
        NodeEvent::SendReceipt {
            send_id,
            status: SendStatus::Sending,
        },
    );
}

/// R4b-integ: 4 random bytes for `prefix_random`/`resource_random`; the caller regenerates them
/// (`ResourceSender::new` — `RANDOM_HASH=4`/`MAPHASH=4`). Collision →
/// (retry ≤ 2, advisor R4a invariant). One draw for the peer tick's random shift
/// (`PROP-PEER-SYNC-DRIVER`, F3(c)).
/// The node's generator, unseeded, over the whole span the interval may slide.
fn peer_sync_roll() -> u64 {
    use rand::RngExt;
    rand::rng().random_range(0..=2 * crate::peer_sync::PEER_SYNC_TICK_JITTER_MS)
}

fn random4() -> [u8; 4] {
    use rand::Rng;
    let mut r = [0u8; 4];
    rand::rng().fill_bytes(&mut r);
    r
}

/// Generate a `send_id` for a replayed row that has no recorded identifier (a legacy schema v1
/// row).
/// The prefix `snd-replay-` distinguishes it from the `snd-` values generated by FFI in Phase 3a:
/// the caller on the Kotlin side may ignore receipts whose send_id it did not put into its tracking
/// map.
pub(crate) fn generate_replay_send_id() -> String {
    use rand::Rng;
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut rnd = [0u8; 6];
    rand::rng().fill_bytes(&mut rnd);
    format!("snd-replay-{unix_ms}-{}", hex::encode(rnd))
}

/// What a replayed outbox row still has to do once its Store bookkeeping is
/// written: what [`dispatch_outbox_row`] does.
enum OutboxRowStep {
    /// The row was marked dead; the app hears `Failed`.
    Failed { send_id: String, reason: String },
    /// A signed LXMF the funnel seals: sent on the outbox tick, which holds
    /// the node's pairs ([`send_sealed_row`]). The row stays `pending` until
    /// then.
    Seal(SealRow),
}

/// An outbox row of [`PayloadKind::SignedLxmf`](min_store::outbox::PayloadKind)
/// due to go.
pub(super) struct SealRow {
    send_id: String,
    outbox_id: i64,
    dest: [u8; ADDRESS_LEN],
    signed_lxmf: Vec<u8>,
}

/// Process one outbox row by its `payload_kind` (`OUTBOX-PAYLOAD-KIND`): `SignedLxmf` waits for
/// the outbox tick, which seals it under the pair; the other kinds → mark_dead + Failed: `Empty`
/// (a path-miss row after a restart: title and content were not saved), `RawLxmf` /
/// `PropagationEnvelope` (a Resource row, the transfer was interrupted by a restart —
/// R4b-integ-restart), `DataPacket` (a classic envelope, TASK-170 §8).
///
/// Every Store call the row needs, so a caller runs it inside
/// `spawn_blocking`; the rest goes to [`dispatch_outbox_row`].
fn prepare_outbox_row(
    entry: min_store::outbox::OutboxEntry,
    send_id: String,
    store: &mut min_store::Store,
) -> OutboxRowStep {
    use min_store::outbox::PayloadKind;
    // `OUTBOX-PAYLOAD-KIND`: the kind recorded by the author of the row decides, not the bytes.
    // The former sniffer (`payload[..ADDRESS_LEN] == dest_hash`, `parse_envelope_outer`) was fixed
    // twice (`7c652fc`, `f6e318a`) — both times after a form it did not know had gone out as a
    // garbage packet in the broadcast. The match is exhaustive on purpose: a new kind will not
    // compile until it is separated here.
    let (last_error, reason) = match entry.payload_kind {
        PayloadKind::SignedLxmf => {
            return OutboxRowStep::Seal(SealRow {
                send_id,
                outbox_id: entry.id,
                dest: entry.dest_hash,
                signed_lxmf: entry.payload,
            })
        }
        // TASK-170 §8: the one writer of this kind stored a classic
        // envelope, and no receiver opens one any more.
        PayloadKind::DataPacket => ("classic envelope retired", "classic-envelope-retired"),
        PayloadKind::Empty => ("payload lost after restart", "lost-during-resolution"),
        // A raw LXMF wire and a propagation envelope live in_flight during a Resource transfer.
        // A replay by broadcast would send a garbage "packet" with a fictitious packet_hash, and
        // the
        // row would hang in_flight forever. Fail-closed: mark_dead + an honest Failed (a mirror of
        // the Empty rows).
        PayloadKind::RawLxmf | PayloadKind::PropagationEnvelope => (
            "resource transfer interrupted by restart",
            "resource-transfer-interrupted",
        ),
    };
    warn!(
        outbox_id = entry.id,
        send_id = %send_id,
        len = entry.payload.len(),
        dest = %hex::encode(entry.dest_hash),
        kind = ?entry.payload_kind,
        "outbox replay: row has no replayable wire — marking dead"
    );
    if let Err(e) = store.outbox_mark_dead(entry.id, last_error) {
        warn!(error = %e, outbox_id = entry.id, "mark_dead failed during replay");
    }
    OutboxRowStep::Failed {
        send_id,
        reason: reason.to_string(),
    }
}

/// The async half of a replayed outbox row: no Store access.
fn dispatch_outbox_row(step: OutboxRowStep, events_tx: &Option<EventSink>) {
    match step {
        OutboxRowStep::Failed { send_id, reason } => emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed { reason },
            },
        ),
        // The startup replay has no pairs at hand: the row waits, `pending`,
        // for the first outbox tick.
        OutboxRowStep::Seal(_) => {}
    }
}

/// Startup replay: called after `warm_up_path_table`, before the main `select!`. It resurrects all
/// `in_flight` → `pending`, then lists the first 256 pending+due rows and processes each. It emits
/// `Queued` per row, so that the Kotlin side sees the restart intent through `recv_event`.
///
/// PROD-POLISH: all the synchronous SQLite of the pass — resurrect, list, and the bookkeeping of
/// each row ([`prepare_outbox_row`], `outbox_set_send_id` on schema-v1 rows) — goes through one
/// `spawn_blocking` owned-Store-move round trip (the OPT-2-followup pattern, the same as the boot
/// warm-up and the purge around this call in `node_loop`). After it the async loop does not see
/// the Store: only events ([`dispatch_outbox_row`]).
async fn replay_outbox_at_startup(
    clock: Clock,
    store: min_store::Store,
    events_tx: &Option<EventSink>,
) -> min_store::Store {
    let now_ms = clock.unix_ms_i64();
    let (store, steps) = crate::blocking::join(tokio::task::spawn_blocking(move || {
        let mut store = store;
        let steps = prepare_replay(&mut store, now_ms);
        (store, steps)
    }))
    .await;
    for (send_id, step) in steps {
        emit(
            events_tx,
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Queued,
            },
        );
        dispatch_outbox_row(step, events_tx);
    }
    store
}

/// The Store half of [`replay_outbox_at_startup`]: each row's `send_id` for
/// its `Queued`, and what is left to do for it.
fn prepare_replay(store: &mut min_store::Store, now_ms: i64) -> Vec<(String, OutboxRowStep)> {
    match store.outbox_resurrect_in_flight(now_ms) {
        Ok(0) => {}
        Ok(resurrected) => info!(
            resurrected,
            "outbox replay: reset in_flight rows to pending"
        ),
        Err(e) => warn!(error = %e, "outbox_resurrect_in_flight failed"),
    }
    let entries = match store.outbox_list_pending(now_ms, 256) {
        Ok(e) => e,
        Err(e) => {
            warn!(error = %e, "outbox_list_pending failed on startup");
            return Vec::new();
        }
    };
    if !entries.is_empty() {
        info!(
            count = entries.len(),
            "outbox replay: processing pending rows"
        );
    }
    entries
        .into_iter()
        .map(|entry| {
            let send_id = match &entry.send_id {
                Some(s) => s.clone(),
                None => {
                    // Schema v1 row (no send_id): generate one and persist it.
                    let s = generate_replay_send_id();
                    if let Err(e) = store.outbox_set_send_id(entry.id, &s) {
                        warn!(error = %e, outbox_id = entry.id,
                            "outbox replay: outbox_set_send_id failed");
                    }
                    s
                }
            };
            let step = prepare_outbox_row(entry, send_id.clone(), store);
            (send_id, step)
        })
        .collect()
}

/// `AWAITING-TRANSPORT-DRAIN-CAP-64`: drain the queue of `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`
/// (written while the transports were off) INSIDE `node_loop`, rather than pushing it into the
/// command channel (`COMMANDS_BUFFER` = 64). Before this fix the drain ran in
/// `min-ffi::finalize_start`, BEFORE `node_loop` was spawned, the channel was read by nobody, and
/// `try_send` discarded everything after the 64th row, silently, until the next restart. Here the
/// consumer (the dispatcher) already exists and the limit disappears: in batches, until
/// `outbox_list_awaiting_transport` returns nothing. The call order: right after `state` is
/// constructed, before the main `select!`, in the same place as `replay_outbox_at_startup` above.
///
/// **The dispatch is NOT a bare [`handle_command`].** The rows of this queue are always 1-1
/// (`channel_id_hex: None`), and P1b (see [`handle_send_lxmf_secure_routed`]) intercepts exactly
/// such `SendLxmf` BEFORE `handle_command`, in the command arm of `select!`, and routes them
/// through secure MLS instead of the opportunistic path. A bare `handle_command` does not know
/// that interception: the first version of this function called it directly, and the body of a
/// 1-1 went out by the wrong (opportunistic) path. The scene was assembled, `Queued`/`Sending`
/// were emitted, and the recipient never saw `LxmfReceived` (measurement:
/// `offline_queue::queued_message_is_delivered_after_the_transport_comes_back`, red without this
/// branch, green with it). A copy of the decision "`channel_id_hex==None` ⇒ secure" is unavoidable
/// here (P1b lives elsewhere, inline in `select!`), but it repeats ITS condition literally: look
/// for a divergence from the `select!` branch by this same condition there.
#[allow(clippy::too_many_arguments)]
async fn drain_awaiting_transport_at_startup<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    pathfinder_cfg: &PathfinderConfig,
    delivery_policy: DeliveryPolicy,
    state: &mut NodeLoopState,
) {
    const BATCH: usize = 256;
    let mut total = 0usize;
    loop {
        let entries = match state.store.outbox_list_awaiting_transport(BATCH) {
            Ok(e) if !e.is_empty() => e,
            Ok(_) => break,
            Err(e) => {
                tracing::warn!(error = %e, "failed to read the transport wait queue");
                break;
            }
        };
        let batch_len = entries.len();
        for entry in entries {
            let Some(send_id) = entry.send_id.clone() else {
                // Such a row cannot be created through the public API (`send_id` is mandatory on
                // insert),
                // and there is no way to remove it either: the DELETE gate goes by `send_id`. We
                // complain loudly.
                tracing::warn!(outbox_id = entry.id, "wait row without send_id — skipped");
                continue;
            };
            match state.store.outbox_drop_awaiting_transport(&send_id) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => {
                    tracing::warn!(error = %e, %send_id, "failed to remove the wait row");
                    continue;
                }
            }
            // The user set the TTL as relative, but in the DB it is stored as an absolute deadline
            // counted from the moment of WRITING. The Send path will recompute the deadline from
            // "now", so we subtract the time spent waiting: otherwise a message that had lain for a
            // week would get a fresh deadline at the recipient.
            let now_ms = clock.unix_ms_i64();
            let ttl_secs = entry
                .expires_at_ms
                .and_then(|deadline| u32::try_from((deadline - now_ms).max(0) / 1000).ok());
            let cmd = NodeCommand::SendLxmf {
                send_id,
                recipient_hash: entry.dest_hash,
                title: entry.title.unwrap_or_default(),
                content: entry.content.unwrap_or_default(),
                ttl_secs,
                reply_quote: entry
                    .reply_quote
                    .map(|q| String::from_utf8_lossy(&q).into_owned()),
                image: match (entry.image_type, entry.image_bytes) {
                    (Some(t), Some(b)) => Some((t, b)),
                    _ => None,
                },
                files: match (entry.file_name, entry.file_bytes) {
                    (Some(n), Some(b)) => vec![(String::from_utf8_lossy(&n).into_owned(), b)],
                    _ => Vec::new(),
                },
                channel_id_hex: None,
                rel_from_hex: None,
            };
            // P1b mirror (see the docstring above): the same condition as the `select!` command
            // arm;
            // one function for both sites.
            if command::sends_secure(&cmd) {
                let NodeCommand::SendLxmf {
                    send_id,
                    recipient_hash,
                    title,
                    content,
                    ttl_secs,
                    reply_quote,
                    image,
                    files,
                    ..
                } = cmd
                else {
                    unreachable!("confirmed by the pattern above")
                };
                let (st, reg) = handle_send_lxmf_secure_routed(
                    clock,
                    SendRequest {
                        send_id,
                        recipient_hash,
                        title,
                        content,
                        ttl_secs,
                        reply_quote,
                        image,
                        files,
                    },
                    me,
                    std::mem::take(&mut state.store),
                    std::mem::take(&mut state.ratchet_registry),
                    transport,
                    events_tx,
                    delivery_policy,
                    state,
                )
                .await;
                state.store = st;
                state.ratchet_registry = reg;
            } else {
                handle_command(
                    clock,
                    cmd,
                    me,
                    my_lxmf_dest,
                    transport,
                    events_tx,
                    pathfinder_cfg,
                    state,
                )
                .await;
            }
            total += 1;
        }
        if batch_len < BATCH {
            break;
        }
    }
    if total > 0 {
        tracing::info!(total, "transport wait queue parsed (without limit)");
    }
}

/// `A5-OPPORTUNISTIC-HOLD-LIMITS`: re-parse everything that was held back before the `peer`
/// was bound.
///
/// The tail of the parse is the same as for an ordinary receive, and it is factored out for exactly
/// the same reason as [`ingest_secure_app_body`]: a second inline copy would diverge from the first
/// at the next edit, and would diverge silently. There are two callers: the binding on an event,
/// and the engine that catches up with a binding which happened without it.
#[allow(clippy::too_many_arguments)]
async fn replay_held_inbound<T: Transport>(
    clock: Clock,
    peer: [u8; ADDRESS_LEN],
    wires: Vec<Vec<u8>>,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    background_delivery: bool,
    state: &mut NodeLoopState,
) {
    // TASK-170 §3.2 step 3: the pairs that rode with these messages, each
    // taken below only if its own message now verifies as `peer`'s.
    let mut held_pairs = state.pairs.intake.take_held(&peer);
    let mut released_pairs = Vec::new();
    let path_table = &state.path_table;
    let store = &mut state.store;
    let group_registry = &mut state.group_registry;
    let blocked_sends = &mut state.blocked_sends;
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: see `send_opportunistic`.
    // Assembled here rather than accepted as a parameter: `MetaResourcePush` is a pure view with
    // no state of its own (three `&`/`&mut` into `state`), and assembling it from the SAME fields
    // of `state` would conflict with the `&mut state` at the caller (E0502), whereas a
    // field-disjoint
    // reborrow inside the function does not.
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resource_links,
        &mut state.pairs,
    );
    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: the queue has been taken out of RAM, so we remove its
    // mirror too. Here, and not in the two callers: `take` and the removal of the mirror must go
    // as a pair, and there are two `take` sites.
    if let Err(e) = store.held_inbound_clear_sender(&peer) {
        warn!(
            source = %hex::encode(peer),
            error = %e,
            "A5-HOLD: held-inbound mirror not removed — restart will re-process them"
        );
    }
    if wires.is_empty() {
        recv_pair::note_pairs_lost(held_pairs.len(), events_tx);
        return;
    }
    let total = wires.len();
    let mut parsed = 0usize;
    for wire in wires {
        let Some(lxmf) = crate::handlers::ingest_link_lxmf(
            clock,
            &wire,
            path_table,
            Some(store),
            me,
            background_delivery,
            None,
        ) else {
            continue;
        };
        // The binding was there, and yet it is not checked. So the bundle belonged to someone other
        // than the one who signed this letter. We do not hand it upward (that would be an empty
        // bubble), and we do NOT put it back into the queue: there it would wait for a binding that
        // has already happened.
        if lxmf.needs_bundle {
            warn!(
                peer = %hex::encode(peer),
                "A5: held item still not verified after binding — NOT accepted"
            );
            continue;
        }
        parsed += 1;
        if lxmf.verified && lxmf.source_hash == peer {
            let (rode, rest) = held_pairs.into_iter().partition(|p| p.rode_with(&wire));
            held_pairs = rest;
            released_pairs.extend(rode);
        }
        let relay_copies = prepare_relay_copies(clock, &lxmf, store, me);
        let consumed = handle_incoming_group_meta_pushing(
            clock,
            events_tx,
            me,
            transport,
            &lxmf,
            &mut GroupMetaCtx {
                store: &mut *store,
                path_table,
                group_registry: &mut *group_registry,
                blocked_sends: &mut *blocked_sends,
                background_delivery,
                from_storage_node: false,
            },
            &mut push,
        )
        .await;
        if !consumed {
            emit_lxmf_or_apply_receipt(clock, events_tx, store, me, lxmf);
        }
        send_relay_copies(
            relay_copies,
            me,
            transport,
            events_tx,
            clock.unix_ms_i64(),
            store,
            blocked_sends,
            &mut push,
        )
        .await;
    }
    info!(
        peer = %hex::encode(peer),
        total,
        parsed,
        "A5: held item parsed after binding"
    );
    for held in released_pairs {
        recv_pair::take_carried_pair(
            held.pair,
            Some(peer),
            held.link_id,
            clock,
            transport,
            events_tx,
            state,
        )
        .await;
    }
    recv_pair::note_pairs_lost(held_pairs.len(), events_tx);
}

/// `A5-OPPORTUNISTIC-HOLD-LIMITS`: the engine of the queue of HELD-BACK INCOMING messages.
///
/// It is symmetric to [`drive_blocked_sends`], and its absence was a hole exactly where the queue
/// was created for. Holding back incoming receipt became the case also for a sender who is NOT
/// KNOWN AT ALL (`A5-UNKNOWN-SOURCE-DROPS-GROUP-MSG`), and fetching its bundle at that moment was
/// NOT POSSIBLE: `pq_readiness` returns `Unknown` until there is an address or a core key. The
/// fetch attempt was the one and only, at the receive site, and for this case it was certainly
/// empty: a sender card that arrived later started nothing, and the message lay there until the
/// process ended.
///
/// Three outcomes, the same three as for the send, and for the same reason: `Bound`
/// means that the binding event has already passed us by (the peer may have bound for another
/// reason), and there is nothing to wait for a second time.
#[allow(clippy::too_many_arguments)]
async fn drive_held_inbound<T: Transport>(
    clock: Clock,
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    background_delivery: bool,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) {
    // Expiry first: there is no point in parsing what no one will wait for any more, but the
    // slot has to be freed.
    for (peer, dropped) in state
        .awaiting_sender_bundle
        .expire(now, crate::held_inbound::HELD_INBOUND_TTL)
    {
        if let Some(sink) = events_tx {
            sink.note_held_inbound_expired(dropped);
        }
        recv_pair::note_pairs_lost(state.pairs.intake.take_held(&peer).len(), events_tx);
        if let Err(e) = state.store.held_inbound_clear_sender(&peer) {
            warn!(
                source = %hex::encode(peer),
                error = %e,
                "A5-HOLD: stale inbound mirror not removed — restart will revive it"
            );
        }
        warn!(
            source = %hex::encode(peer),
            dropped,
            "A5-HOLD: sender's card never arrived — held item LOST"
        );
    }
    // `senders()`/`expire()` return an OWNED `Vec`: the borrow of `state` lasts only for the
    // duration of the call itself, not through the whole loop (otherwise `&mut state` in the body
    // would conflict with it, as with `MetaResourcePush` above).
    for peer in state.awaiting_sender_bundle.senders() {
        match pq_readiness(&peer, &state.path_table, &state.store) {
            PqReadiness::Bound(_) => {
                let wires = state.awaiting_sender_bundle.take(&peer);
                replay_held_inbound(
                    clock,
                    peer,
                    wires,
                    me,
                    transport,
                    events_tx,
                    background_delivery,
                    state,
                )
                .await;
            }
            // The owner said "busy": asked again only when it said
            // (TASK-170 (e)); the storage node is asked meanwhile.
            PqReadiness::NeedsBundle(_) if state.bundle_relay.is_owner_busy(&peer, now) => {}
            PqReadiness::NeedsBundle(core_pub) => {
                // An incoming letter needs the SENDER's signature, not his prekey
                // (`BUNDLE-B-LAZY-PULL`): we mark the intent as `ToVerify`.
                let noted = note_prekey_intent(&state.store, peer, PullIntent::ToVerify);
                initiate_bundle_pull(
                    peer,
                    core_pub,
                    PqBundleWant::Verify,
                    noted,
                    transport,
                    &state.bundle_relay,
                    &mut state.bundle_pulls,
                    events_tx,
                )
                .await;
            }
            // Nothing is yet known about the peer, so there is nothing to pull from: we wait for
            // the card until its expiry.
            PqReadiness::Unknown => {}
        }
    }
}

/// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: convert a wall-clock timestamp into an `Instant` of
/// the current process, preserving the AGE.
///
/// The expiry of both queues is counted from an `Instant`, and it dies together with the process.
/// Computing the age from wall-clock time and subtracting it from "now" is the only way in which
/// a queue that survives a restart lives exactly its remaining span, rather than getting a fresh
/// deadline.
///
/// A timestamp from the future (the clock was turned back) gives age 0, not a panic: the mirror
/// is not the place to crash over system time.
fn wall_mark_as_instant(
    now: tokio::time::Instant,
    now_ms: i64,
    mark_ms: i64,
) -> tokio::time::Instant {
    let age = std::time::Duration::from_millis(now_ms.saturating_sub(mark_ms).max(0) as u64);
    now.checked_sub(age).unwrap_or(now)
}

/// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: put the held-back incoming message into the durable
/// mirror.
///
/// Factored out rather than written in twice, for the reason already named at
/// [`replay_held_inbound`]: there are two hold sites, and a second inline copy would diverge from
/// the first silently. A failure of the mirror does not cancel the hold: the message will survive
/// the wait for the card, but not a restart, and the log says exactly that rather than "lost".
fn mirror_held_inbound(
    store: &min_store::Store,
    sender: &[u8; ADDRESS_LEN],
    wire: &[u8],
    now_ms: i64,
) {
    if let Err(e) = store.held_inbound_push(sender, wire, now_ms) {
        warn!(
            source = %hex::encode(sender),
            error = %e,
            "A5-HOLD: held inbound not written to the durable mirror — survives the hold, but \
                not a restart"
        );
    }
}

/// `A5-PULL-STARTS-ON-A-TIMER`: is there a held-back addressee for whom the pull is NOT yet under
/// way?
///
/// This is the condition for switching the fast engine on ([`BLOCKED_SEND_PULL_KICK`]) and at the
/// same time its switch-off: as soon as the pull has been started for each held-back peer, the
/// engine has nothing to do, the arm goes out, and no repeated `prekey_wanted_mark` happens in the
/// Store. Returning `true` after a pull has failed by `PQ_BUNDLE_PULL_TTL` is not an increase in
/// airtime: the rhythm of restarts is set by the TTL (30 s), not by this floor.
fn blocked_send_needs_pull(
    blocked: &HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    pulls: &HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    relay: &crate::bundle_relay::RelayState,
    now: tokio::time::Instant,
) -> bool {
    blocked
        .keys()
        .any(|peer| !pulls.values().any(|p| p.peer == *peer) && !relay.is_owner_busy(peer, now))
}

/// `ANNOUNCE-A5`: the engine of the queue of held-back sends.
///
/// [`send_opportunistic`] can only hold back: it has no pull map. If nobody pulls the bundle, the
/// queue sits forever (this is how the QR invite broke: the scanner held the token for the owner
/// and had no reason to pull from him, since he was not yet a group member).
///
/// `A5-PULL-STARTS-ON-A-TIMER`: previously this code lived inside the `kp_req_retry_tick` arm, and
/// therefore started not when the message was queued but on the first tick, via
/// `KP_REQ_RETRY_INTERVAL`. A measurement (`docs/e2e-convergence.md`) showed that **86.7%** of the
/// convergence time of multi-node scenes went to this, although the pull itself on loopback takes
/// milliseconds: in the application each first message to a new contact waited the same way. Now
/// the engine is its own and fast, and the `kp_req` repeat frequency stayed as before.
#[allow(clippy::too_many_arguments)]
async fn drive_blocked_sends<T: Transport>(
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: the release of the held-back goes through
    // `send_opportunistic`, and that one signs the fragments of the split.
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: wall-clock time for the mirror. The engine had none of
    // its own: it measures TTL with the monotonic `now: Instant`, while the mark in the spool must
    // survive the process, so it has to be wall-clock.
    now_ms: i64,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) {
    let blocked_sends = &mut state.blocked_sends;
    // `A5-OPPORTUNISTIC-HOLD-LIMITS`: when each addressee was first held back. It is kept
    // HERE, because this is the only place to which the whole set of keys is visible at once:
    // the placement into the queue lives in `send_opportunistic`, which has no time map, and
    // there is no reason to thread it through four dozen calls.
    let blocked_since = &mut state.blocked_since;
    let bundle_pulls = &mut state.bundle_pulls;
    let bundle_relay = &state.bundle_relay;
    let path_table = &state.path_table;
    let store = &mut state.store;
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: releasing a held-back meta is the same
    // `send_opportunistic`, so the Resource path is available to it right there too. Assembled
    // here rather than accepted as a parameter, for the same reason as `replay_held_inbound`:
    // `MetaResourcePush` is a pure view with no state of its own, and assembling it from the
    // fields of `state` would conflict with `&mut state` at the caller (E0502).
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resource_links,
        &mut state.pairs,
    );
    // The marks are created before the walk and removed after it: a key that left the queue
    // during this same pass must not leave a permanent mark behind.
    for peer in blocked_sends.keys() {
        blocked_since.entry(*peer).or_insert(now);
    }
    // Expiry: the peer is known, but there is no bundle and none is coming. A separate branch from
    // `Unknown` below on purpose: there "the path is gone", here "the peer does not hand over its
    // keys", and these are cured differently.
    for peer in blocked_sends.keys().copied().collect::<Vec<_>>() {
        let expired = blocked_since
            .get(&peer)
            .is_some_and(|since| now.saturating_duration_since(*since) >= BLOCKED_SEND_TTL);
        if !expired {
            continue;
        }
        let dropped = blocked_sends.remove(&peer).map(|q| q.len()).unwrap_or(0);
        // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: the queue has left RAM, so we remove its mirror as
        // well, otherwise a restart would resurrect an already expired one.
        if let Err(e) = store.blocked_send_clear_peer(&peer) {
            tracing::warn!(
                dest_hash = %hex::encode(peer),
                error = %e,
                "A5-HOLD: held mirror not removed — restart will revive the queue"
            );
        }
        if dropped > 0 {
            if let Some(sink) = events_tx {
                sink.note_opportunistic_dropped_expired(dropped);
            }
            tracing::warn!(
                dest_hash = %hex::encode(peer),
                dropped,
                "A5-HOLD: recipient's bundle never arrived — held sends LOST"
            );
        }
    }
    for peer in blocked_sends.keys().copied().collect::<Vec<_>>() {
        match pq_readiness(&peer, path_table, store) {
            // The owner said "busy": asked again only when it said
            // (TASK-170 (e)).
            PqReadiness::NeedsBundle(_) if bundle_relay.is_owner_busy(&peer, now) => {}
            PqReadiness::NeedsBundle(core_pub) => {
                // A held-back queue consists of our outgoing messages.
                let noted = note_prekey_intent(store, peer, PullIntent::ToSend);
                initiate_bundle_pull(
                    peer,
                    core_pub,
                    PqBundleWant::Verify,
                    noted,
                    transport,
                    bundle_relay,
                    bundle_pulls,
                    events_tx,
                )
                .await;
            }
            // The peer was bound for another reason, but the queue remained: we release it here
            // (the `PqBundleBound` arm will no longer fire).
            PqReadiness::Bound(bound_pub) => {
                if let Some(queued) = blocked_sends.remove(&peer) {
                    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: the queue has left RAM, so we remove
                    // its
                    // mirror as well, otherwise a restart would resurrect what was already sent.
                    if let Err(e) = store.blocked_send_clear_peer(&peer) {
                        tracing::warn!(
                            dest_hash = %hex::encode(peer),
                            error = %e,
                            "A5-HOLD: held mirror not removed — restart will revive the queue"
                        );
                    }
                    // The second release site, and before `A5-HOLD-NOT-DURABLE-ACROSS-RESTART` it
                    // was
                    // silent ENTIRELY: no counter, no log, unlike the `PqBundleBound` arm. The pair
                    // "released here" and "released there" must count as one number, otherwise the
                    // measurement "did the queue survive a restart" depends on which of the two
                    // paths
                    // the peer happened to be bound by.
                    let n = queued.len();
                    for wire in queued {
                        send_opportunistic(
                            transport,
                            me,
                            peer,
                            &bound_pub,
                            &wire,
                            blocked_sends,
                            events_tx,
                            store,
                            now_ms,
                            &mut push,
                        )
                        .await;
                    }
                    if let Some(sink) = events_tx {
                        sink.note_opportunistic_released(n);
                    }
                }
            }
            // The path to the peer is lost: there is nothing to hold.
            //
            // `QUEUE-1`, the second site of the class: `remove` destroyed the queue silently, and
            // "the path disappeared, the queue was empty" was indistinguishable from "the path
            // disappeared, eight invitations were thrown away". We count BEFORE removal, and we
            // count sends, not peers.
            PqReadiness::Unknown => {
                if let Some(queued) = blocked_sends.remove(&peer) {
                    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: the queue has left RAM, so we remove
                    // its
                    // mirror as well, otherwise a restart would resurrect what was already
                    // discarded.
                    if let Err(e) = store.blocked_send_clear_peer(&peer) {
                        tracing::warn!(
                            dest_hash = %hex::encode(peer),
                            error = %e,
                            "A5-HOLD: held mirror not removed — restart will revive the queue"
                        );
                    }
                    if !queued.is_empty() {
                        if let Some(sink) = events_tx {
                            sink.note_opportunistic_dropped_no_path(queued.len());
                        }
                        tracing::warn!(
                            dest_hash = %hex::encode(peer),
                            dropped = queued.len(),
                            "QUEUE-1: path to the peer lost — held sends LOST"
                        );
                    }
                }
            }
        }
    }
    // The mark lives exactly as long as the queue it dates.
    blocked_since.retain(|peer, _| blocked_sends.contains_key(peer));
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: the LXMF overhead of one fragment of a split on top
/// of the chunk itself: everything that [`min_lxmf::build_group_meta_frag`] appends around
/// `chunk`, in the WORST case: `index`/`total` in msgpack take 1 byte up to 127, 2 up to 255 and
/// 3 from 256 (`GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX`), and a long split would otherwise
/// overrun the budget exactly on its last fragments.
///
/// The number is measured by an instrument, not derived: `build_group_meta_frag` with a chunk of
/// 1/100/200 B gives 165 B of overhead at small `index`/`total`, 167 at `u8`-large ones
/// (measurement 2026-09-02), and 169 at `index`/`total` from 256. The test pins it
/// `tests/wire_group_meta_budget.rs::group_meta_frag_chunk_is_the_exact_boundary`
/// — not by repeating the arithmetic, but by assembling a real packet at the boundary.
const GROUP_META_FRAG_LXMF_OVERHEAD: usize = 169;

/// How many bytes of the original signed wire one fragment carries. It is computed from the
/// originator's budget, not written as a literal: a change of address width or of the AEAD suite
/// recomputes it by itself.
pub const GROUP_META_FRAG_CHUNK_BYTES: usize = min_packet::mtu::ORIGINATOR_WIRE_MAX
    - min_packet::mtu::HEADER_MINSIZE_SINGLE
    - min_packet::mtu::SINGLE_ENVELOPE_OVERHEAD
    - GROUP_META_FRAG_LXMF_OVERHEAD;

// The overheads above are measured in the bin8 mode of msgpack (chunk < 256 B); at a chunk of
// 256 B or more they are one byte larger, and the constant would silently become a lie.
const _: () = assert!(GROUP_META_FRAG_CHUNK_BYTES < 256);
const _: () = assert!(GROUP_META_FRAG_CHUNK_BYTES > 0);
// The receiving decoder cuts the chunk with its own cap: the sender must stay under it.
const _: () =
    assert!(GROUP_META_FRAG_CHUNK_BYTES as u64 <= min_lxmf::MAX_GROUP_META_FRAG_CHUNK_BYTES);

/// The ceiling of the parts of one split: the same one that the receiving decoder cuts to
/// ([`min_lxmf::MAX_GROUP_META_FRAG_PARTS`]).
pub const MAX_GROUP_META_FRAG_PARTS: usize = min_lxmf::MAX_GROUP_META_FRAG_PARTS as usize;

/// `GROUP-SIZE-CEILING-IS-SILENT`: the ceilings of the CARRIED Welcome and Commit must fit into
/// what the segmented carrier is able to take.
///
/// The carrier is the floor: a Resource requires a raised Link, and meta also travels to places
/// where there is no Link. If these two numbers diverged, the builder would assemble a message that
/// the split refuses to cut (`total > MAX_GROUP_META_FRAG_PARTS`), and the oversize would go out as
/// one frame, that is, it would be lost on any RNS interface with a hard MTU of 500.
///
/// One part goes to parity (`SIM-BLE-GROUP-MESSAGES-NEAR-ZERO`), so `MAX_GROUP_META_FRAG_PARTS - 1`
/// remains for data. The overheads of LXMF itself are not included here: this `assert` does not see
/// them, and therefore the margin is checked by a measurement on a real burst
/// (`tests/wire_group_meta_budget.rs::carried_caps_fit_the_segmented_carrier`).
const _: () = assert!(
    min_lxmf::MAX_WELCOME_CARRIED_BYTES + min_lxmf::MAX_COMMIT_CARRIED_BYTES
        <= (GROUP_META_FRAG_CHUNK_BYTES * (MAX_GROUP_META_FRAG_PARTS - 1)) as u64
);

/// How many times to repeat a fragment dropped by the peer's full queue.
///
/// `broadcast` drops a frame on a full queue on purpose (`try_send`,
/// `F12-TX-STALL-UNBOUNDED-AWAIT`),
/// and for a single packet the price of the loss is one packet. For a split the price is different:
/// the receiver stitches by completeness, so the loss of ONE part buries the whole message, and
/// this
/// stream has no repeat. Measurement on `group_5node_scale` before the repeats:
/// `lost=12 parts=23 dropped=12` — half of the split went to nobody.
///
/// A bounded repeat, not a wait: `send().await` is forbidden here by the same
/// `F12-TX-STALL-UNBOUNDED-AWAIT`. The latency ceiling per fragment is
/// `RETRIES × BACKOFF`.
const GROUP_META_FRAG_SEND_RETRIES: usize = 8;

/// Pause between repeats of a fragment: during this time the peer's writer task manages to take
/// frames off the queue. Zero (`yield_now`) is not enough: the queue is drained not by the
/// scheduler
/// but by a completed write to the socket.
const GROUP_META_FRAG_SEND_BACKOFF: Duration = Duration::from_millis(2);

/// `GROUP-BURST-OVERFLOWS-RADIO-QUEUE`: a pause BETWEEN ADDRESSEES of one burst of additions and of
/// one tick of the S3 repeat. Both places previously sent their packet (Welcome+Commit, for large
/// groups 19–23 fragments) to all addressees in a synchronous loop
/// `for ... { send_opportunistic(...).await }` without a single real pause between iterations:
/// `yield_now` inside the split of one message does not move time, while the transmitter queue
/// (32 frames on BLE) is drained as airtime passes. The result: one node's queue received the
/// fragments of several addressees at the same virtual instant and cut off the tail.
///
/// The value is not a fudge to a number: the same order as [`GROUP_META_FRAG_SEND_BACKOFF`] (the
/// separately measured drain time of one frame), but a multiple larger, because here one must free
/// room not for one repeated frame but for the tail of the next addressee.
const GROUP_BURST_FANOUT_PACING: Duration = Duration::from_millis(20);

/// `GROUP-SIZE-CEILING-IS-SILENT`: report a group control message that the builder refused to
/// produce.
///
/// Previously nothing stood here: `encode_payload` cut the field off at the cap and returned a
/// valid
/// empty meta-LXMF, so "the invitation went out" and "the group outgrew the field" looked the same
/// to
/// the sender. Now the outcome has a name (`min_lxmf::GroupMetaTooLarge` with the length and the
/// cap), a log entry, and a counter [`Metrics::group_meta_refused_over_cap`].
pub(crate) fn note_group_meta_refused<E: std::fmt::Display>(
    tx: &Option<EventSink>,
    group_id: &[u8],
    peer: &[u8; ADDRESS_LEN],
    err: E,
) {
    if let Some(sink) = tx.as_ref() {
        sink.note_group_meta_refused_over_cap();
    }
    warn!(
        group = %hex::encode(group_id),
        peer = %hex::encode(peer),
        error = %err,
        "GROUP-SIZE-CEILING-IS-SILENT: group control message outgrew the carrier field — send cancelled, not silently cut"
    );
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: is an already signed `min:` wire fit for opaque
/// splitting?
///
/// The gate is not "this is a meta message" but "the receiver will assemble AND parse it": the
/// assembled wire goes into [`dispatch_group_meta_fields`], and that takes a message only with
/// empty
/// `content`/`title` and at least one of the fields listed below.
/// Splitting anything else would mean replacing the oversize with a loss:
/// the receiver would assemble the fragments, find no one to hand the join to,
/// and drop it silently, whereas today such a message at least gets through over TCP/BLE.
///
/// The list mirrors the fields that `dispatch_group_meta_fields` reads (`lxmf.*` in its body). A
/// mismatch of the lists fails safe in one direction: a field forgotten here simply will not be
/// split, so the behaviour stays as it is today. The message's own fragment (`group_meta_frag`)
/// does not get in here under any list: none of these fields are present in it.
fn is_segmentable_group_meta(m: &min_lxmf::LxmfMessage) -> bool {
    if !m.content.is_empty() || !m.title.is_empty() {
        return false;
    }
    m.kp_request
        || m.kp_response.is_some()
        || m.mls_welcome.is_some()
        || m.mls_commit.is_some()
        || m.group_msg.is_some()
        || m.group_catchup.is_some()
        || m.welcome_relay.is_some()
        || m.mls_left.is_some()
        || m.mls_kicked.is_some()
        || m.qr_invite_token.is_some()
        || m.member_block.is_some()
        || m.group_ack.is_some()
        || m.group_nack.is_some()
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: split an already signed `signed_lxmf` into fragments
/// and send them instead of one oversize frame. Returns the number of parts sent, or `None` if the
/// split is not applicable (not the right class of message, or more parts than
/// [`MAX_GROUP_META_FRAG_PARTS`] would result), in which case the caller sends as before.
///
/// The **byte stream** is cut, not the structure: a chunk is opaque, and each fragment is a
/// self-standing signed `min:` message, so the receiving path (`parse`/`verify`/the dispatcher)
/// does
/// not change at all. The signature of the original message travels inside the chunks and is
/// checked after stitching: [`handle_incoming_group_meta`] runs the assembled wire through the same
/// `parse`+`verify` as the unfragmented one.
///
/// `blob_id` is random bytes, not a counter: the receiver keys the buffer by the pair
/// `(source_hash, blob_id)`, and a coincidence of two splits from one sender would glue different
/// messages into one.
/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: reduce a split to ONE held-back message.
///
/// The depth `held_inbound::MAX_HELD_PER_SENDER` = 8 is taken symmetrically to
/// [`MAX_BLOCKED_SENDS_PER_PEER`] and counts **messages**. A split is one message, but it arrives
/// as
/// N packets, and when queued one by one it spends N of the eight slots. Measurement on
/// `group_5node_capstone` (splits of 17–24 parts): **62 `RefusedDepth` refusals against 0 on the
/// base of the same tree**, while a lost part buries the whole message, and this stream has no
/// repeat.
///
/// Therefore the fragment is absorbed by the assembly buffer BEFORE the queue, and what is held
/// back is the stitched result:
/// * `Some(wire)`: hold this (the stitched message, or something that is not a fragment at all);
/// * `None`: the fragment was counted by the buffer, there is nothing to hold back.
///
/// The buffer is the same as that of the verified path (`handle_incoming_group_meta`), and the key
/// is the same `(source_hash, blob_id)`, so a split started before the bundle pull and completed
/// after it is stitched without a gap.
///
/// ⚠️ The price, named explicitly: `GroupRegistry::frag_bufs` is now also filled by an UNVERIFIED
/// sender. Strangers all together can take half of `MAX_FRAG_PARTS_DECLARED` = 64 × 255 declared
/// parts ≤ `MAX_GROUP_META_FRAG_CHUNK_BYTES`, that is, up to ~4 MB against `MAX_HELD_BYTES`
/// = 1 MB of the hold queue, and 4 splits per sender
/// (`GROUP-FRAGMENT-BUFFER-EXHAUSTION`, constants in `group_session.rs`).
fn absorb_frag_before_hold(
    group_registry: &mut crate::group_session::GroupRegistry,
    tx: &Option<EventSink>,
    src: [u8; ADDRESS_LEN],
    wire: Vec<u8>,
    now_ms: i64,
) -> Option<Vec<u8>> {
    let frag = min_lxmf::parse(&wire).ok().and_then(|m| m.group_meta_frag);
    match frag {
        Some(frag) => {
            let refused = group_registry.frag_refused_full();
            let recorded = group_registry.record_fragment(src, &frag, now_ms);
            note_frag_refused(tx, group_registry, refused);
            recorded
        }
        None => Some(wire),
    }
}

/// TASK-256: count the cuts `record_fragment` refused since `before`.
fn note_frag_refused(
    tx: &Option<EventSink>,
    group_registry: &crate::group_session::GroupRegistry,
    before: u64,
) {
    let refused = group_registry.frag_refused_full() - before;
    if refused == 0 {
        return;
    }
    if let Some(sink) = tx {
        sink.note_group_frag_refused_full(refused);
    }
    tracing::warn!("TASK-256: a cut of group meta refused, every reassembly buffer taken");
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: everything needed to push an oversize group
/// meta as a Resource over an ALREADY RAISED Link.
///
/// Three references, not one: `ratchet` answers the question "is there a Link to this addressee"
/// (`established_link_id`, the same link over which the 1-1 delivery `MSGR-DELIVERY` runs), `links`
/// gives the session key, role and RTT, and `resource_links` is the transmitter itself. The
/// structure is assembled at the call site and lives for exactly one expression, so
/// `&RatchetRegistry` never appears next to a `&mut` of the same registry in the neighbouring
/// arguments.
///
/// No Link is raised HERE. This is a deliberate boundary of part 2: raising a Link for the sake of
/// meta is separate work (one would have to keep the LR/LP wait and a queue of deferred pushes, as
/// with the PQ bundle), while the segmentation of part 1 remains the floor, which works without any
/// Link at all.
pub(crate) struct MetaResourcePush<'a> {
    pub ratchet: &'a RatchetRegistry,
    pub links: &'a LinkRegistry,
    pub resource_links: &'a mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    /// TASK-170 §6: the pairs a send is sealed under, where a new outbound
    /// pair is recorded, and the direct legs that carry it (§3.1).
    pub pairs: &'a mut crate::pair_store::NodePairs,
}

impl<'a> MetaResourcePush<'a> {
    /// TASK-170 §5 step 5: the Link a push to `dest` takes is upgraded.
    fn link_upgraded(&self, dest: &[u8; ADDRESS_LEN]) -> bool {
        self.ratchet
            .established_link_id(dest)
            .and_then(|link_id| self.links.security(&link_id))
            .is_some_and(|security| {
                matches!(security, crate::link_state::LinkSecurity::Upgraded(_))
            })
    }

    pub fn new(
        ratchet: &'a RatchetRegistry,
        links: &'a LinkRegistry,
        resource_links: &'a mut HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
        pairs: &'a mut crate::pair_store::NodePairs,
    ) -> Self {
        Self {
            ratchet,
            links,
            resource_links,
            pairs,
        }
    }
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: send an oversize group meta as a Resource over
/// an already raised Link to the addressee.
/// The model is the PQ bundle's answer (`A3b: PQ-bundle answered via Resource`): the same
/// `start_send_untracked` with collision-retry ≤2 and a new `resource_random`, the same
/// `DataPacket::new_for_link`, the same `set_rtt` BEFORE the sender is created (`PKT-F6b`:
/// otherwise the transfer is set up with the conservative `ASSUMED_RTT`, and retransmissions are
/// counted for the wrong scene).
///
/// The payload is **the same signed wire** that would have gone in one packet: the receiving side
/// of the assembled Resource already exists and does not change by a single byte
/// (`ingest_link_lxmf` → `handle_incoming_group_meta`), because today an ordinary LXMF Resource
/// arrives by this same path. The envelope `min_crypto::pair_envelope::seal` is not needed here and
/// would be harmful: the Link already encrypts each part (`seal_link`), and a second layer would
/// make the stitched result unparseable for the receiver.
///
/// Why this does not replace the split: a Resource is point-to-point over a raised Link, while meta
/// must also travel to places where there is no Link (including forwarding through a group member).
/// So `false` here is not an error but the normal answer "there is no Link", after which the caller
/// splits by part 1.
///
/// The frame budget holds by construction, not by a check: the parts of the Resource are cut by
/// `min_resource::consts::SDU` = [`min_packet::mtu::LINK_MDU`], and a LINK packet with such a
/// payload
/// is exactly [`min_packet::mtu::ORIGINATOR_WIRE_MAX`]. The test
/// `tests/group_meta_resource_push.rs`
/// pins this claim: it measures every generated frame, and does not repeat the arithmetic.
///
/// TASK-170 §7.1: the same push carries an offline envelope with a pair seed
/// (`what` names the payload in the log); the receiver opens it on the same
/// delivery-lane branch as any Resource on a Link.
async fn push_group_meta_via_resource<T: Transport>(
    transport: &T,
    push: &mut MetaResourcePush<'_>,
    dest_hash: [u8; ADDRESS_LEN],
    signed_lxmf: &[u8],
    what: &'static str,
    watch: Option<[u8; crate::resource_session::WATCH_TOKEN_LEN]>,
) -> bool {
    let Some(link_id) = push.ratchet.established_link_id(&dest_hash) else {
        return false;
    };
    push_resource_watched(
        transport,
        push,
        link_id,
        dest_hash,
        signed_lxmf,
        what,
        watch,
    )
    .await
}

/// The Resource push of [`push_group_meta_via_resource`] on `link_id`, any
/// Link to `dest_hash` this node holds. `false`: the Link is gone, or the
/// transfer did not start.
async fn push_resource_on_link<T: Transport>(
    transport: &T,
    push: &mut MetaResourcePush<'_>,
    link_id: [u8; min_packet::LINK_ID_LEN],
    dest_hash: [u8; ADDRESS_LEN],
    signed_lxmf: &[u8],
    what: &'static str,
) -> bool {
    push_resource_watched(transport, push, link_id, dest_hash, signed_lxmf, what, None).await
}

/// [`push_resource_on_link`], and with `watch` the receiver's proof comes
/// back under that token (`GROUP-META-RESOURCE-UNTRACKED`).
async fn push_resource_watched<T: Transport>(
    transport: &T,
    push: &mut MetaResourcePush<'_>,
    link_id: [u8; min_packet::LINK_ID_LEN],
    dest_hash: [u8; ADDRESS_LEN],
    signed_lxmf: &[u8],
    what: &'static str,
    watch: Option<[u8; crate::resource_session::WATCH_TOKEN_LEN]>,
) -> bool {
    // The key and the role come from one lookup, as on the `PKT-F12-mtu-policy` path: the AAD of
    // the outer layer is directional (anti-reflection), and a guessed role would mean the peer
    // opens none of the parts.
    let Some((link_key, link_role)) = push
        .links
        .derived_key(&link_id)
        .zip(push.links.get(&link_id).map(|s| s.role))
    else {
        return false;
    };
    let rctx = push
        .resource_links
        .entry(link_id)
        .or_insert_with(|| ResourceLinkContext::new(link_key, link_id, link_role));
    rctx.set_rtt(push.links.rtt(&link_id));
    // Collision-retry ≤2 with a new `resource_random`: the same invariant as for the other
    // `start_send` sites (advisor R4a).
    let mut adv: Option<(u8, Vec<u8>)> = None;
    for attempt in 0..3 {
        let started = match watch {
            Some(token) => rctx.start_send_watched(signed_lxmf, &random4(), &random4(), token),
            None => rctx.start_send_untracked(signed_lxmf, &random4(), &random4()),
        };
        match started {
            Ok(Some(a)) => {
                adv = Some(a);
                break;
            }
            // RES-OUTGOING-NOT-SERIALIZED measurement: the Link is busy, the meta has been queued
            // at rctx
            // and starts on its own at the next tick. Returning `false` here would launch ANOTHER,
            // segmented, send of the same meta (a duplicate), so the Resource path counts as
            // successful.
            Ok(None) => return true,
            Err(e) if attempt < 2 => warn!(
                error = %e, attempt,
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: meta start_send collision, retry"
            ),
            Err(e) => warn!(
                error = %e,
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: meta start_send failed"
            ),
        }
    }
    // The transfer could not be set up: we silently return `false`, and the meta goes out by
    // splitting. That is exactly the outcome for which the split remains the floor.
    let Some((ctx, payload)) = adv else {
        return false;
    };
    let pkt = DataPacket::new_for_link(link_id, payload, ctx);
    transport.broadcast(pkt.to_bytes()).await;
    info!(
        dest_hash = %hex::encode(dest_hash),
        link_id = %hex::encode(link_id),
        bytes = signed_lxmf.len(),
        what,
        "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: group meta went out as a Resource over the \
            raised Link"
    );
    true
}
async fn send_group_meta_segmented<T: Transport>(
    transport: &T,
    me: &PrivateIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: &PublicIdentity,
    signed_lxmf: &[u8],
    now_ms: i64,
    // TASK-170 §4: the confirmed pair the whole message was sealed under;
    // each fragment is sealed under it too.
    pair_seed: &[u8; min_crypto::pair_envelope::PAIR_SEED_LEN],
) -> Option<CutSent> {
    // The same `parse_carried` as on the receiving side: our own wire with a Welcome beyond the
    // single-packet cap would otherwise be read here as "not a group meta", and the oversize would
    // go out in one frame instead of being split.
    let parsed = min_lxmf::parse_carried(signed_lxmf).ok()?;
    if !is_segmentable_group_meta(&parsed) {
        return None;
    }
    let data_chunks: Vec<&[u8]> = signed_lxmf.chunks(GROUP_META_FRAG_CHUNK_BYTES).collect();
    let n_data = data_chunks.len();
    // `SIM-BLE-GROUP-MESSAGES-NEAR-ZERO`: one redundant part is the XOR of all the data parts,
    // padded with zeros to the full width. It costs 1/n of the airtime and saves the split from ANY
    // single lost part, whereas the loss of one part today buries the whole message (see the warn
    // below). With one part, parity degenerates into its duplicate, so we do not send it: a cost of
    // ×2 with zero benefit against the loss of the only part.
    let parity = (n_data >= 2).then(|| {
        let mut acc = vec![0u8; GROUP_META_FRAG_CHUNK_BYTES];
        for chunk in &data_chunks {
            for (o, b) in acc.iter_mut().zip(chunk.iter()) {
                *o ^= *b;
            }
        }
        acc
    });
    let total = n_data + usize::from(parity.is_some());
    if total == 0 || total > MAX_GROUP_META_FRAG_PARTS {
        // An explicit refusal, not a silent truncation: the ceiling of parts holds a burst at both
        // carried caps (the const assert above), and a message larger than that means that
        // somewhere
        // above the cap was removed, not that the split was unlucky.
        tracing::warn!(
            dest_hash = %hex::encode(dest_hash),
            len = signed_lxmf.len(),
            parts = total,
            cap = MAX_GROUP_META_FRAG_PARTS,
            "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: group meta does not split — more parts \
                than the slicing ceiling"
        );
        return None;
    }
    let mut blob_id = [0u8; min_lxmf::GROUP_META_FRAG_ID_LEN];
    {
        use rand::Rng;
        rand::rng().fill_bytes(&mut blob_id);
    }
    let timestamp = now_ms as f64 / 1000.0;
    let mut lost = 0usize;
    let mut retries = 0usize;
    let mut packets = Vec::with_capacity(total);
    let dropped_before = transport.dropped_frames();
    let to_send = data_chunks
        .iter()
        .copied()
        .chain(parity.as_deref())
        .enumerate();
    for (index, chunk) in to_send {
        let frag = min_lxmf::build_group_meta_frag(
            me,
            dest_hash,
            timestamp,
            &blob_id,
            index as u16,
            total as u16,
            chunk,
        );
        let envelope = min_crypto::pair_envelope::seal(recipient_pub, pair_seed, &frag);
        let wire = DataPacket::new(dest_hash, envelope, min_packet::CONTEXT_NONE).to_bytes();
        packets.extend(min_packet::compute_packet_hash(&wire));
        // The distinguisher of the split itself: if even one fragment went beyond the budget, the
        // cure did not take place, and one must not stay silent about it: from the outside it would
        // look exactly like a cured defect.
        if let Err(e) = min_packet::mtu::ensure_relayable(&wire) {
            tracing::error!(
                dest_hash = %hex::encode(dest_hash),
                len = e.len,
                budget = e.max,
                index,
                total,
                "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: the FRAGMENT itself is over budget — \
                    recompute GROUP_META_FRAG_CHUNK_BYTES"
            );
        }
        // The distinguisher "queue full" versus "no peers": for the first a repeat makes sense, for
        // the second it only burns the latency ceiling. The two are told apart by the drop counter,
        // which grows only when a frame has been discarded by the queue.
        let before = transport.dropped_frames();
        let mut sent = transport.broadcast(wire.clone()).await;
        let mut attempt = 0usize;
        while sent == 0
            && transport.dropped_frames() > before
            && attempt < GROUP_META_FRAG_SEND_RETRIES
        {
            attempt += 1;
            tokio::time::sleep(GROUP_META_FRAG_SEND_BACKOFF).await;
            sent = transport.broadcast(wire.clone()).await;
        }
        if sent == 0 {
            lost += 1;
        }
        retries += attempt;
        // The point of handing control over between parts: without it the `try_send` loop gives the
        // peer's writer not a single chance to get onto the processor, and the queue fills to the
        // ceiling within one tick.
        tokio::task::yield_now().await;
    }
    // `QUEUE-2`, but with a different price: for a non-integer send ONE hint was lost, whereas for
    // a
    // split the loss of ANY fragment buries the WHOLE message: the receiver holds the other parts,
    // and the stitching never happens. Hence here it is not a debug but a warn, and the number that
    // is counted is precisely the number of fragments that reached nobody.
    if lost > 0 {
        tracing::warn!(
            dest_hash = %hex::encode(dest_hash),
            lost,
            parts = total,
            dropped = transport.dropped_frames().saturating_sub(dropped_before),
            "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: some fragments went to no one — the \
                slicing will NOT assemble, message lost"
        );
    }
    tracing::debug!(
        dest_hash = %hex::encode(dest_hash),
        len = signed_lxmf.len(),
        parts = total,
        lost,
        retries,
        chunk = GROUP_META_FRAG_CHUNK_BYTES,
        "GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET: group meta sliced"
    );
    Some(CutSent {
        packets,
        need: n_data,
    })
}

/// TASK-170 §3.1: the direct leg. A Link to `dest_hash` raised here that
/// proved carries `envelope` at once; otherwise it waits for the Link being
/// raised, or a classic Link is raised for it. `false`: none can take it.
async fn carry_direct<T: Transport>(
    transport: &T,
    push: &mut MetaResourcePush<'_>,
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: &PublicIdentity,
    envelope: Vec<u8>,
    events_tx: &Option<EventSink>,
) -> bool {
    let note = |counter| {
        if let Some(sink) = events_tx {
            sink.note_pair(counter);
        }
    };
    if let Some(link_id) = push.pairs.carry.open_link(&dest_hash) {
        if push_resource_on_link(
            transport,
            push,
            link_id,
            dest_hash,
            &envelope,
            "pair-carry-direct",
        )
        .await
        {
            note(crate::pair_intake::PairCounter::CarrySentDirect);
            return true;
        }
        push.pairs.carry.forget_open(&dest_hash);
    }
    let envelope = match push.pairs.carry.enqueue(dest_hash, envelope) {
        crate::pair_carry::Enqueued::Joined => return true,
        crate::pair_carry::Enqueued::Full => {
            note(crate::pair_intake::PairCounter::CarryLost);
            return false;
        }
        crate::pair_carry::Enqueued::NoLink(envelope) => envelope,
    };
    // TASK-256: past the Links being raised the envelope waits for a slot
    // (`raise_waiting_carries`); a group of new members fills the cap at once.
    if !push.pairs.carry.has_slot() {
        let waits = push
            .pairs
            .carry
            .wait(dest_hash, recipient_pub.to_bytes(), envelope);
        note(if waits {
            crate::pair_intake::PairCounter::CarryWaiting
        } else {
            crate::pair_intake::PairCounter::CarryLost
        });
        return waits;
    }
    let built =
        crate::link_initiator::build_direct_link_request(dest_hash, recipient_pub.to_bytes());
    let lr_wire = built.lr.to_bytes();
    if !push.pairs.carry.raise(
        dest_hash,
        built.pending,
        envelope,
        tokio::time::Instant::now(),
    ) {
        note(crate::pair_intake::PairCounter::CarryLost);
        return false;
    }
    transport.broadcast(lr_wire).await;
    note(crate::pair_intake::PairCounter::CarryLinkRaised);
    true
}

/// TASK-256: raise the Links of the envelopes that waited for a slot, while
/// slots are free; called where a slot frees.
async fn raise_waiting_carries<T: Transport>(
    transport: &T,
    carry: &mut crate::pair_carry::CarryLegs,
    events_tx: &Option<EventSink>,
) {
    while let Some(waiting) = carry.next_waiting() {
        let mut envelopes = waiting.envelopes.into_iter();
        let Some(first) = envelopes.next() else {
            continue;
        };
        let built =
            crate::link_initiator::build_direct_link_request(waiting.dest, waiting.identity);
        let lr_wire = built.lr.to_bytes();
        carry.raise(
            waiting.dest,
            built.pending,
            first,
            tokio::time::Instant::now(),
        );
        for envelope in envelopes {
            carry.enqueue(waiting.dest, envelope);
        }
        transport.broadcast(lr_wire).await;
        if let Some(sink) = events_tx {
            sink.note_pair(crate::pair_intake::PairCounter::CarryLinkRaised);
        }
    }
}

/// TASK-170 §3.1: the envelopes of a direct leg whose Link got no proof go to
/// the storage node, over the same post-quantum client leg as an upload. The
/// envelope was sealed once; a node that charges a stamp gets its stamped
/// body (`stamped_body_of`) with the work paid over it.
///
/// TASK-245: `true` when the client leg to the node opened with them; the
/// group copies parked for a member who showed no life go the same way.
#[allow(clippy::too_many_arguments)]
async fn carry_via_node<T: Transport>(
    dest: [u8; ADDRESS_LEN],
    carried_envelopes: Vec<Vec<u8>>,
    clock: Clock,
    propagation_cfg: &crate::config::PropagationConfig,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) -> bool {
    let held = carried_envelopes.len();
    let (node_hash, node_stamp_cost) =
        match propagation_node(dest, &state.path_table, propagation_cfg) {
            Ok(node) => node,
            Err(why) => {
                debug!(
                    dest = %hex::encode(dest),
                    envelopes = held,
                    why = why.as_str(),
                    "TASK-170: direct Link got no proof and no storage node takes the envelopes"
                );
                client_channel::note_carry_lost(events_tx, held);
                return false;
            }
        };
    let stamped = propagation_cfg.upload_auth == crate::config::UploadAuth::Stamp;
    let cost = node_stamp_cost.unwrap_or(propagation_cfg.stamp_cost);
    if stamped && cost > crate::config::MAX_ACCEPTED_STAMP_COST {
        warn!(
            announced = cost,
            max = crate::config::MAX_ACCEPTED_STAMP_COST,
            "TASK-170: the storage node asks a stamp above the cap, envelopes not carried"
        );
        client_channel::note_carry_lost(events_tx, held);
        return false;
    }
    let mut envelopes = Vec::with_capacity(held);
    for envelope in carried_envelopes {
        let envelope = if stamped {
            let Some(mut body) = min_ratchet::offline_envelope::stamped_body_of(&envelope) else {
                client_channel::note_carry_lost(events_tx, 1);
                continue;
            };
            let material = crate::stamp::envelope_stamp_material(&body);
            match tokio::task::spawn_blocking(move || {
                crate::stamp::generate_envelope_stamp(&material, cost)
            })
            .await
            {
                Ok(stamp) => body.extend_from_slice(&stamp),
                Err(e) => {
                    warn!(error = %e, "TASK-170: carry stamp join failed");
                    client_channel::note_carry_lost(events_tx, 1);
                    continue;
                }
            }
            body
        } else {
            envelope
        };
        envelopes.push(envelope);
    }
    if envelopes.is_empty() {
        return false;
    }
    let carried = envelopes.len();
    let facts = pq_upgrade::responder_facts(
        &node_hash,
        crate::link_pq::PqLeg::Client,
        &state.path_table,
        &state.store,
    );
    let leg = crate::client_channel::ClientLeg::Carry { dest, envelopes };
    if let Err(reason) = client_channel::open(
        node_hash,
        leg,
        facts,
        clock,
        my_lxmf_dest,
        transport,
        events_tx,
        state,
    )
    .await
    {
        info!(
            dest = %hex::encode(dest),
            node = %hex::encode(node_hash),
            ?reason,
            "TASK-170: no post-quantum Link to the storage node, envelopes not carried"
        );
        client_channel::note_carry_lost(events_tx, carried);
        return false;
    }
    true
}

/// TASK-245: the group copies to a member who showed no life since they
/// went ([`crate::pair_proof::ProofWait::park`]) go to a storage node once,
/// as catch-ups in an offline envelope to the member's prekey, after the
/// membership check of a resend. Each copy reports `OnNode` or `Lost`.
#[allow(clippy::too_many_arguments)]
async fn park_on_node<T: Transport>(
    me: &PrivateIdentity,
    clock: Clock,
    propagation_cfg: &crate::config::PropagationConfig,
    my_lxmf_dest: &Destination,
    transport: &T,
    events_tx: &Option<EventSink>,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) {
    let now_ms = clock.unix_ms_i64();
    for parked in state.pairs.proofs.park(now) {
        let peer = parked.peer;
        let copies: Vec<(Vec<u8>, i64)> = parked
            .resend
            .iter()
            .filter_map(|payload| match payload {
                crate::pair_wait::WaitPayload::GroupApp {
                    group_id,
                    msg_ts_ms,
                    ..
                } => Some((group_id.to_vec(), *msg_ts_ms)),
                crate::pair_wait::WaitPayload::Wire(_) => None,
            })
            .collect();
        let envelopes = park_envelopes(me, peer, parked.resend, events_tx, now_ms, state);
        let on_node = !envelopes.is_empty()
            && carry_via_node(
                peer,
                envelopes,
                clock,
                propagation_cfg,
                my_lxmf_dest,
                transport,
                events_tx,
                state,
            )
            .await;
        if let Some(sink) = events_tx {
            sink.note_group_parked(on_node, copies.len());
        }
        info!(
            dest = %hex::encode(peer),
            copies = copies.len(),
            on_node,
            "TASK-245: group copies to a member with no life parked on a storage node"
        );
        let status = if on_node {
            crate::events::GroupCopy::OnNode
        } else {
            crate::events::GroupCopy::Lost
        };
        for (group_id, msg_ts_ms) in copies {
            emit(
                events_tx,
                NodeEvent::GroupCopyStatus {
                    group_id,
                    msg_ts_ms,
                    member_dest_hash: peer,
                    status,
                },
            );
        }
    }
}

/// TASK-245: `waiting` to `peer` as catch-ups sealed to its prekey; empty
/// when the peer has no bound identity or no prekey fit to seal to.
fn park_envelopes(
    me: &PrivateIdentity,
    peer: [u8; ADDRESS_LEN],
    waiting: Vec<crate::pair_wait::WaitPayload>,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    state: &NodeLoopState,
) -> Vec<Vec<u8>> {
    let Some(identity) =
        crate::pq_bundle_session::bound_identity(&peer, &state.path_table, Some(&state.store))
    else {
        return Vec::new();
    };
    let prekey = fit_prekey(
        state.store.known_dest_prekey(peer).ok().flatten(),
        &state.pairs.proofs,
        &peer,
    );
    let Some((prekey, mlkem_ek)) = prekey.as_ref().and_then(|k| {
        <&[u8; min_ratchet::pqxdh::MLKEM1024_EK_LEN]>::try_from(k.mlkem_ek.as_slice())
            .ok()
            .map(|ek| (k, ek))
    }) else {
        return Vec::new();
    };
    let (wires, _) = wires_to_release(
        me,
        peer,
        &identity,
        waiting,
        &state.group_registry,
        events_tx,
        now_ms,
        Release::Resend,
    );
    wires
        .iter()
        .filter_map(|wire| {
            min_ratchet::offline_envelope::seal_offline_envelope(
                &peer,
                &prekey.x25519_pub,
                mlkem_ek,
                wire,
            )
            .map_err(|e| warn!(error = %e, "TASK-245: parked copy not sealed"))
            .ok()
        })
        .collect()
}

/// TASK-170 §7.1: send what waits for `peer` if a message to it seals now
/// (`pair_send::sealable`). `true` when released.
async fn release_bundle_wait<T: Transport>(
    peer: [u8; ADDRESS_LEN],
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    state: &mut NodeLoopState,
) -> bool {
    if !state.pairs.wait.holds(&peer) {
        return false;
    }
    let Some(identity) =
        crate::pq_bundle_session::bound_identity(&peer, &state.path_table, Some(&state.store))
    else {
        return false;
    };
    let prekey = fit_prekey(
        state.store.known_dest_prekey(peer).ok().flatten(),
        &state.pairs.proofs,
        &peer,
    );
    let target = crate::pair_send::SealTarget {
        dest: peer,
        identity: &identity,
        prekey: prekey.as_ref(),
    };
    let now_s = u64::try_from(now_ms).unwrap_or(0) / 1000;
    if !crate::pair_send::sealable(&target, &state.pairs.registry, now_s) {
        return false;
    }
    let waiting = state.pairs.wait.take(&peer);
    let (wires, released) = wires_to_release(
        me,
        peer,
        &identity,
        waiting,
        &state.group_registry,
        events_tx,
        now_ms,
        Release::Bundle,
    );
    let mut push = MetaResourcePush::new(
        &state.ratchet_registry,
        &state.link_registry,
        &mut state.resource_links,
        &mut state.pairs,
    );
    for wire in wires {
        send_opportunistic(
            transport,
            me,
            peer,
            &identity,
            &wire,
            &mut state.blocked_sends,
            events_tx,
            &mut state.store,
            now_ms,
            &mut push,
        )
        .await;
        // §7.3: what went under a pair is kept, so a dead pair sends it
        // again — a release is no exception.
        let key = min_identity::full_hash(&wire);
        let recorded =
            push.pairs
                .proofs
                .attach_resend(&peer, &key, crate::pair_wait::WaitPayload::Wire(wire));
        if let Some(sink) = events_tx {
            sink.note_unproven(&recorded, push.pairs.proofs.bytes());
        }
    }
    if let Some(sink) = events_tx {
        sink.note_bundle_wait(crate::pair_wait::WaitCounter::Released, released);
    }
    info!(
        dest = %hex::encode(peer),
        released,
        "TASK-170: the peer seals now, waiting sends released"
    );
    true
}

/// Why [`wires_to_release`] runs: the drops of a resend count apart (§7.3).
#[derive(Clone, Copy)]
enum Release {
    /// Part B came (§7.1).
    Bundle,
    /// The pair died (§7.3).
    Resend,
    /// A member named messages it cannot open (TASK-220).
    Nack,
}

/// TASK-170 §5 step 5, §7.1: what `peer` gets of its `waiting` sends — the
/// signed LXMFs as they are, then its group messages as catch-ups, by group
/// in the order they waited — and how many messages that carries. A group
/// this node no longer holds, or one whose tree has no leaf signed by
/// `identity`, drops its messages by name; so does a batch the builder
/// refuses.
#[allow(clippy::too_many_arguments)]
fn wires_to_release(
    me: &PrivateIdentity,
    peer: [u8; ADDRESS_LEN],
    identity: &PublicIdentity,
    waiting: Vec<crate::pair_wait::WaitPayload>,
    groups: &crate::group_session::GroupRegistry,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    cause: Release,
) -> (Vec<Arc<[u8]>>, usize) {
    use crate::pair_proof::ResendCounter;
    use crate::pair_wait::{WaitCounter, WaitPayload};
    let note = |counter: WaitCounter, count: usize| {
        let Some(sink) = events_tx.as_ref().filter(|_| count > 0) else {
            return;
        };
        match (cause, counter) {
            (Release::Nack, _) => {
                sink.note_group_nack(crate::group_nack::NackCounter::Refused, count)
            }
            (Release::Resend, WaitCounter::DroppedGroup) => {
                sink.note_resend(ResendCounter::DroppedGroup, count)
            }
            (Release::Resend, WaitCounter::DroppedMember) => {
                sink.note_resend(ResendCounter::DroppedMember, count)
            }
            _ => sink.note_bundle_wait(counter, count),
        }
    };
    let mut wires = Vec::new();
    let mut by_group: Vec<(Arc<[u8]>, Vec<min_lxmf::CatchupMessage>)> = Vec::new();
    for payload in waiting {
        match payload {
            WaitPayload::Wire(wire) => wires.push(wire),
            WaitPayload::GroupApp {
                group_id,
                msg_ts_ms,
                body,
            } => {
                let message = min_lxmf::CatchupMessage {
                    msg_ts_ms,
                    body: body.to_vec(),
                };
                match by_group.iter_mut().find(|(gid, _)| *gid == group_id) {
                    Some((_, messages)) => messages.push(message),
                    None => by_group.push((group_id, vec![message])),
                }
            }
        }
    }
    let mut released = wires.len();
    let sign_key = identity.sign_pub_bytes();
    for (group_id, messages) in by_group {
        let Some(session) = groups.session(&group_id) else {
            note(WaitCounter::DroppedGroup, messages.len());
            warn!(
                dest = %hex::encode(peer),
                group = %hex::encode(&group_id),
                dropped = messages.len(),
                "TASK-170: the group is gone, waiting messages dropped"
            );
            continue;
        };
        if !session.has_member_signature_key(&sign_key, None) {
            note(WaitCounter::DroppedMember, messages.len());
            warn!(
                dest = %hex::encode(peer),
                group = %hex::encode(&group_id),
                dropped = messages.len(),
                "TASK-170: the peer is no longer a member, waiting messages dropped"
            );
            continue;
        }
        let lens: Vec<usize> = messages.iter().map(|m| m.body.len()).collect();
        let timestamp = now_ms as f64 / 1000.0;
        for batch in crate::group_app::catchup_batches(group_id.len(), &lens) {
            let count = batch.len();
            let catchup = min_lxmf::GroupCatchup {
                group_id: group_id.to_vec(),
                messages: messages[batch].to_vec(),
            };
            match min_lxmf::build_group_catchup(me, peer, timestamp, &catchup) {
                Ok(wire) => {
                    wires.push(Arc::from(wire));
                    released += count;
                }
                Err(e) => {
                    note(WaitCounter::CatchupTooLarge, count);
                    warn!(
                        dest = %hex::encode(peer),
                        error = %e,
                        dropped = count,
                        "TASK-170: catch-up refused by its builder"
                    );
                }
            }
        }
    }
    (wires, released)
}

/// TASK-170 §7.1: a peer that seals no message now holds `payload` until its
/// part B comes. `Dropped` past the queue's caps, else `Held`.
fn wait_for_bundle(
    wait: &mut crate::pair_wait::BundleWait,
    events_tx: &Option<EventSink>,
    dest_hash: [u8; ADDRESS_LEN],
    payload: crate::pair_wait::WaitPayload,
) -> OpportunisticSend {
    use crate::pair_wait::{WaitCounter, WaitDropped};
    let counter = match wait.push(dest_hash, payload, tokio::time::Instant::now()) {
        Ok(()) => WaitCounter::Queued,
        Err(WaitDropped::Cap) => WaitCounter::DroppedCap,
    };
    if let Some(sink) = events_tx {
        sink.note_bundle_wait(counter, 1);
    }
    if counter == WaitCounter::DroppedCap {
        warn!(
            dest_hash = %hex::encode(dest_hash),
            "TASK-170: the bundle wait is full, send dropped"
        );
        return OpportunisticSend::Dropped;
    }
    debug!(
        dest_hash = %hex::encode(dest_hash),
        "TASK-170: no prekey fit to carry a pair, the send waits for part B"
    );
    OpportunisticSend::Held
}

/// TASK-170 §7.1: whether a send to `dest_hash` now would wait for its part
/// B — the funnel's `NeedsBundle`, asked before the message is built, for a
/// sender that queues something other than the wire (§5 step 5).
fn waits_for_bundle(
    store: &min_store::Store,
    pairs: &crate::pair_store::NodePairs,
    dest_hash: [u8; ADDRESS_LEN],
    identity: &PublicIdentity,
    now_ms: i64,
) -> bool {
    if !identity.is_pq_bound() {
        return false;
    }
    let prekey = fit_prekey(
        store.known_dest_prekey(dest_hash).ok().flatten(),
        &pairs.proofs,
        &dest_hash,
    );
    let target = crate::pair_send::SealTarget {
        dest: dest_hash,
        identity,
        prekey: prekey.as_ref(),
    };
    let now_s = u64::try_from(now_ms).unwrap_or(0) / 1000;
    !crate::pair_send::sealable(&target, &pairs.registry, now_s)
}

/// TASK-170 §7.3: `prekey` of `peer` as the funnel takes it. An SPK found
/// stale is unfit, so a send waits and part B is pulled from the peer.
fn fit_prekey(
    prekey: Option<min_store::known_dest::PeerPrekey>,
    proofs: &crate::pair_proof::ProofWait,
    peer: &[u8; ADDRESS_LEN],
) -> Option<min_store::known_dest::PeerPrekey> {
    prekey.filter(|k| !proofs.spk_stale(peer, &k.x25519_pub))
}

/// TASK-170 §7.3: part B of `peer` bound from the peer itself — a pull goes
/// to the owner directly; the cache is not asked (step 4c) — ends a dead SPK
/// suspicion.
fn note_part_b_from_owner(peer: [u8; ADDRESS_LEN], state: &mut NodeLoopState) {
    if let Some(prekey) = state.store.known_dest_prekey(peer).ok().flatten() {
        state.pairs.proofs.note_part_b(&peer, &prekey.x25519_pub);
    }
}

/// TASK-170 §7.1: the tick of the bundle wait. Drops what waited past its
/// term, releases the peers that seal now, and pulls part B for the rest —
/// one pull per peer at a time. A pull's progress restarts its peer's term;
/// a pull that restarts does not.
async fn drive_bundle_wait<T: Transport>(
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) {
    bundle_relay::end_finished_send_waits(state);
    if state.pairs.wait.is_empty() {
        // A message held for its sender's bundle waits on the storage node
        // too (TASK-170 (e)).
        bundle_relay::ask_storage_node(now, transport, events_tx, state).await;
        return;
    }
    for pull in state.bundle_pulls.values() {
        if pull.last_progress > pull.created_at {
            state
                .pairs
                .wait
                .note_progress(&pull.peer, pull.last_progress);
        }
    }
    let dropped = state.pairs.wait.expire(now);
    if dropped > 0 {
        if let Some(sink) = events_tx {
            sink.note_bundle_wait(crate::pair_wait::WaitCounter::DroppedTtl, dropped);
        }
        warn!(
            dropped,
            "TASK-170: part B never came, waiting sends dropped"
        );
    }
    let peers: Vec<_> = state.pairs.wait.peers().copied().collect();
    for peer in peers {
        if release_bundle_wait(peer, me, transport, events_tx, now_ms, state).await {
            continue;
        }
        if state.bundle_pulls.values().any(|p| p.peer == peer) {
            continue;
        }
        // The owner said "busy": it is asked again only when it said so (TASK-170 (e)).
        if state.bundle_relay.is_owner_busy(&peer, now) {
            continue;
        }
        let (identity, want) = match pq_readiness(&peer, &state.path_table, &state.store) {
            PqReadiness::Bound(identity) => {
                if !crate::pq_bundle_session::serves_prekey(&peer, &identity) {
                    continue;
                }
                (identity, PqBundleWant::Prekey)
            }
            PqReadiness::NeedsBundle(core) => (core, PqBundleWant::Verify),
            PqReadiness::Unknown => continue,
        };
        let noted = note_prekey_intent(&state.store, peer, PullIntent::ToSend);
        initiate_bundle_pull(
            peer,
            identity,
            want,
            noted,
            transport,
            &state.bundle_relay,
            &mut state.bundle_pulls,
            events_tx,
        )
        .await;
    }
    bundle_relay::ask_storage_node(now, transport, events_tx, state).await;
}

/// REFACTOR-2: best-effort opportunistic LXMF hint send. Seals the already
/// signed LXMF bytes to `recipient_pub` under a pair
/// (`pair_send::seal_for_peer`), wraps in a `DataPacket{dest, CONTEXT_NONE}` and
/// hands it to the transport for broadcast. Per-site tracing stays at the
/// call-site so it can carry site-specific fields (group/peer/role/etc).
#[allow(clippy::too_many_arguments)]
async fn send_opportunistic<T: Transport>(
    transport: &T,
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: our own identity is needed here, because splitting
    // an
    // oversize group meta SIGNS each fragment. Splitting earlier, before placing into the queue of
    // the held-back, is not allowed: `MAX_BLOCKED_SENDS_PER_PEER` = 8, while Welcome@6 and the
    // add-burst give dozens of parts, that is, the very first split would knock the queue out
    // entirely.
    me: &PrivateIdentity,
    dest_hash: [u8; ADDRESS_LEN],
    recipient_pub: &PublicIdentity,
    signed_lxmf: &[u8],
    blocked: &mut HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    events_tx: &Option<EventSink>,
    // `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: the durable mirror of the queue. Threading it through
    // all
    // the calls is a deliberate price, and the neighbouring comment at `drive_blocked_sends`
    // explains
    // why it was not worth it for the TIME MAP, but here it is: the hold happens exactly here, and
    // there is no other place in the node that sees EVERY held-back send. The engine cannot be the
    // synchronisation point: its arm goes out as soon as the pull has started, and a send held back
    // while a pull was already under way would never get into the mirror.
    //
    // `&mut`, not `&`: `Store` is not `Sync`, and a shared reference across `.await` would make the
    // node's future non-`Send`.
    store: &mut min_store::Store,
    now_ms: i64,
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: the Resource sender over an already raised
    // Link, if the site has one at hand. `None` is a legitimate answer "there is no context", not a
    // forgotten argument: at some sites (module tests, paths without Links) there cannot be one,
    // and
    // then the floor of part 1, the split, works.
    push: &mut MetaResourcePush<'_>,
) -> OpportunisticSend {
    // ANNOUNCE-A5, fail-closed: an addressee known only by a slim card cannot be sent to
    // PHYSICALLY,
    // not "undesirably". `min_crypto::pair_envelope::seal` salts the HKDF with the value
    // `recipient.hash()`, and for a core-only identity that is the hash of the core keys, not the
    // address: the recipient salts with its real hash and gets a different key ⇒ the AEAD tag does
    // not match. Before A5 no such state existed (keys came in the card), so there was no check,
    // and
    // without it every such call put a packet on the air that was certain not to open. Whoever can
    // pulls the bundle and retries (see the `kp_req` retry tick).
    if !recipient_pub.is_pq_bound() {
        // We hold it back: opportunistic streams (group meta, group app messages, receipts) have no
        // retry at all, and "skipping" would mean losing the first message to each new contact,
        // that
        // is, the group invitation. The queue is drained on `PqBundleBound`, when there is
        // something
        // to encrypt with.
        // `QUEUE-3`: the depth per peer was capped from the very beginning, but the number of peers
        // was not. A new peer past the cap does not evict an old one:
        // eviction would trade a queue already taken for one not yet taken.
        //
        // TASK-256: it waits in the bundle wait instead of losing the send —
        // a group of more than 64 peers new to its creator is the ordinary
        // case. Memory only, unlike `blocked_sends`. A peer already waiting
        // there keeps its later sends there, in order.
        if push.pairs.wait.holds(&dest_hash)
            || (!blocked.contains_key(&dest_hash) && blocked.len() >= MAX_BLOCKED_SEND_PEERS)
        {
            return wait_for_bundle(
                &mut push.pairs.wait,
                events_tx,
                dest_hash,
                crate::pair_wait::WaitPayload::Wire(Arc::from(signed_lxmf)),
            );
        }
        let q = blocked.entry(dest_hash).or_default();
        // `QUEUE-1`: previously there was an `if` WITHOUT an `else` here, and an overflow silently
        // dropped the send: the same `debug!` with the same `held`, the same `false`. The cap is
        // deliberate (`MAX_BLOCKED_SENDS_PER_PEER`), the distinguisher was missing.
        if q.len() >= MAX_BLOCKED_SENDS_PER_PEER {
            if let Some(sink) = events_tx {
                sink.note_opportunistic_dropped_queue_full();
            }
            tracing::warn!(
                dest_hash = %hex::encode(dest_hash),
                held = q.len(),
                cap = MAX_BLOCKED_SENDS_PER_PEER,
                "QUEUE-1: held queue for the peer full — send LOST (this flow has no retry)"
            );
            return OpportunisticSend::Dropped;
        }
        q.push(signed_lxmf.to_vec());
        // The mirror is written AFTER the queue in RAM has accepted the send: both ceilings above
        // have
        // already said their word, and nothing that did not fit into memory reaches the disk. A
        // mirror
        // error does NOT drop the send: the working set is still in RAM, only durability is lost,
        // but
        // one must not stay silent about it: a locked Store honestly returns `Locked` here.
        if let Err(e) = store.blocked_send_push(&dest_hash, signed_lxmf, now_ms) {
            tracing::warn!(
                dest_hash = %hex::encode(dest_hash),
                error = %e,
                "A5-HOLD: held send not written to the durable mirror — survives the hold, but \
                    not a restart"
            );
        }
        tracing::debug!(
            dest_hash = %hex::encode(dest_hash),
            held = q.len(),
            "A5: recipient without PQ bundle — send held until binding"
        );
        return OpportunisticSend::Held;
    }
    // TASK-170 §7.1: the seal goes through the funnel. A peer with no prekey
    // fit to carry a pair — epoch 0 included — waits for its part B; a
    // carrying envelope no leg takes is lost, and counted where it was
    // refused (§8: there is no classic fallback).
    let prekey = store.known_dest_prekey(dest_hash).unwrap_or_else(|e| {
        warn!(error = %e, "TASK-170: peer prekey unreadable, sealing without it");
        None
    });
    let prekey = fit_prekey(prekey, &push.pairs.proofs, &dest_hash);
    let target = crate::pair_send::SealTarget {
        dest: dest_hash,
        identity: recipient_pub,
        prekey: prekey.as_ref(),
    };
    let now_s = u64::try_from(now_ms).unwrap_or(0) / 1000;
    let (envelope, pair_seed) = match crate::pair_send::seal_for_peer(
        me,
        &target,
        &mut push.pairs.registry,
        signed_lxmf,
        now_s,
    ) {
        crate::pair_send::PeerSeal::Packet(envelope, seed) => (envelope, seed),
        crate::pair_send::PeerSeal::Envelope(carrying) => {
            if (push.pairs.carry.trusts_held(&dest_hash)
                && push_group_meta_via_resource(
                    transport,
                    push,
                    dest_hash,
                    &carrying,
                    "pair-carry",
                    None,
                )
                .await)
                || carry_direct(
                    transport,
                    push,
                    dest_hash,
                    recipient_pub,
                    carrying,
                    events_tx,
                )
                .await
            {
                if let Some(spk) = prekey.as_ref().map(|k| k.x25519_pub) {
                    note_transfer(push, events_tx, dest_hash, signed_lxmf, spk);
                }
                return OpportunisticSend::Sent;
            }
            return OpportunisticSend::Dropped;
        }
        crate::pair_send::PeerSeal::NeedsBundle => {
            return wait_for_bundle(
                &mut push.pairs.wait,
                events_tx,
                dest_hash,
                crate::pair_wait::WaitPayload::Wire(Arc::from(signed_lxmf)),
            );
        }
    };
    let pkt = DataPacket::new(dest_hash, envelope, min_packet::CONTEXT_NONE);
    let wire = pkt.to_bytes();
    // GROUP-WIRE-NO-SIZE-GATE: before this fix the opportunistic path called `to_bytes()` and
    // checked
    // the size budget NOT ONCE: all group traffic (app-msg, Welcome, Commit, kp_resp) went beyond
    // the
    // MTU silently. Measured: a short group text ("hello mesh") = 439 B, the text ceiling in one
    // packet
    // is exactly 46 bytes (`ORIGINATOR_WIRE_MAX` = 475), a Welcome for 2 members = 847 B. The
    // numbers
    // are not frozen by the comment: they are pinned by
    // `tests/group_wire_size_gate.rs` (`GROUP-WIRE-SIZE-GATE-STALE-432`).
    //
    // Why warn and not refusal: exceeding here is not a loss. Our transports survive it (TCP: an
    // HDLC
    // frame of any length; BLE: its own fragmentation, `ble::fragment`, assembly ceiling 64 KiB),
    // and it
    // becomes a loss only on an RNS interface with a hard MTU of 500 (LoRa/RNode). Dropping the
    // send
    // would mean refusing the user an ordinary group message: the same decision, for the same
    // reason,
    // as `sender::build_ratchet_datapacket` on the 1-1 path. The split of large group traffic by
    // Resource is a separate slice.
    if let Err(e) = min_packet::mtu::ensure_relayable(&wire) {
        // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: from this point the excess is not only
        // recorded but
        // also cured, where the receiver knows how to assemble the split back. The point is chosen
        // here,
        // and not at the meta assembly sites, precisely because the held-back sends released from
        // the
        // queue go through the same path: there are 26 assembly sites, and this is one point.
        //
        // Part 2 stands BEFORE part 1 and only inside this branch: a Resource is taken when the
        // Link to
        // the addressee is already raised, and then, instead of N separate Data frames, one
        // transfer
        // with a proof-of-receipt goes. An oversize meta does not enter here at all: a short group
        // message remains one cheap packet, as before.
        //
        // The class gate is shared with the split (`is_segmentable_group_meta`), and this is not
        // decoration: on the receiving side the assembled Resource hands the wire to
        // `handle_incoming_group_meta`, that is, to exactly the dispatcher for which the list of
        // fields
        // is written. If the gates diverged, the meta would go as a Resource to a place where
        // nobody
        // would parse it.
        // TASK-170 §5 step 5, TASK-229: group meta rides a Resource only under
        // an upgraded Link's key. A catch-up carries group plaintext, and a
        // Commit or a Welcome has only MLS under the Link, which is X25519 in
        // Min too: a classical Link key would be the hole on the PQ axis.
        // Otherwise the fragments go under the pair.
        //
        // `GROUP-META-RESOURCE-UNTRACKED`: the Resource waits for its proof in
        // the proof registry like the fragments do, so a Link B forgot by
        // restarting ends in a dead-pair verdict, and the retry of what was
        // lost goes on a new pair instead of riding that Link again.
        let watch: [u8; crate::resource_session::WATCH_TOKEN_LEN] = rand::random();
        if push.link_upgraded(&dest_hash)
            && min_lxmf::parse_carried(signed_lxmf)
                .ok()
                .is_some_and(|m| is_segmentable_group_meta(&m))
            && push_group_meta_via_resource(
                transport,
                push,
                dest_hash,
                signed_lxmf,
                "group-meta",
                Some(watch),
            )
            .await
        {
            note_unproven(push, events_tx, dest_hash, signed_lxmf, vec![watch], 1);
            return OpportunisticSend::Sent;
        }
        if let Some(cut) = send_group_meta_segmented(
            transport,
            me,
            dest_hash,
            recipient_pub,
            signed_lxmf,
            now_ms,
            &pair_seed,
        )
        .await
        {
            note_unproven(
                push,
                events_tx,
                dest_hash,
                signed_lxmf,
                cut.packets,
                cut.need,
            );
            return OpportunisticSend::Sent;
        }
        tracing::warn!(
            dest_hash = %hex::encode(dest_hash),
            len = e.len,
            budget = e.max,
            "GROUP-WIRE-NO-SIZE-GATE: opportunistic packet over the size budget — will pass over \
                TCP/BLE, but not over an RNS interface with MTU 500"
        );
    }
    // Observability (the silent-drop class, cf. HDLC frame loss): broadcast returns the number of
    // peers
    // to whom the frame managed to be put in the queue. `sent==0` = the best-effort hint went
    // nowhere.
    // Not an error (real messages go through the reliable outbox), but WHY exactly zero is a
    // question
    // with different cures, and until `QUEUE-2` it stayed unanswered.
    // TASK-170 §7.3: what went under the confirmed pair waits for its proof.
    let packets = min_packet::compute_packet_hash(&wire).into_iter().collect();
    note_unproven(push, events_tx, dest_hash, signed_lxmf, packets, 1);
    let dropped_before = transport.dropped_frames();
    let sent = transport.broadcast(wire).await;
    if sent == 0 {
        let delta = transport.dropped_frames().saturating_sub(dropped_before);
        tracing::debug!(
            dest_hash = %hex::encode(dest_hash),
            dropped = delta,
            why = explain_zero_sent(delta),
            "opportunistic hint reached 0 peers (best-effort, no reliable path used)"
        );
    }
    OpportunisticSend::Sent
}

/// TASK-170 §7.3: `signed_lxmf` went to `dest_hash` under its confirmed pair
/// in `packets`, and waits for `need` of their proofs.
fn note_unproven(
    push: &mut MetaResourcePush<'_>,
    events_tx: &Option<EventSink>,
    dest_hash: [u8; ADDRESS_LEN],
    signed_lxmf: &[u8],
    packets: Vec<[u8; min_identity::TRUNCATED_HASH_LEN]>,
    need: usize,
) {
    let recorded = push.pairs.proofs.record(
        dest_hash,
        min_identity::full_hash(signed_lxmf),
        packets,
        need,
        tokio::time::Instant::now(),
    );
    if let Some(sink) = events_tx {
        sink.note_unproven(&recorded, push.pairs.proofs.bytes());
    }
}

/// TASK-170 §7.3: `signed_lxmf` went to `dest_hash` in a carrying envelope
/// on its SPK `spk`, and waits for B's ack.
fn note_transfer(
    push: &mut MetaResourcePush<'_>,
    events_tx: &Option<EventSink>,
    dest_hash: [u8; ADDRESS_LEN],
    signed_lxmf: &[u8],
    spk: [u8; 32],
) {
    let recorded = push.pairs.proofs.record_transfer(
        dest_hash,
        min_identity::full_hash(signed_lxmf),
        spk,
        tokio::time::Instant::now(),
    );
    if let Some(sink) = events_tx {
        sink.note_unproven(&recorded, push.pairs.proofs.bytes());
    }
}

/// TASK-170 §7.3: a proof of a packet that went under a pair, checked
/// against the peer it went to.
fn prove_unproven(
    proof: &min_packet::ProofPacket,
    events_tx: &Option<EventSink>,
    state: &mut NodeLoopState,
) {
    let Some(peer) = state.pairs.proofs.peer_of(&proof.packet_hash) else {
        return;
    };
    let identity =
        crate::pq_bundle_session::bound_identity(&peer, &state.path_table, Some(&state.store));
    if !identity.is_some_and(|identity| proof.verify(&identity)) {
        debug!(peer = %hex::encode(peer), "TASK-170: a proof not by its peer — ignored");
        return;
    }
    state.pairs.proofs.on_proof(&proof.packet_hash);
    if let Some(sink) = events_tx {
        sink.set_unproven_bytes(state.pairs.proofs.bytes());
    }
    // TASK-245: a group copy proved by its member.
    for (member, payload) in state.pairs.proofs.take_proved() {
        if let crate::pair_wait::WaitPayload::GroupApp {
            group_id,
            msg_ts_ms,
            ..
        } = payload
        {
            emit(
                events_tx,
                NodeEvent::GroupCopyStatus {
                    group_id: group_id.to_vec(),
                    msg_ts_ms,
                    member_dest_hash: member,
                    status: crate::events::GroupCopy::Proven,
                },
            );
        }
    }
}

/// TASK-170 §7.3: the tick of the proof registry. Drops what is past the
/// horizon; a pair found dead is dropped, so the next send to its peer
/// carries a new seed, and what the classes of §5 step 5 keep goes again —
/// group messages as catch-ups after the same membership check as a
/// release. A 1-1 message resends from its outbox.
async fn drive_proof_wait<T: Transport>(
    me: &PrivateIdentity,
    transport: &T,
    events_tx: &Option<EventSink>,
    now_ms: i64,
    now: tokio::time::Instant,
    state: &mut NodeLoopState,
) {
    use crate::pair_proof::ResendCounter;
    if state.pairs.proofs.is_empty() {
        return;
    }
    let expired = state.pairs.proofs.expire(now);
    // A stale SPK: what went on it waits for part B, which the bundle wait
    // pulls from the peer itself. Judged before the verdict, which takes
    // the transfers left below the threshold (TASK-231).
    for stale in state.pairs.proofs.stale_spks(now) {
        if let Some(sink) = events_tx {
            sink.note_resend(ResendCounter::SpkStale, 1);
            sink.set_unproven_bytes(state.pairs.proofs.bytes());
        }
        warn!(
            dest = %hex::encode(stale.peer),
            waiting = stale.resend.len(),
            "TASK-170: the peer's SPK is stale, part B is pulled from the peer"
        );
        for payload in stale.resend {
            wait_for_bundle(&mut state.pairs.wait, events_tx, stale.peer, payload);
        }
    }
    let dead = state.pairs.proofs.verdict(now);
    if let (Some(sink), true) = (events_tx, expired > 0 || !dead.is_empty()) {
        sink.set_unproven_bytes(state.pairs.proofs.bytes());
    }
    for dead in dead {
        state.pairs.registry.drop_outbound(&dead.peer);
        // TASK-231: B lives and did not answer, so the Links A holds to it
        // are suspect — B forgets its Links when it restarts, and A would
        // learn that only from the watchdog, `STALE_TIME` later. The resend
        // raises a new one.
        state.pairs.carry.distrust(dead.peer, now);
        if let Some(sink) = events_tx {
            sink.note_resend(ResendCounter::Dead, 1);
        }
        warn!(
            dest = %hex::encode(dead.peer),
            resend = dead.resend.len(),
            lost = dead.lost,
            "TASK-170: the pair is dead, dropped; its messages go again"
        );
        if dead.resend.is_empty() {
            continue;
        }
        let Some(identity) = crate::pq_bundle_session::bound_identity(
            &dead.peer,
            &state.path_table,
            Some(&state.store),
        ) else {
            continue;
        };
        let (wires, resent) = wires_to_release(
            me,
            dead.peer,
            &identity,
            dead.resend,
            &state.group_registry,
            events_tx,
            now_ms,
            Release::Resend,
        );
        let mut push = MetaResourcePush::new(
            &state.ratchet_registry,
            &state.link_registry,
            &mut state.resource_links,
            &mut state.pairs,
        );
        for wire in wires {
            send_opportunistic(
                transport,
                me,
                dead.peer,
                &identity,
                &wire,
                &mut state.blocked_sends,
                events_tx,
                &mut state.store,
                now_ms,
                &mut push,
            )
            .await;
            // TASK-231: a resend lost again goes again — it keeps its
            // payload like the first send.
            let key = min_identity::full_hash(&wire);
            let recorded = push.pairs.proofs.attach_resend(
                &dead.peer,
                &key,
                crate::pair_wait::WaitPayload::Wire(wire),
            );
            if let Some(sink) = events_tx {
                sink.note_unproven(&recorded, push.pairs.proofs.bytes());
            }
        }
        if let Some(sink) = events_tx {
            sink.note_resend(ResendCounter::Resent, resent);
        }
    }
}

/// What [`send_group_meta_segmented`] sent: its parts, and how many proofs
/// prove the message — `n_data` with parity, since a part rebuilt from it
/// sends none; every part without.
struct CutSent {
    packets: Vec<[u8; min_identity::TRUNCATED_HASH_LEN]>,
    need: usize,
}

/// `QUEUE-3`: hold the fast 1-1 queue within two ceilings before inserting `recipient`. Returns how
/// many messages were evicted.
///
/// **We evict, we do not refuse** — and this is safe by measurement, not by taste: the durable
/// outbox
/// row is written BEFORE the placement into RAM (together with `msg_hash`), so the evicted message
/// goes by the slow path via `outbox_tick`. The very same thing, at the same price, is already done
/// by the `SECURE_SEND_ESTABLISH_TTL` eviction. A fresh send matters more than an old one here: the
/// user is making it right now.
///
/// The victim is chosen by the **earliest placement into the queue**, not by the order of walking
/// the
/// `HashMap`: the walk is nondeterministic (`SIM-FIND-2`), and eviction by it would not be
/// reproducible from run to run.
fn enforce_secure_send_caps(
    pending: &mut HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>>,
    recipient: [u8; ADDRESS_LEN],
) -> usize {
    let mut evicted = 0usize;
    if !pending.contains_key(&recipient) && pending.len() >= MAX_PENDING_SECURE_SEND_PEERS {
        let victim = pending
            .iter()
            .filter_map(|(d, q)| q.iter().map(|i| i.enqueued_at).min().map(|t| (*d, t)))
            .min_by_key(|(_, t)| *t)
            .map(|(d, _)| d);
        if let Some(v) = victim {
            let n = pending.remove(&v).map_or(0, |q| q.len());
            evicted += n;
            warn!(
                victim = %hex::encode(v),
                evicted = n,
                cap = MAX_PENDING_SECURE_SEND_PEERS,
                "QUEUE-3: fast 1-1 queue full by number of recipients — oldest evicted to the \
                    durable path"
            );
        }
    }
    let queue = pending.entry(recipient).or_default();
    while queue.len() >= MAX_PENDING_SECURE_SEND_PER_PEER {
        queue.remove(0);
        evicted += 1;
        warn!(
            dest = %hex::encode(recipient),
            cap = MAX_PENDING_SECURE_SEND_PER_PEER,
            "QUEUE-3: fast queue to the recipient full — oldest message evicted to the durable \
                path"
        );
    }
    evicted
}

/// `QUEUE-2`: why `broadcast` reached no one.
///
/// `sent == 0` by itself answers nothing: "there are no neighbours", "the queues of all links are
/// full"
/// and "the interfaces are dead" look the same, and they are cured differently: the first waits for
/// an
/// announce, the second for relief, the third for a radio restart. The distinguisher is taken as
/// the
/// delta of [`Transport::dropped_frames`] around the send itself: a transport that dropped
/// something
/// has just said so.
///
/// The instrument works exactly as far as the transports implement it, so BLE got its own counter
/// in
/// this same slice, and `AutoInterface` declared its zero explicitly.
fn explain_zero_sent(dropped_delta: u64) -> &'static str {
    if dropped_delta > 0 {
        "link queues full — frame dropped by the transport"
    } else {
        "no live neighbour (the transport dropped nothing)"
    }
}

/// `QUEUE-1`: the outcome of an opportunistic send. It used to be a `bool`, and this lied NOT ONLY
/// in the log.
///
/// The group fan-out (`NodeCommand::SendGroupMessage`) took `false` to mean "held back", and on a
/// non-zero counter raised `SendStatus::Queued`, which goes out to the UI. That is, a copy
/// discarded
/// by overflow was shown to the user as "in the queue": a refusal indistinguishable from success,
/// reaching the screen. Three outcomes instead of two exist for the sake of this distinction, not
/// for
/// the beauty of the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpportunisticSend {
    /// Handed to the transport (how many peers accepted it is a separate question,
    /// see `sent == 0` above).
    Sent,
    /// Held back until the PQ bundle is pulled; it goes out on `PqBundleBound`.
    Held,
    /// Lost. Opportunistic streams have no retry.
    Dropped,
}

#[cfg(test)]
mod tests;
