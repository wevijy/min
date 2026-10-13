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
use crate::events::{NodeCommand, NodeEvent, RefusedCommand, SendStatus};
use crate::handlers::{
    build_path_response_announce, build_self_announce, handle_incoming_announce,
    handle_incoming_data_paired, handle_incoming_link_data, handle_incoming_link_request,
    handle_incoming_proof, warm_up_path_table,
};
use crate::link::state::{LinkRegistry, WATCHDOG_MAX_SLEEP};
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

mod app_recv;
mod bundle_relay;
mod bundle_wait;
mod carry;
mod channel;
mod client_channel;
mod command;
mod delivery;
mod event_sink;
mod group_meta_recv;
mod group_meta_send;
mod held_queues;
mod metrics;
mod opportunistic;
mod outgoing_rows;
mod path_retry;
mod peer_channel;
mod peer_sync;
#[cfg(test)]
mod pn_card_guard;
mod pq_upgrade;
mod proof_wait;
mod prop_offer;
mod propagation;
mod ratchet_link;
mod recv;
mod recv_announce;
mod recv_data;
mod recv_link;
mod recv_link_proof;
mod recv_pair;
mod recv_resource;
mod relay_forward;
mod secure_establish;
mod secure_send;
mod stamp_work;
mod ticks;

use app_recv::*;
use bundle_wait::*;
use carry::*;
use command::{handle_command, on_command};
use delivery::*;
use event_sink::emit;
pub use event_sink::EventSink;
use group_meta_recv::*;
pub use group_meta_recv::{handle_incoming_group_meta, handle_incoming_group_meta_paired};
pub(crate) use group_meta_recv::{handle_incoming_group_meta_pushing, GroupMetaCtx};
use group_meta_send::*;
pub(crate) use group_meta_send::{note_group_meta_refused, MetaResourcePush};
pub use group_meta_send::{GROUP_META_FRAG_CHUNK_BYTES, MAX_GROUP_META_FRAG_PARTS};
pub(crate) use held_queues::SealRow;
use held_queues::*;
pub use metrics::{Metrics, MetricsSnapshot};
use opportunistic::*;
pub(crate) use outgoing_rows::generate_replay_send_id;
use outgoing_rows::*;
use path_retry::on_path_retry;
use proof_wait::*;
pub(crate) use propagation::OfflineDecline;
use propagation::*;
use ratchet_link::*;
use recv_announce::{on_announce, request_node_path_at_start};
use recv_data::{on_link_data, on_nonlink_data, on_ratchet_data};
use recv_link::{on_link_request, on_preauth_fragment};
use recv_link_proof::on_link_proof;
use recv_resource::on_resource_data;
use relay_forward::*;
pub(crate) use relay_forward::{RelayDupKind, RelayHopKind};
use secure_establish::*;
use secure_send::*;
use stamp_work::{on_stamp_done, FollowUp};
use ticks::{
    on_announce_tick, on_ephemeral, on_group_pending, on_kp_req_retry, on_nonce_persist,
    on_outbox_tick, on_pair_prune, on_path_gc, on_prekey_rotation, on_proof_gc,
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
    /// (`link::budget::link_proof_wait`): the distance is the same, and the response to a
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
    requested: HashSet<[u8; crate::propagation::sync::TRANSIENT_ID_LEN]>,
    /// How many CONTINUATION pages have been requested — against
    /// [`crate::propagation::sync::MAX_SYNC_ROUNDS`]. It is counted where the continuation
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
    last_request: Option<crate::propagation::sync::SyncRequest>,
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
/// window is computed by [`crate::link::budget::link_proof_wait`] from the distance to the
/// addressee.
const RESOURCE_LINK_TTL_BASE: Duration = Duration::from_secs(10);

/// A-S4c2: an outgoing direct Link initiated under the PQXDH→MLS handshake.
struct PendingRatchetLink {
    pending: crate::link::initiator::PendingLink,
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
    /// [`crate::link::budget::link_proof_wait`] from its distance in hops.
    lp_wait: Duration,
}

/// A-S4c2: the **floor** of the LP wait window for a ratchet Link. Symmetric to
/// [`RESOURCE_LINK_TTL_BASE`], and for the same reason a floor, not the whole budget
/// (`PKT-F16`): the actual window is [`crate::link::budget::link_proof_wait`].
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
/// from the last progress of the pull, unlike `NeedsBundle` (`pair::wait`).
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
    Duration::from_millis(crate::group::session::PENDING_INVITE_TTL_MS as u64);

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
/// `link::budget::tests::lr_retransmit_budget_fits_any_distance`.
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
    let pkt = crate::link::state::build_lrrtt_packet(link_id, &dk, rtt_secs);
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
/// [`crate::link::budget::LINK_PROOF_WAIT_MAX`] = 30 s), therefore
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
    /// Display name this node announces in its profile and propagation app data.
    pub identity_name: String,
    /// Private identity the node runs as; its destinations derive from it.
    pub me: PrivateIdentity,
    /// The node's own LXMF destination (`lxmf.<aspect>`), derived from `me`.
    pub my_lxmf_dest: Destination,
    /// Propagation-node destination (`lxmf.propagation`), if the node runs
    /// as a propagation node (`config.propagation.enabled`). `None` = an ordinary
    /// node. Step 4.5 Phase 2b.
    pub my_propagation_dest: Option<Destination>,
    /// The node's persistent SQLite store.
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
    pending_pq_links: &HashMap<[u8; min_packet::LINK_ID_LEN], crate::link::pq::PendingPqLink>,
    channels: &channel::Channels,
    carry: &crate::pair::carry::CarryLegs,
) -> bool {
    let verifies = |pending: &crate::link::initiator::PendingLink| {
        crate::link::initiator::complete_initiated_link(pending, lp).is_some()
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
    paths: PathState,
    group_registry: crate::group::session::GroupRegistry,
    store: min_store::Store,
    link_registry: LinkRegistry,
    ratchet_registry: RatchetRegistry,
    resources: ResourceState,
    propagation: PropagationState,
    pending_ratchet_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    pq_link_state: crate::pq_link::PqLinkState,
    relay: RelayState<TransportAddr>,
    announce: AnnounceState,
    nonce_tracker: crate::nonce_cache::NonceTracker,
    bundles: BundleState,
    holds: HoldState,
    delivery: DeliveryState,
    device: DeviceState,
    /// `LINK-PQ-UPGRADE`: pending requests, stage crypto and R's budgets.
    link_pq: crate::link::pq::LinkPqEngine,
    /// `LINK-PQ-ALL-LEGS`: the client legs waiting for their Links to become
    /// post-quantum — what each one will do, and nothing it may do before.
    client_legs: crate::client_channel::ClientLegs,
    /// `CHANNEL-S1`: hosted channels and card fetches.
    channels: channel::Channels,
    /// TASK-170: pair secrets both ways and their deferred sidecar write.
    pairs: crate::pair::store::NodePairs,
}

/// Paths: the table, the resolves in flight, the answers we owe.
struct PathState {
    path_table: PathTable,
    pending_path: HashMap<[u8; ADDRESS_LEN], PendingResolve>,
    pending_path_answers: HashMap<[u8; ADDRESS_LEN], std::time::Instant>,
}

/// Resource transfers: per-Link contexts, the receive budget, tracked uploads.
struct ResourceState {
    resource_links: HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    resource_budget: crate::resource_budget::GlobalRxBudget,
    tracked_uploads: HashMap<[u8; min_packet::LINK_ID_LEN], TrackedUpload>,
}

/// Propagation: mailbox sync with our node, and peer sync between nodes.
struct PropagationState {
    sync_links: HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState>,
    /// `BOOT-SYNC-FAILURE-NEVER-RETRIED`: whether a mailbox sync is still owed.
    sync_debt: crate::sync_debt::SyncDebt,
    propagation_throttle: crate::propagation::PropagationThrottle,
    /// The start-of-session path request to our propagation node was sent
    /// (`recv_announce::request_node_path_at_start`).
    node_path_requested: bool,
    /// `PROP-PEER-PQ-CHANNEL`: the boundary to the peers — which peer has a
    /// session, and what is held for one that has not.
    peer_channels: crate::peer_channel::PeerChannels,
    /// `PROP-PEER-SYNC-ABSENT` layer 2: the neighbours the operator allowed
    /// this node to sync with. Built once at start from the config, and from
    /// `PROP-PEER-SYNC-DRIVER` on it lives here rather than in a local — the
    /// tick, the card arm and side B's admission all read it.
    peer_table: crate::propagation::peer::PeerTable,
    /// `PROP-PEER-SYNC-DRIVER`: side A's rounds — a page per peer and where
    /// it stands.
    peer_rounds: crate::peer_sync::PeerRounds,
    /// `PROP-PEER-SYNC-DRIVER` (decision F4(b)): which peer an envelope came
    /// from, in memory only, so it is not offered back to it.
    peer_origins: crate::peer_sync::PeerOrigins,
    /// TASK-279: the proof-of-work stamps being worked off the loop.
    stamps: stamp_work::StampWork,
}

/// Announces: rate limits, verify budget, held announces, our app data.
struct AnnounceState {
    announce_limiter: AnnounceRateLimiter,
    announce_per_source_rl: IncomingPerSourceLimiter,
    announce_verify_budget: AnnounceVerifyBudget,
    held_announces: crate::announce_hold::HeldAnnounces,
    path_answer_rl: IncomingPerSourceLimiter,
    announce_app_data: Vec<u8>,
}

/// PQ bundles: pulls in flight, what was served, the relay and serve budgets.
struct BundleState {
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
    /// TASK-170 §3.0 step 4c: this node's own bundle for the push onto its
    /// storage node, and what each node was pushed.
    bundle_relay: crate::bundle_relay::RelayState,
    /// TASK-170 §3.0 step 4c-3: what this node answered about bundles in
    /// the current serve window.
    bundle_serve: crate::bundle_serve::ServeBudget,
}

/// `ANNOUNCE-A5` holds: sends and inbound waiting for a sender's bundle.
struct HoldState {
    awaiting_sender_bundle: crate::held_inbound::HeldInbound,
    held_driven_at: tokio::time::Instant,
    blocked_sends: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    blocked_since: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
}

/// Delivery: the backlog, retries, the kick, secure sessions being set up.
struct DeliveryState {
    delivery_backlog: std::collections::HashSet<[u8; ADDRESS_LEN]>,
    /// §16.4 D4: recipients whose delivery upgrade failed, and the pause the
    /// backlog tick keeps before trying them again. The recipient's announce
    /// and its next successful upgrade clear the entry.
    delivery_retry: HashMap<[u8; ADDRESS_LEN], crate::client_channel::DeliveryRetry>,
    pending_secure_establish: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
    pending_secure_send: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>>,
    delivery_kick: bool,
}

/// Device settings set by commands: background modes, power, profile status.
struct DeviceState {
    background_delivery: bool,
    background_resend: bool,
    /// `TRANSPORT-BATTERY-AWARE`: gentle-relay power state. Mutated only by
    /// `NodeCommand::SetPowerState` (mirror `background_delivery`), read
    /// only by the relay gate (`power::should_relay`).
    power_state: crate::power::PowerState,
    profile_status: String,
}

/// What `node_loop` hands its arm handlers besides `NodeLoopState`: fixed
/// for the life of the loop. The transport is not here — its `recv` holds
/// `&mut` in the loop's `select!`, so handlers take it as `&T` beside this.
#[derive(Clone, Copy)]
struct LoopEnv<'a> {
    clock: Clock,
    config: &'a Config,
    delivery_policy: DeliveryPolicy,
    identity_name: &'a str,
    our_transport_id: [u8; ADDRESS_LEN],
    me: &'a Arc<PrivateIdentity>,
    my_lxmf_dest: &'a Destination,
    my_propagation_dest: &'a Option<Destination>,
    pathfinder_cfg: &'a PathfinderConfig,
    legacy_offline_dk: &'a min_ratchet::pqxdh::OfflineDecapKey,
    propagation_gate: &'a crate::propagation::PropagationGate,
    events_tx: &'a Option<EventSink>,
}

/// How often the nonce tracker is flushed to `nonce_journal` and GC-ed.
const NONCE_PERSIST_TICK: Duration = Duration::from_millis(500);
/// How often the store is swept: proofs, propagation queue, prekey intents, retention.
const PROOF_GC_TICK: Duration = Duration::from_secs(60);
/// How often pending invites and group fan-outs are retried or expired.
const GROUP_PENDING_TICK: Duration = Duration::from_secs(60);

/// The timers of `node_loop`'s `select!`. Where an arm must not fire at
/// once, its first tick is consumed here.
struct LoopTimers {
    announce_tick: tokio::time::Interval,
    watchdog_tick: tokio::time::Interval,
    resource_watchdog_tick: tokio::time::Interval,
    path_gc_tick: tokio::time::Interval,
    outbox_tick: tokio::time::Interval,
    proof_gc_tick: tokio::time::Interval,
    held_announce_tick: tokio::time::Interval,
    peer_sync_at: tokio::time::Instant,
    ephemeral_tick: tokio::time::Interval,
    prekey_rotation_tick: tokio::time::Interval,
    nonce_persist_tick: tokio::time::Interval,
    group_pending_tick: tokio::time::Interval,
    kp_req_retry_tick: tokio::time::Interval,
    blocked_pull_tick: tokio::time::Interval,
    path_retry_tick: tokio::time::Interval,
    secure_flush_tick: tokio::time::Interval,
}

impl LoopTimers {
    async fn start(config: &Config) -> Self {
        let self_announce_interval = Duration::from_secs(config.announce.self_interval_secs);
        let mut nonce_persist_tick = tokio::time::interval(NONCE_PERSIST_TICK);
        nonce_persist_tick.tick().await; // skip immediate

        // ANNOUNCE-A6: the announce interval stays a CONSTANT from the config. The
        // adaptive variant (a rest ceiling of 240 s plus acceleration to 60 s while there
        // is unfinished work with peers) was implemented and ROLLED BACK by measurement:
        // at a fixed N=15 the `ble_crowd` delivery was 0.503 [0.437..0.530] against
        // 0.467 [0.387..0.510] for a flat 240 s and 0.477 [0.383..0.607] for a flat 60 s:
        // the three arms overlap completely, while the air used by announces doubled
        // (0.3% → 0.6%). On churn scenes at the same interval p95 moved from 89 s to 85 s
        // (churn_cold) and did not move at all on churn_direct/ring5: a returning peer is
        // repaired by the durable MSGR-DELIVERY queue, not by the announce.
        let announce_tick = tokio::time::interval(self_announce_interval);
        let watchdog_tick = tokio::time::interval(WATCHDOG_MAX_SLEEP);

        // PKT-F7: the Resource watchdog is a SEPARATE timer (see the docs at
        // [`RESOURCE_WATCHDOG_PERIOD`]). Both RNS constants were transcribed, but only one
        // loop was set up, at the Link's 5 s.
        let resource_watchdog_tick = tokio::time::interval(RESOURCE_WATCHDOG_PERIOD);
        let mut path_gc_tick = tokio::time::interval(Duration::from_secs(PATH_GC_INTERVAL_SECS));
        path_gc_tick.tick().await; // skip immediate tick
        let mut outbox_tick =
            tokio::time::interval(Duration::from_secs(config.outbox.tick_interval_secs.max(1)));
        outbox_tick.tick().await;
        let mut proof_gc_tick = tokio::time::interval(PROOF_GC_TICK);
        proof_gc_tick.tick().await;
        let mut held_announce_tick =
            tokio::time::interval(crate::announce_hold::HELD_ANNOUNCE_POLL_INTERVAL);
        held_announce_tick.tick().await;

        // `PROP-PEER-SYNC-DRIVER` (decision F3(c)): the peer tick carries a random
        // shift, so it is a moving deadline rather than an `Interval`. The draw is
        // the node's own generator and is not seeded — bit-identical runs are
        // impossible anyway (the crypto layer takes `OsRng`), and a predictable
        // tick is what an observer correlates against the uploads it sees.
        let peer_sync_at = tokio::time::Instant::now()
            + Duration::from_millis(crate::peer_sync::tick_interval_ms(peer_sync_roll()));
        let mut ephemeral_tick = tokio::time::interval(Duration::from_secs(EPHEMERAL_SWEEP_SECS));
        ephemeral_tick.tick().await; // skip immediate (startup sweep below)

        // `PREKEY-ROTATION` S3: skip the immediate tick — `boot_own_prekeys`
        // above already rotated/pruned once at `now`, and firing again 0s later
        // adds nothing.
        let mut prekey_rotation_tick =
            tokio::time::interval(Duration::from_secs(PREKEY_ROTATION_TICK_SECS));
        prekey_rotation_tick.tick().await;
        let mut group_pending_tick = tokio::time::interval(GROUP_PENDING_TICK);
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

        // PQ-BODY-1 P1b: flush tick of the queue of deferred secure 1-1 messages.
        let mut secure_flush_tick =
            tokio::time::interval(Duration::from_millis(SECURE_FLUSH_TICK_MS));
        secure_flush_tick.tick().await; // skip immediate fire
        Self {
            announce_tick,
            watchdog_tick,
            resource_watchdog_tick,
            path_gc_tick,
            outbox_tick,
            proof_gc_tick,
            held_announce_tick,
            peer_sync_at,
            ephemeral_tick,
            prekey_rotation_tick,
            nonce_persist_tick,
            group_pending_tick,
            kp_req_retry_tick,
            blocked_pull_tick,
            path_retry_tick,
            secure_flush_tick,
        }
    }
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
            let own_prekeys = crate::pq_bundle_session::boot_own_prekeys(&store, clock.unix_secs());
            let pairs = crate::pair::store::NodePairs::boot(&store, clock.unix_secs());
            let mut path_table = PathTable::new();
            warm_up_path_table(clock, &store, &mut path_table);
            let nonce_load = store.nonce_journal_load_recent(
                clock.unix_ms_i64(),
                crate::nonce_cache::DEFAULT_TTL_MS,
                crate::nonce_cache::DEFAULT_CAPACITY,
            );
            let mut group_registry = crate::group::session::GroupRegistry::new();
            // TASK-252: group state a dead run journaled while locked.
            let mut store = store;
            crate::group::session::GroupRegistry::apply_journal(&me_boot, &mut store);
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
    let LoopTimers {
        mut announce_tick,
        mut watchdog_tick,
        mut resource_watchdog_tick,
        mut path_gc_tick,
        mut outbox_tick,
        mut proof_gc_tick,
        mut held_announce_tick,
        mut peer_sync_at,
        mut ephemeral_tick,
        mut prekey_rotation_tick,
        mut nonce_persist_tick,
        mut group_pending_tick,
        mut kp_req_retry_tick,
        mut blocked_pull_tick,
        mut path_retry_tick,
        mut secure_flush_tick,
    } = LoopTimers::start(&config).await;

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
        crate::propagation::peer::PeerTable::from_config(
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
        crate::propagation::peer::PeerTable::default()
    };
    tracing::info!(
        peer_count = peer_table.len(),
        "propagation: peer table loaded"
    );

    let deadline =
        (seconds > 0).then(|| tokio::time::Instant::now() + Duration::from_secs(seconds));

    // MSGR-DELIVERY (SIM-FIND-8): the reliable 1-1 delivery policy, read once from the
    // config and then passed by value (Copy) into the send path and the delivery tick.
    let delivery_policy = DeliveryPolicy::from_config(&config.outbox);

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

    restore_held_queues(
        clock,
        &store,
        &events_tx,
        &mut blocked_sends,
        &mut blocked_since,
        &mut awaiting_sender_bundle,
    );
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
        paths: PathState {
            path_table,
            pending_path,
            pending_path_answers,
        },
        group_registry,
        store,
        link_registry,
        ratchet_registry,
        resources: ResourceState {
            resource_links,
            resource_budget,
            tracked_uploads,
        },
        propagation: PropagationState {
            sync_links,
            sync_debt: Default::default(),
            propagation_throttle,
            node_path_requested: false,
            peer_channels: Default::default(),
            peer_table,
            peer_rounds: Default::default(),
            peer_origins: Default::default(),
            stamps: Default::default(),
        },
        pending_ratchet_links,
        pq_link_state,
        relay,
        announce: AnnounceState {
            announce_limiter,
            announce_per_source_rl,
            announce_verify_budget,
            held_announces: crate::announce_hold::HeldAnnounces::default(),
            path_answer_rl,
            announce_app_data,
        },
        nonce_tracker,
        bundles: BundleState {
            bundle_pulls,
            bundle_served,
            bundle_relay: Default::default(),
            bundle_serve: Default::default(),
        },
        holds: HoldState {
            awaiting_sender_bundle,
            held_driven_at,
            blocked_sends,
            blocked_since,
        },
        delivery: DeliveryState {
            delivery_backlog,
            delivery_retry: HashMap::new(),
            pending_secure_establish,
            pending_secure_send,
            delivery_kick,
        },
        device: DeviceState {
            background_delivery,
            background_resend,
            power_state,
            profile_status,
        },
        link_pq: crate::link::pq::LinkPqEngine::new(crate::link::pq::LinkPqSettings::from_config(
            &config,
        )),
        client_legs: Default::default(),
        channels: Default::default(),
        pairs,
    };
    state.bundles.bundle_relay.own = Some(crate::bundle_relay::OwnCached::build(
        &me,
        &my_lxmf_dest,
        &own_prekeys,
    ));
    channel::restore(&events_tx, &mut state);

    let env = LoopEnv {
        clock,
        config: &config,
        delivery_policy,
        identity_name: &identity_name,
        our_transport_id,
        me: &me,
        my_lxmf_dest: &my_lxmf_dest,
        my_propagation_dest: &my_propagation_dest,
        pathfinder_cfg: &pathfinder_cfg,
        legacy_offline_dk: &legacy_offline_dk,
        propagation_gate: &propagation_gate,
        events_tx: &events_tx,
    };
    drain_awaiting_transport_at_startup(&env, &transport, &mut state).await;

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
            state.device.background_delivery,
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
            on_announce_tick(&env, &transport, &mut state)
            .await;
        }

        cmd = cmd_fut => {
            if let Some(command) = cmd {
                // TASK-170 4g: an unlock owes the store the epoch issued while
                // it was locked, and the rotation that waited for it.
                let unlocking = matches!(command, NodeCommand::DekUnlock { .. });
                on_command(command, &env, &transport, &mut state)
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
                &state.holds.blocked_sends,
                &state.bundles.bundle_pulls,
                &state.bundles.bundle_relay,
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
            on_group_pending(&env, &transport, &mut state).await;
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
            on_sync_debt(&env, &transport, &mut state).await;
        }

        _ = watchdog_tick.tick() => {
            on_watchdog(&env, &transport, &mut state).await;
        }

        _ = resource_watchdog_tick.tick() => {
            on_resource_watchdog(&env, &transport, &mut state).await;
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
            on_secure_flush(&env, &transport, &mut state)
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
        _ = tokio::time::sleep_until(peer_sync_at), if !state.propagation.peer_table.is_empty() => {
            peer_sync_at = tokio::time::Instant::now()
                + Duration::from_millis(crate::peer_sync::tick_interval_ms(peer_sync_roll()));
            peer_sync::on_peer_sync_tick(&env, &transport, &mut state)
            .await;
        }

        _ = held_announce_tick.tick() => {
            recv_announce::on_held_announce_release(&env, &transport, &mut state)
            .await;
        }

        // TASK-279: a stamp worked off the loop is ready; finish its send.
        Some(done) = state.propagation.stamps.next(), if !state.propagation.stamps.is_idle() => {
            on_stamp_done(done, clock, &my_lxmf_dest, &transport, &events_tx, &mut state).await;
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
                    request_node_path_at_start(&env, &transport, &mut state).await;
                }
                TransportEvent::PeerDisconnected(addr) => {
                    info!(?addr, "peer disconnected");
                    emit(&events_tx, NodeEvent::PeerDisconnected { addr });
                }
                TransportEvent::Packet { from, packet } => {
                    recv::on_packet(from, packet, &env, &mut own_prekeys, &transport, &mut state)
                        .await;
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
    if let Some(sealed) = state.pairs.seal(&state.store, clock.unix_secs(), now) {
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

/// TASK-293: a group member's LXMF delivery address and identity, by its MLS
/// credential (the raw Ed25519 key), from the announce-verified `path_table`.
/// One identity announces `lxmf.delivery` and `lxmf.propagation` alike, and
/// the first entry with the key was whichever the table yielded, sending a
/// Commit to the propagation address about four times in ten. The address
/// cannot be recomputed from the key: it commits to the ML-DSA key the slim
/// card does not carry. What names the entry is the `name_hash` its signed
/// announce carried, or, for an entry bound to its PQ key, the address
/// recomputed from it. An entry named something else is never taken; one
/// that names nothing (a disk seed of a core-only identity) is taken only
/// when nothing names delivery.
fn member_delivery(
    path_table: &PathTable,
    cred: &[u8],
) -> Option<([u8; ADDRESS_LEN], min_identity::PublicIdentity)> {
    let mut unnamed = None;
    for (dest, entry) in path_table.destinations() {
        if entry.public_identity.sign_pub_bytes().as_slice() != cred {
            continue;
        }
        match names_delivery(dest, entry) {
            Some(true) => return Some((*dest, entry.public_identity.clone())),
            Some(false) => {}
            None => {
                unnamed.get_or_insert((*dest, entry.public_identity.clone()));
            }
        }
    }
    unnamed
}

/// Whether a path entry is its identity's `lxmf.delivery`; `None` when the
/// entry holds nothing that says.
fn names_delivery(dest: &[u8; ADDRESS_LEN], entry: &min_path::PathEntry) -> Option<bool> {
    let delivery =
        min_identity::Destination::single_input(&entry.public_identity, "lxmf", &["delivery"])
            .ok()?
            .name_hash;
    if let Some(card) = entry
        .announce_wire
        .as_deref()
        .and_then(|wire| min_packet::AnnouncePacket::from_bytes(wire).ok())
    {
        return Some(card.name_hash == delivery);
    }
    let identity_hash = entry.identity_hash()?;
    Some(min_identity::compute_destination_hash_from_name_hash(&delivery, &identity_hash) == *dest)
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
    let pending_path = &mut state.paths.pending_path;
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

#[cfg(test)]
mod tests;
