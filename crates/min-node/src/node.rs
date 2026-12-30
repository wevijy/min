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

use crate::announce_rate::{
    AnnounceRateLimiter, AnnounceVerifyBudget, IncomingPerSourceLimiter, PathAnswerLimiter,
    PATH_ANSWERS_PER_ASK_BROADCAST, PATH_ANSWERS_PER_ASK_DIRECT,
};
use crate::clock::Clock;
use crate::config::{Config, PathfinderConfig, TransportMode, PATH_GC_INTERVAL_SECS};
use crate::events::{NodeCommand, NodeEvent, RefusedCommand, SendFailReason, SendStatus};
use crate::handlers::{
    build_path_response_announce, build_self_announce, handle_incoming_announce,
    handle_incoming_link_data, handle_incoming_proof, warm_up_path_table,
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
    prepare_relayed_data_within, prepare_relayed_path_request, relay_announce, relay_link_proof,
    relay_proof, AnnounceRelay, LinkProofRelay, LinkRequestRelay, LinkSide, ProofRelay,
    ProofTransit, RelayState,
};
use crate::resource_session::{is_resource_context, ResourceLinkContext};
use min_packet::ProofKind;
use min_ratchet::pq_bundle::PqBundleWant;

mod ack_wait;
mod announce_diag;
mod app_recv;
mod bundle_relay;
mod bundle_wait;
mod carry;
mod channel;
mod client_channel;
mod command;
mod delete;
mod delivery;
mod event_sink;
mod file_pull;
mod file_put;
mod first_session;
mod group_meta_recv;
mod group_meta_send;
mod held_queues;
mod link_narrowed;
mod link_route;
mod metrics;
mod nearby;
mod neighbour_announce;
mod node_letters;
mod opportunistic;
mod outgoing_rows;
mod owed;
mod path_retry;
mod peer_channel;
mod peer_clock;
mod peer_sync;
mod photo;
#[cfg(test)]
mod pn_card_guard;
mod pn_files;
mod pq_upgrade;
mod profile_push;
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
mod visible;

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
pub use metrics::{CtxTx, Metrics, MetricsSnapshot, TxByCtx, TxByCtxSnapshot};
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
    announce_expired, on_announce_tick, on_ephemeral, on_files_gc, on_group_pending,
    on_kp_req_retry, on_nonce_persist, on_outbox_tick, on_pair_prune, on_path_gc,
    on_prekey_rotation, on_proof_gc, on_resource_rx_check, on_resource_watchdog, on_secure_flush,
    on_sync_debt, on_watchdog,
};
mod dest_hash;
use dest_hash::*;
mod state;
use state::*;
mod pending;
use pending::*;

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
    /// TASK-374: age after which an undelivered message reads "waiting".
    waiting_status_after_ms: i64,
}

/// TASK-643: how long a send on a Link that lost its neighbour waits for its
/// ACK. Long enough for a round trip over BLE, where a neighbour back under a
/// new label answers on the old Link. The delivery tick runs at its end.
const LOST_NEIGHBOUR_ACK_WAIT: Duration = Duration::from_secs(5);

impl DeliveryPolicy {
    pub(crate) fn from_config(c: &crate::config::OutboxConfig) -> Self {
        Self {
            unacked_deadline_ms: (c.unacked_deadline_secs as i64).saturating_mul(1000),
            queue_ttl_ms: (c.queue_ttl_secs as i64).saturating_mul(1000),
            offline_handoff_after_attempts: c.offline_handoff_after_attempts,
            redrive_on_announce: c.redrive_on_announce,
            waiting_status_after_ms: (c.waiting_status_after_secs as i64).saturating_mul(1000),
        }
    }

    /// The moment after which silence counts as the loss of the send.
    fn ack_deadline_at(&self, now_ms: i64) -> i64 {
        now_ms.saturating_add(self.unacked_deadline_ms)
    }

    /// TASK-643: [`Self::unacked_deadline`] for a send on a Link that lost its
    /// neighbour: the peer is likelier gone than slow, so the answer is
    /// waited for no longer than [`LOST_NEIGHBOUR_ACK_WAIT`].
    fn lost_neighbour_ack_wait(&self) -> Duration {
        self.unacked_deadline().min(LOST_NEIGHBOUR_ACK_WAIT)
    }

    /// [`Self::ack_deadline_at`] as a span.
    fn unacked_deadline(&self) -> Duration {
        Duration::from_millis(self.unacked_deadline_ms.max(0) as u64)
    }

    /// Whether the queue TTL has run out for a row enqueued at `created_at_ms`.
    fn queue_expired(&self, created_at_ms: i64, now_ms: i64) -> bool {
        now_ms.saturating_sub(created_at_ms) >= self.queue_ttl_ms
    }

    /// TASK-374: whether a row enqueued at `created_at_ms` is old enough to read
    /// "recipient offline, waiting".
    fn reads_waiting(&self, created_at_ms: i64, now_ms: i64) -> bool {
        now_ms.saturating_sub(created_at_ms) >= self.waiting_status_after_ms
    }
}

/// A-S4c2-miss-resume: the TTL of waiting for path resolution for a deferred
/// `EstablishSecureSession` (MISS). If the path does not resolve within the window →
/// `SecureSessionFailed`. A mirror of the pathfinder's PATH_REQUEST semantics.
const RATCHET_ESTABLISH_PATH_TTL: Duration = Duration::from_secs(15);

/// TASK-614: how old the last path request for a waiting contact's rendezvous
/// address may get before the delivery tick repeats it. A relay forgets a
/// request after [`crate::relay::DISCOVERY_PATH_REQUEST_TTL`], and the rungs
/// of the queue's backoff grow to an hour; repeated a minute before that
/// memory runs out, the request is always there for the relay to retell to
/// the contact when it returns.
const RENDEZVOUS_SEEK_REFRESH: Duration =
    Duration::from_secs(crate::relay::DISCOVERY_PATH_REQUEST_TTL.as_secs() - 60);

/// TASK-614: how many waiting contacts one delivery tick keeps the search
/// alive for.
const RENDEZVOUS_SEEK_REFRESH_PEERS: usize = 64;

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

/// TASK-437: how often the receivers' half of the Resource watchdog runs
/// while something is being received. A receiver's part timeout runs from
/// its last activity, and `Resource.py:670` sleeps exactly until it
/// (`min(sleep_time, WATCHDOG_MAX_SLEEP)`); on the 1 s grid a hole after a
/// round's last part was asked again up to a second late, on a lossy BLE
/// pull about 150 times. A tenth of the shortest part timeout
/// ([`min_resource::consts::MIN_PART_RTX_TIMEOUT`]) bounds that lag; the
/// senders keep [`RESOURCE_WATCHDOG_PERIOD`].
const RESOURCE_RX_CHECK_PERIOD: Duration = Duration::from_millis(100);

/// PKT-F15: how many foreign path requests we keep in the queue for a response.
///
/// A limiter, not a working size: normally there are units of them. The ceiling is needed against
/// being flooded with requests about DIFFERENT addresses we know — otherwise one series of
/// requests turns into 4096 scheduled cards. The air is already guarded by `announce_limiter`,
/// but there is no reason to pay memory for someone else's flood.
const PATH_ANSWER_MAX_PENDING: usize = 64;

/// TASK-609: how many neighbours one owed answer remembers. The answer goes
/// to each one that asked; a neighbour past the cap asks again on its own
/// retry. A bound against one flood of requests from many sources.
const PATH_ANSWER_MAX_ASKERS: usize = 8;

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
        // TASK-469: a restore-LR may also be answered by a refusal.
        return verifies(&prl.pending)
            || (prl.restore.is_some()
                && crate::link::initiator::complete_refused_restore_link(&prl.pending, lp)
                    .is_some());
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

/// Run the node on `transport` until `ctx`'s cancel token fires or its
/// `seconds` run out. There is no failure exit: trouble inside is logged and
/// counted, and the loop goes on. The error type is `Infallible`, so a caller
/// that joins the task needs no error arm.
pub async fn node_loop<T: Transport>(
    transport: T,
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

    // PROD-ASYNC-BLOCKING-IO (boot carry): the boot-time bulk SQLite reads
    // (path-table warm-up + nonce-journal restore + group-session restore)
    // move into ONE spawn_blocking with an owned Store move (the OPT-2 pattern,
    // `df6296a`), otherwise they block the 2-worker mobile executor at node start
    // (not under the FFI lock ⇒ lesser, but the same class). Ownership of the
    // store is returned; the ephemeral on-open purge is a separate spawn_blocking
    // AFTER replay (the purge-after-replay order is preserved, see below).
    let me_boot = Arc::clone(&me);
    let (store, path_table, nonce_load, group_registry, group_restore, own_prekeys, pairs) =
        crate::blocking::join(crate::blocking::spawn(move || {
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
    // TASK-345: a Link's traffic goes to its peer, not to every neighbour.
    let mut transport =
        link_route::LinkRouted::new(transport, link_registry.routes(), events_tx.clone());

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
        mut announce_at,
        mut announce_rng,
        mut watchdog_tick,
        mut resource_watchdog_tick,
        mut resource_rx_check_tick,
        mut path_gc_tick,
        mut outbox_tick,
        mut proof_gc_tick,
        mut held_announce_tick,
        mut peer_sync_at,
        mut peer_sync_rng,
        mut ephemeral_tick,
        mut prekey_rotation_tick,
        mut nonce_persist_tick,
        mut group_pending_tick,
        mut kp_req_retry_tick,
        mut blocked_pull_tick,
        mut path_retry_tick,
        mut secure_flush_tick,
    } = LoopTimers::start(&config).await;
    // TASK-610: when the next retold path request may leave.
    let mut retell_at = tokio::time::Instant::now();
    // TASK-395: the start check of `neighbour_announce`.
    let start_hello_at = tokio::time::Instant::now() + neighbour_announce::START_HELLO_AFTER;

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
    let path_answer_rl = PathAnswerLimiter::new();

    let relay = RelayState::<TransportAddr>::new();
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
        &me,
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
    let pending_path_answers: HashMap<[u8; ADDRESS_LEN], state::OwedPathAnswer> = HashMap::new();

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
    // TASK-520: the received ones it erased are told, as by the tick.
    let (store_back, purge_res) = crate::blocking::join(crate::blocking::spawn(move || {
        let r = store.purge_expired_received(clock.unix_ms_i64());
        (store, r)
    }))
    .await;
    let store = store_back;
    match purge_res {
        Ok((n, expired)) if n > 0 => {
            tracing::debug!(purged = n, "MSGR-EPHEMERAL on-open sweep");
            announce_expired(&events_tx, expired);
        }
        Ok(_) => {}
        Err(e) => warn!(error = %e, "ephemeral on-open purge failed"),
    }

    let mut state = NodeLoopState {
        arrival: None,
        paths: PathState {
            path_table,
            pending_path,
            pending_path_answers,
            retry_rng: state::path_retry_rng(&config),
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
        nearby: Default::default(),
        visible: Default::default(),
        announce: AnnounceState {
            announce_limiter,
            announce_per_source_rl,
            announce_verify_budget,
            held_announces: crate::announce_hold::HeldAnnounces::default(),
            path_answer_rl,
            announce_app_data,
            neighbour_announces: neighbour_announce::NeighbourAnnounces::default(),
            diag: announce_diag::AnnounceDiag::default(),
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
            ack_waits: Default::default(),
            ack_batch: Vec::new(),
            ack_flush_at: None,
            backoff_rng: state::delivery_backoff_rng(&config),
            wire_clock: Default::default(),
            owed: Default::default(),
            neighbour_redrive_at: None,
            owed_receipts_asked_at: None,
            relinked_from: HashMap::new(),
            node_letters: Default::default(),
        },
        device: DeviceState {
            background_delivery,
            background_resend,
            power_state,
            profile_status,
            file_limits: Default::default(),
        },
        link_pq: crate::link::pq::LinkPqEngine::new(crate::link::pq::LinkPqSettings::from_config(
            &config,
        )),
        client_legs: Default::default(),
        file_pulls: Default::default(),
        file_uploads: Default::default(),
        pn_uploads: Default::default(),
        channels: Default::default(),
        pairs,
        profile_push: Default::default(),
        photos: Default::default(),
        rendezvous: crate::rendezvous::Rendezvous::new(my_lxmf_dest.hash, clock),
    };
    state.rendezvous.load(&state.store);
    state.bundles.bundle_relay.own = Some(crate::bundle_relay::OwnCached::build(
        &me,
        &my_lxmf_dest,
        &own_prekeys,
    ));
    channel::restore(&events_tx, &mut state);

    let start_env = LoopEnv {
        clock,
        config: &config,
        delivery_policy,
        identity_name: &identity_name,
        me: &me,
        my_lxmf_dest: &my_lxmf_dest,
        my_propagation_dest: &my_propagation_dest,
        pathfinder_cfg: &pathfinder_cfg,
        legacy_offline_dk: &legacy_offline_dk,
        propagation_gate: &propagation_gate,
        events_tx: &events_tx,
    };
    // TASK-409: before the drain, which seals the group posts written with
    // the transport off.
    command::rotate_after_restore(clock, &me, &transport, &events_tx, &mut state).await;
    drain_awaiting_transport_at_startup(&start_env, &transport, &mut state).await;
    // TASK-417: a delete made while the node was not running, or cut short.
    delete::resume(clock, &me, &transport, &events_tx, &mut state).await;
    // TASK-484: a run that died locked left its file key copies; a node that
    // starts unlocked opens the keys with the DEK and needs none.
    if !state.store.is_locked() {
        file_pull::erase_key_copies(&state, "start");
        // TASK-542: so did its held-sends mirror rows sealed to self.
        seal_held_mirror_under_dek(&me, &state.store, "start");
    }

    // TASK-929: the storage node is chosen while the node runs, so the loop
    // reads a config of its own.
    let mut config = config.clone();
    loop {
        let env = LoopEnv {
            config: &config,
            ..start_env
        };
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

        client_channel::run_ready(clock, &transport, &events_tx, &mut state).await;
        // TASK-355: a reference the last turn recorded starts its pull now,
        // not at the next outbox tick.
        if state.store.take_file_offered() {
            file_pull::start_pulls(
                clock,
                &me,
                &my_lxmf_dest,
                &transport,
                &events_tx,
                &mut state,
            )
            .await;
        }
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
        let ack_flush_at = state.delivery.ack_flush_at;
        let ack_flush_fut = async move {
            match ack_flush_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };
        let pair_flush_at = state.pairs.flush_deadline();
        let pair_flush_fut = async move {
            match pair_flush_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
        // TASK-766: `biased` — the arms are polled in this order, not in a
        // random one. tokio draws the random order from a per-runtime seed the
        // simulator cannot set, and that draw alone moved a scene's numbers
        // between runs of one seed. The order carries the fairness instead: the
        // window and the stop first, so no flood holds off a stop; then the
        // timers, each ready at most once a period (every handler moves its
        // deadline on, an interval bursts only the ticks it missed); then the
        // commands, the stamps and, last, the transport. A flood of packets
        // starves no arm above it; only an endless local stream of commands
        // could hold off the packets. `node_loop_stress` pins both floods.
        biased;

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

        _ = tokio::time::sleep_until(start_hello_at),
            if state.announce.neighbour_announces.start_check_due() => {
            neighbour_announce::start_hellos(&env, &transport, &mut state).await;
        }

        _ = tokio::time::sleep_until(announce_at) => {
            announce_at =
                state::next_self_announce_at(state::self_announce_interval(&config), &mut announce_rng);
            on_announce_tick(&env, &transport, &mut state)
            .await;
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
                &me,
                &my_lxmf_dest,
                &transport,
                &events_tx,
                &pathfinder_cfg,
                &mut state,
            )
            .await;
            on_sync_debt(&env, &transport, &mut state).await;
            visible::tick(&transport, &events_tx, &mut state).await;
            nearby::tick(&transport, &mut state).await;
            peer_clock::tell_stored(&events_tx, &mut state);
            first_session::tick(&transport, &mut state).await;
        }

        _ = watchdog_tick.tick() => {
            on_watchdog(&env, &transport, &mut state).await;
        }

        _ = resource_watchdog_tick.tick() => {
            on_resource_watchdog(&env, &transport, &mut state).await;
            file_pull::drive(clock, &transport, &events_tx, &mut state).await;
            // TASK-856: a pull that left Bluetooth for Wi-Fi starts again now,
            // not at the next outbox tick.
            if file_pull::move_to_faster(&transport, &events_tx, &mut state).await {
                file_pull::start_pulls(clock, &me, &my_lxmf_dest, &transport, &events_tx, &mut state)
                    .await;
            }
            file_put::drive(clock, &transport, &mut state).await;
        }

        _ = resource_rx_check_tick.tick(), if state.resources.is_receiving() => {
            on_resource_rx_check(&env, &transport, &mut state).await;
        }

        _ = path_gc_tick.tick() => {
            on_path_gc(clock, path_ttl, &mut state);
        }

        _ = outbox_tick.tick() => {
            profile_push::send_due(clock, &me, &identity_name, &transport, &events_tx, &mut state)
                .await;
            photo::pull_due(clock, &transport, &mut state).await;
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
            file_pull::start_pulls(clock, &me, &my_lxmf_dest, &transport, &events_tx, &mut state)
                .await;
            file_put::start_uploads(
                &config.propagation,
                clock,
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
            on_ephemeral(clock, &events_tx, &mut state);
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

        _ = ack_flush_fut => {
            flush_delivery_acks(&transport, &mut state).await;
        }

        _ = nonce_persist_tick.tick() => {
            on_nonce_persist(clock, &mut state);
        }

        _ = proof_gc_tick.tick() => {
            on_proof_gc(clock, &config, &mut state);
            on_files_gc(clock, &events_tx, &mut state).await;
        }

        // TASK-610: the rest of a retelling, one request per interval. The
        // guard keeps a node with nothing to retell asleep.
        _ = tokio::time::sleep_until(retell_at), if state.relay.retell_pending() > 0 => {
            retell_at = tokio::time::Instant::now() + crate::relay::DISCOVERY_RETELL_INTERVAL;
            relay_forward::send_next_retell(&env, &transport, &mut state).await;
        }

        // `PROP-PEER-SYNC-DRIVER`: side A's own driver. The guard keeps a node
        // without peers asleep — it has nobody to sync with, and an arm that
        // fires anyway would cost a wake-up per interval on a phone.
        _ = tokio::time::sleep_until(peer_sync_at), if !state.propagation.peer_table.is_empty() => {
            peer_sync_at = tokio::time::Instant::now()
                + Duration::from_millis(crate::peer_sync::tick_interval_ms(peer_sync_roll(
                    &mut peer_sync_rng,
                )));
            peer_sync::on_peer_sync_tick(&env, &transport, &mut state)
            .await;
        }

        _ = held_announce_tick.tick() => {
            recv_announce::on_held_announce_release(&env, &transport, &mut state)
            .await;
        }

        cmd = cmd_fut => {
            if let Some(NodeCommand::SetPropagationNode { node }) = cmd {
                if config.propagation.node_dest() != node {
                    config.propagation.node_dest_hex = node.map(hex::encode);
                    let env = LoopEnv {
                        config: &config,
                        ..start_env
                    };
                    recv_announce::on_propagation_node_chosen(&env, &transport, &mut state).await;
                }
            } else if let Some(command) = cmd {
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
                    state.link_registry.note_peer_connected(&addr);
                    // TASK-709: Links that ran through this connection
                    // before it dropped are dead at the far end.
                    let returned = state.link_registry.take_stranded(&addr);
                    debug!(?addr, links = returned.len(), "TASK-709: Links through it before");
                    ratchet_link::relink_returned_sessions(
                        &addr,
                        &returned,
                        env.me,
                        &transport,
                        &events_tx,
                        &mut state,
                    )
                    .await;
                    state.file_uploads.note_peer(addr, true);
                    emit(&events_tx, NodeEvent::PeerConnected { addr });
                    nearby::on_connected(addr, &transport, &mut state).await;
                    visible::on_connected(addr, &transport, &mut state).await;
                    if state.announce.neighbour_announces.on_connected(addr) {
                        neighbour_announce::announce_to_neighbour(
                            addr,
                            neighbour_announce::Why::Met,
                            neighbour_announce::Me::of(&env),
                            &transport,
                            &mut state,
                        )
                        .await;
                    }
                    request_node_path_at_start(&env, &transport, &mut state).await;
                    // TASK-594: a node that never announces itself is not
                    // pushed its mail, so a neighbour is its cue to pull.
                    // Only with a live path: without one the node's
                    // announce opens it and starts the sync by itself.
                    // TASK-818: it also ends the pause of a failed sync.
                    if recv_announce::node_path_is_live(&env, &state) {
                        state
                            .propagation
                            .sync_debt
                            .neighbour_came(tokio::time::Instant::now());
                    }
                    delivery::redrive_for_new_neighbour(
                        &state.store,
                        &mut state.delivery.neighbour_redrive_at,
                        env.clock.unix_ms_i64(),
                        env.delivery_policy,
                    );
                    // TASK-610: what others seek through us is retold to
                    // the newcomer. The first request leaves now only if
                    // the interval since the last one has passed: a row
                    // of connections must not outrun the pace.
                    state.relay.retell_to(addr, clock.now());
                    if retell_at <= tokio::time::Instant::now() {
                        retell_at = tokio::time::Instant::now()
                            + crate::relay::DISCOVERY_RETELL_INTERVAL;
                        relay_forward::send_next_retell(&env, &transport, &mut state).await;
                    }
                }
                TransportEvent::PeerDisconnected(addr) => {
                    info!(?addr, "peer disconnected");
                    let stranded = state.link_registry.routes().bound_to(&addr);
                    state.link_registry.forget_peer(&addr);
                    // TASK-488: a BLE label names one connection and never
                    // comes back, so what the relay keeps under it is dead.
                    // A TCP or UDP address can return the same after a
                    // reconnect, and a transit through it outlives the gap.
                    if matches!(addr, TransportAddr::Ble(_)) {
                        state.relay.forget_neighbour(&addr);
                    }
                    // TASK-739: whether the neighbour is still connected
                    // over another interface, read before the tie goes.
                    let stays = !state.relay.aliases.others(&addr).is_empty();
                    // TASK-743: a returning address ties itself again.
                    state.relay.aliases.forget(&addr);
                    state.file_uploads.note_peer(addr, false);
                    nearby::on_disconnected(&addr, &mut state);
                    ratchet_link::relink_stranded_sessions(
                        &addr,
                        stays,
                        &stranded,
                        env.me,
                        &transport,
                        &events_tx,
                        &mut state,
                    )
                    .await;
                    delivery::redrive_on_the_interface_left(
                        &stranded,
                        stays,
                        clock.unix_ms_i64(),
                        &mut state,
                    );
                    pq_upgrade::give_up_on_lost_neighbour(
                        &stranded,
                        env.me,
                        &transport,
                        &events_tx,
                        &mut state,
                    )
                    .await;
                    emit(&events_tx, NodeEvent::PeerDisconnected { addr });
                }
                TransportEvent::Packet { from, packet } => {
                    // TASK-345: a Link the packet establishes or confirms is
                    // reachable where it came from.
                    state
                        .link_registry
                        .begin_inbound(from, transport.link_mtu_to(&from));
                    recv::on_packet(from, packet, &env, &mut own_prekeys, &transport, &mut state)
                        .await;
                    state.link_registry.end_inbound();
                    // TASK-914: what went to the address before is likely lost.
                    let moved = state.link_registry.take_moved();
                    delivery::redrive_on_the_interface_left(
                        &moved,
                        true,
                        clock.unix_ms_i64(),
                        &mut state,
                    );
                    // TASK-692: a Link of ours whose path moved onto a
                    // narrower hop is raised again at that hop's MTU.
                    link_narrowed::raise_narrowed_again(
                        clock.now(),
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

/// Send one PathRequest to `dest_hash` with a fresh random_tag, and note it
/// in `asked`, so the target's answer is not taken for a hello (TASK-395).
async fn broadcast_path_request<T: Transport>(
    dest_hash: [u8; ADDRESS_LEN],
    transport: &T,
    asked: &mut neighbour_announce::NeighbourAnnounces,
) {
    asked.note_path_request(dest_hash, tokio::time::Instant::now());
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
mod attach_tests;
#[cfg(test)]
mod link_channel_tests;
#[cfg(test)]
mod locked_meta_tests;
#[cfg(test)]
mod restore_crossing_tests;
#[cfg(test)]
mod restore_resume_tests;
#[cfg(test)]
mod stage_resend_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod unknown_context_tests;
