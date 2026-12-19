// SPDX-License-Identifier: Apache-2.0
//! Node counters and their snapshot.
//!
//! Moved out of `node.rs` without changes — the block had no private elements
//! that are visible from outside: all fields of `Metrics`, all fields of `MetricsSnapshot`, and
//! both `impl` blocks were already `pub`.
//!
//! **The field count is deliberately not given here.** It would live where nobody updates it
//! together with the content: an earlier revision said "73" when there were 78 at `3cea073`, and
//! 79 at `007361a`. Instead of a number, a distinguisher that re-takes it:
//!
//! ```text
//! awk '/^pub struct Metrics \{/,/^\}/'         src/node/metrics.rs | grep -c '^    pub '
//! awk '/^pub struct MetricsSnapshot \{/,/^\}/' src/node/metrics.rs | grep -c '^    pub '
//! ```
//!
//! Three counts — fields of `Metrics`, of `MetricsSnapshot`, and the assignments in
//! [`Metrics::snapshot`] — must agree with each other. The agreement is kept
//! by hand: the compiler stays silent if a new field is forgotten in `snapshot()`.

use super::*;
use crate::wire_ctx::WireCtx;

/// PROD-OBS-CRASH Part 2: lifetime observability counters of the node (atomics,
/// incremented from `node_loop` without locks). Counted at the single choke point
/// [`emit`], by [`NodeEvent`] variant ⇒ no cascade of signatures across the send/receive
/// paths. Purpose: diagnose a silent-loss channel (`FT-net4-2/7`:
/// DEK-lock spool/drop) on a device via the FFI snapshot.
#[derive(Debug, Default)]
pub struct Metrics {
    /// Incoming LXMF delivered to the application (live + drain from the spool).
    pub rx: AtomicU64,
    /// Messages handed to the transport: one per `SendReceipt` with
    /// `SendStatus::Sending`, counted in [`emit`]. Not frames on the wire;
    /// those are `tx_by_ctx` (TASK-464).
    pub tx: AtomicU64,
    /// UI events lost when the bounded events lane overflowed.
    pub dropped: AtomicU64,
    /// Incoming messages deferred to the sealed spool because the DEK was locked.
    pub spooled: AtomicU64,
    /// SIM-1 S1b: Resource packets re-sent by the watchdog tick
    /// (`RESOURCE-RETRY` re-REQ / re-send on part timeout). Invisible in
    /// events and at the sim's trace level as a "retry" — the only counting point is here.
    /// Consumer: `min-sim` RunReport (retransmit metric).
    pub resource_retransmits: AtomicU64,
    /// `PKT-F1`: knocks on a silent `RESOURCE_PRF` (the sender side).
    /// Grows exactly where the proof was lost, so this is the frequency of the
    /// "one-off control packet" cell on the given scene.
    pub resource_proof_knocks: AtomicU64,
    /// `PKT-F1`: repeated `RESOURCE_PRF`s sent from a TIME_WAIT trace
    /// (the receiver side). Paired with [`Self::resource_proof_knocks`]: knocks without
    /// an echo = knocked into the void (the receiver had expired, or was never there).
    pub resource_proof_echoes: AtomicU64,
    /// P0 capacity: announces received from the wire (before the rate limiter and before
    /// Ed25519 verify). The base for the share of service traffic.
    pub announce_rx: AtomicU64,
    /// P0 capacity: FOREIGN announces dropped by the SEC-10 per-source limiter before
    /// verify. A high share = the network is denser than the limiter is designed to pass.
    ///
    /// `ANNOUNCE-CAP-HIT-NOT-COUNTED`: the field was called `announce_suppressed` —
    /// the name promised "suppressed announces" in general, but counted exactly the INCOMING ones
    /// and exactly one of the two limiters. The second (`AnnounceRateLimiter`, the lane)
    /// suppresses OUR OWN cards, and in a measurement it looked like this: 621
    /// hits of the lane cap with `announce_suppressed = 0`, and in the
    /// counter-fact, mirrored — 0 hits with 586. The instrument existed but answered
    /// about another mechanism. Its pair is [`Self::announce_tx_capped`].
    pub announce_rx_rate_limited: AtomicU64,
    /// P0 capacity: OUR announces that did not go out on the air because of the lane cap
    /// (`AnnounceRateLimiter::can_send` returned `false`).
    ///
    /// The main mechanism of `ANNOUNCE-CAP-BANDWIDTH`, and until this counter it was
    /// visible only in `warn!`/`debug!`. Grows at ALL five sites where we
    /// ask for permission: self-tick, propagation-tick, reply to a foreign
    /// path request, reply to a path request about ourselves, and the self-announce on
    /// adding a contact.
    ///
    /// Read together with delivery, not separately: a suppressed announce is not
    /// saved air, but a path NOT FOUND, and the cost of this in delivery has not yet
    /// been measured by any scene.
    pub announce_tx_capped: AtomicU64,
    /// P0 capacity: announces relayed further (flood). Grows as
    /// O(N·degree) — the main source of service load on the medium.
    pub announce_relayed: AtomicU64,
    /// P0 capacity: total number of recipients of relays
    /// (`broadcast_except` returned n). This is the cost of the flood in transmissions.
    pub announce_relay_fanout: AtomicU64,
    /// P0 capacity: evictions from `PathTable` by the
    /// `MAX_KNOWN_DESTINATIONS` cap. `> 0` ⇒ the node does not fit the network in memory.
    pub path_evictions: AtomicU64,
    /// `SIM-FIND-13-S3`: started PQ-bundle pulls (one = one Link + 6.9 KB).
    /// The base for all the other outcomes below.
    pub pq_bundle_pull_started: AtomicU64,
    /// `SIM-FIND-13-S3`: pulls whose Link came up and whose bundle request went out.
    /// The difference from [`Self::pq_bundle_pull_started`] is the cost of the handshake.
    pub pq_bundle_pull_requested: AtomicU64,
    /// `SIM-FIND-13-S3`: FOREIGN bundle requests that reached us (before the address
    /// check and before duplicate suppression). Together with
    /// [`Self::pq_bundle_request_served`] it separates "the request did not arrive" from
    /// "it arrived, but we did not answer" — the cures for these two differ.
    pub pq_bundle_request_rx: AtomicU64,
    /// `SIM-FIND-13-S3`: FOREIGN requests we answered with a Resource
    /// (the responder side). Paired with [`Self::pq_bundle_pull_requested`]: if
    /// answers are noticeably fewer than requests, a request is lost, not an answer — and
    /// those are different cures.
    pub pq_bundle_request_served: AtomicU64,
    /// `SIM-FIND-13-S3`: pulls that reached the verified key binding.
    pub pq_bundle_pull_bound: AtomicU64,
    /// `SIM-FIND-13-S3`: pulls that died by `PQ_BUNDLE_PULL_TTL` BEFORE the Link
    /// came up (LR or LP did not arrive). Nothing to resume here — not a single byte
    /// of the bundle had been ordered yet.
    pub pq_bundle_pull_timeout_handshake: AtomicU64,
    /// `SIM-FIND-13-S3`: pulls that died by TTL ALREADY during the bundle transfer.
    /// Only this half can gain from a resume.
    pub pq_bundle_pull_timeout_transfer: AtomicU64,
    /// `SIM-FIND-13-S3`: parts collected by the moment the transfer died and
    /// discarded along with it. Raw parts, not fractions: fractions of different
    /// transfers cannot be summed.
    pub pq_bundle_parts_discarded: AtomicU64,
    /// `SIM-FIND-13-S3`: how many parts these same transfers should have collected.
    /// Pair to [`Self::pq_bundle_parts_discarded`]: their ratio is the answer to
    /// "almost-collected 7 KB" — 0.9 would confirm the premise, 0.05 would refute it.
    pub pq_bundle_parts_expected: AtomicU64,
    /// `PKT-F16`: `LinkProof` wait windows that expired in vain (all three maps of
    /// initiated Links — ratchet, Resource upload, delivery from the node).
    ///
    /// The counter answers the question "did the mechanism fire", separately from the question
    /// "did it help delivery" — the same trick as `resource_retransmits` for
    /// `PKT-F7` and `pq_*` for `SIM-FIND-13`. Without it, scaling the window by
    /// hops has nothing to confirm or refute it with: outwardly an expired window
    /// looks like "the message did not arrive", exactly like a loss.
    pub link_proof_timeout: AtomicU64,
    /// `PKT-F20`: `RESOURCE_REQ`s sent ON RECEIVE TIMEOUT — the
    /// `part_rtx_timeout` window expired without a single new part.
    ///
    /// Why separate from [`Self::resource_rx_window_requests`]. On the wire both are
    /// the same context 0x03 on the wire, and the `PktCtx` classifier in min-sim sums them.
    /// that cannot otherwise be asked:
    /// a large transfer is slow because of many retransmits (then the window counter grows),
    /// or because it idles whole windows (then this one grows). The cures
    /// for the two cases differ.
    pub resource_rx_timeout_requests: AtomicU64,
    /// `PKT-F20`: `RESOURCE_REQ` during the receive IN PROGRESS — the window closed or an
    /// HMU continuation arrived. This is a "healthy" REQ: the transfer is moving.
    pub resource_rx_window_requests: AtomicU64,
    /// `PKT-F20`: incoming Resources that gave up on `MAX_RETRIES` (we sent
    /// `RESOURCE_RCL` and threw away all accepted parts). The receiver side.
    pub resource_rx_gave_up: AtomicU64,
    /// TASK-440: a part the receiver asked for again on its part timeout
    /// that then arrived twice — the late original and the re-served copy —
    /// so one serve was wasted air. Without it the air a shorter part
    /// deadline costs cannot be told from the loss it repairs.
    pub resource_rx_premature_after_timeout: AtomicU64,
    /// TASK-440: the same, for a part asked again after progress — the early
    /// re-request of TASK-437 or a hashmap continuation.
    pub resource_rx_premature_after_progress: AtomicU64,
    /// `PKT-F20`: how many TIMES we started an outgoing Resource under a send-queue row
    /// (`start_send_tracked`). Together with
    /// [`Self::resource_tx_readvertised`] it lays out `resource_adv` on the
    /// wire exactly: `adv = started + readvertised`. Without this breakdown, ADV = 10
    /// for one message reads two ways — either the announcement was repeated, or
    /// the body was sent ten times over, and these are different defects.
    pub resource_tx_started: AtomicU64,
    /// `PKT-F20`: ADV repeats from `TxTick::Readvertise` (the announcement did not arrive,
    /// the transfer had not started yet). The second half of the breakdown above.
    pub resource_tx_readvertised: AtomicU64,
    /// `PKT-F20`: OUR outgoing Resources killed by an incoming `RESOURCE_RCL`.
    /// The sender side, the mirror of [`Self::resource_rx_gave_up`].
    ///
    /// This is the restart counter: there is no resume, so each such refusal means
    /// the body will go again — a new `resource_random`,
    /// a new resource hash, a new map-hash table, all parts from zero.
    /// A mismatch with the paired counter = the RCL was lost on the way (it
    /// "fires and forgets", and has no retries).
    pub resource_tx_rejected: AtomicU64,
    /// `RES-INCOMING-UNCAPPED`: incoming Resources that we REFUSED to accept, broken down
    /// by the refusal reason. There are three reasons, and they are not synonyms:
    /// `oversize` — the declared size is larger than an honest sender can ever produce;
    /// `sessions` — the Link already has `MAX_INCOMING_RESOURCES` live receivers;
    /// `bytes` — the `MAX_INCOMING_BYTES` budget of declared bytes is exhausted.
    /// `MAX_INCOMING_BYTES` of declared bytes.
    ///
    /// Folding them into one counter would yield a number answering
    /// none of the questions: "we are being flooded with tiny announcements" and
    /// "we were announced a dozen of a megabyte each" have different cures, and one ceiling catches
    /// not what the other does.
    pub resource_rx_refused_oversize: AtomicU64,
    /// Incoming Resources refused because the Link already has `MAX_INCOMING_RESOURCES` live receivers.
    pub resource_rx_refused_sessions: AtomicU64,
    /// Incoming Resources refused because the Link's `MAX_INCOMING_BYTES` budget of declared bytes is spent.
    pub resource_rx_refused_bytes: AtomicU64,
    /// `LINK-BUDGET-PRODUCT`: incoming Resources that REACHED `accept`.
    ///
    /// The pair to the three `refused_*` above, and without it they are incomplete: zero refusals
    /// means "the ceiling did not fire" and "nobody reached the ceiling"
    /// at once. Before this fix, `resource_tx_started` had no receive-side pair at all.
    /// existed at all.
    pub resource_rx_accepted: AtomicU64,
    /// `LINK-BUDGET-PRODUCT`: **peak** of the MARKUP bytes occupied by incoming
    /// Resource transfers across all Links at once.
    ///
    /// Not a counter but a peak gauge (`fetch_max`, on the pattern of
    /// [`Self::prop_delivery_links_inflight_max`]): a snapshot at the end of a run
    /// would show the last value — usually zero, because the sessions
    /// have ended — that is, it would answer a different question.
    ///
    /// Markup — what is set aside for parts NOT YET arrived
    /// (`resource_session::markup_bytes_for`). It must be kept next to the peak of the bodies:
    /// with only the body bytes, the next reader would measure the budget
    /// by bodies, and would not notice that the markup runs out orders of magnitude earlier
    /// (measurement: 154.9 MiB of markup against 2 GiB of bodies on the same 256 Links).
    pub resource_rx_markup_bytes_max: AtomicU64,
    /// `LINK-BUDGET-PRODUCT`: **peak** of the DECLARED body bytes across all Links.
    /// The second of two "thick" numbers; see [`Self::resource_rx_markup_bytes_max`].
    pub resource_rx_declared_bytes_max: AtomicU64,
    /// `LINK-BUDGET-PRODUCT`: incoming Resources refused by the GLOBAL
    /// node budget (`GlobalRxBudget`). Separate from `resource_rx_refused_bytes`
    /// (per-Link): "the node budget is exhausted" means load or an attack and
    /// is cured differently from "the budget of one Link is exhausted".
    pub resource_rx_refused_global: AtomicU64,
    /// TASK-695: incoming Resource advertisements refused because their flag
    /// byte sets a reserved bit (`ResourceCodecError::ReservedFlags`): a
    /// newer build's transfer. Refused quietly — no `RESOURCE_RCL` goes back.
    pub resource_rx_refused_reserved: AtomicU64,
    /// `LINK-BUDGET-PRODUCT`: how many times the incremental `level` of the budget
    /// diverged from the actual sum over the map (the honesty guard of the field). Not an
    /// event counter but the **last** value of `GlobalRxBudget::drift` —
    /// `store`, not `fetch_add`: the current number of divergences matters, not the sum.
    /// Its zero on all measurement arms is the proof that the field did not lie.
    pub resource_rx_budget_drift: AtomicU64,
    /// `BUNDLE-B-LAZY-PULL`: attempts to assemble an offline envelope, refused
    /// SPECIFICALLY because of the absence of the addressee's prekey (`OfflineDecline::NoPrekey`),
    /// and not because of the absence of the node or the path to it.
    ///
    /// This is the instrument for the slice's cost. Without it, "the offline shoulder failed"
    /// is indistinguishable from "no node", and a zero in the report would read as "never happens",
    /// does not happen", not as "nothing to tell it apart with".
    pub offline_seal_no_prekey: AtomicU64,
    /// `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`: the other four reasons
    /// for refusal of the offline shoulder, each with its own number.
    ///
    /// Nobody counted them before. The counter above was misleading: its zero reads
    /// as "the shoulder did not refuse", although it can refuse in six ways, and on a
    /// fresh install the missing item is not the prekey but [`Self::offline_seal_no_node`].
    ///
    /// **The FIRST blocking reason is counted, not all the missing prerequisites.**
    /// `offline_target` is a linear chain of `?`: one input goes
    /// into exactly one variant (the sum of the six equals the number of refusals with no
    /// remainder), but an early prerequisite MASKS the later ones. On an arm without a node
    /// `offline_seal_no_prekey == 0` even when there is no prekey either, and reading
    /// this zero as "with prekeys the order is" is not allowed.
    ///
    /// With [`Self::offline_wait_surfaced`] the sum of the six is NOT obliged to match, and
    /// the mismatch is not a defect: outwardly, "waiting for the addressee" is shown only by the
    /// delivery tick, while a refusal at the expiry of the establish TTL is counted here and
    /// stays silent outside. The sum of the six is ≥ that number.
    pub offline_seal_no_node: AtomicU64,
    /// See [`Self::offline_seal_no_node`].
    pub offline_seal_node_unreachable: AtomicU64,
    /// See [`Self::offline_seal_no_node`].
    pub offline_seal_node_declines: AtomicU64,
    /// See [`Self::offline_seal_no_node`].
    pub offline_seal_recipient_unknown: AtomicU64,
    /// TASK-617: refused because the pair shares no meeting secret, so it
    /// has no mailbox (`OfflineDecline::NoMailbox`). See
    /// [`Self::offline_seal_no_node`].
    pub offline_seal_no_mailbox: AtomicU64,
    /// `PREKEY-NO-USER-SURFACE`: how many times "the message waits for the
    /// addressee" (`SendStatus::WaitingForPeer`) went outward.
    ///
    /// Separate from [`Self::offline_seal_no_prekey`] and broader than it: that one is named and
    /// covers ONE of the six refusal reasons of the offline shoulder, while on a fresh
    /// install another applies (`NoNode` — there is no node in the config). Measurement of unit 7:
    /// both arms gave the same thing outwardly, but the named counter on the arm without a
    /// node is zero, and in the campaign report this read as "no messages were waiting".
    /// Here all six reasons are counted as one number.
    pub offline_wait_surfaced: AtomicU64,
    /// `QUEUE-1`: an opportunistic send was thrown away, because the queue
    /// of sends held for this peer is already full (`MAX_BLOCKED_SENDS_PER_PEER`).
    ///
    /// A distinguisher, not a cap. The cap was deliberate, but the ninth send vanished
    /// indistinguishably from the eighth: both were logged by one `debug!` with the same
    /// `held`, both returned `false`. Exactly those flows are lost that have no
    /// retry at all — `kp_req`, Welcome, the first app message of a group.
    pub opportunistic_dropped_overflow: AtomicU64,
    /// `QUEUE-1`: the one cap a hold still drops by — the depth of the queue
    /// to one peer (`MAX_BLOCKED_SENDS_PER_PEER`). The peer-count cap
    /// (`QUEUE-3`) drops nothing since TASK-256: past it a send waits for its
    /// bundle, so its counter left; this sum stays comparable with older runs.
    pub opportunistic_dropped_queue_full: AtomicU64,
    /// `GROUP-SIZE-CEILING-IS-SILENT`: group control messages
    /// (Welcome, Commit, the add volley) that the sender did NOT write out,
    /// because the group outgrew the carrier field.
    ///
    /// Before 2026-09-21 this outcome was not visible either by a counter or by an error:
    /// `encode_payload` cut the field and returned a valid empty meta-LXMF, and
    /// "invited" from "not invited" differed only in that the newcomer did not
    /// appear. The counter answers the question "did we hit the ceiling" before
    /// the user asks it.
    pub group_meta_refused_over_cap: AtomicU64,
    /// TASK-170 §5: a live group message did not open, by the reason MLS
    /// gave (`min_ratchet::DecryptFailure`): the sender's generation behind
    /// the window. Counted on live receipt and on the flush after a Commit.
    pub group_decrypt_failed_past: AtomicU64,
    /// See [`Self::group_decrypt_failed_past`]: generation past the forward
    /// window.
    pub group_decrypt_failed_future: AtomicU64,
    /// See [`Self::group_decrypt_failed_past`]: another epoch than ours.
    pub group_decrypt_failed_epoch: AtomicU64,
    /// See [`Self::group_decrypt_failed_past`]: any other refusal.
    pub group_decrypt_failed_other: AtomicU64,
    /// TASK-344: 1:1 ratchet frames on a Link that did not open or did not
    /// decrypt (`on_link_message` failed). A network copy of a frame already
    /// decrypted used to land here as an MLS `SecretReuseError`.
    pub ratchet_rx_failed: AtomicU64,
    /// TASK-344: copies of a 1:1 ratchet frame this node already decrypted,
    /// dropped before MLS (the same AEAD nonce, arriving by a second path).
    pub ratchet_rx_copies: AtomicU64,
    /// TASK-345: Link frames sent to the Link's peer alone (a drop on its
    /// full queue included: the transport counts those in `dropped_frames`).
    pub link_tx_unicast: AtomicU64,
    /// TASK-345: Link frames sent to every neighbour because the Link was
    /// not bound to a peer yet, or no longer.
    pub link_tx_unrouted: AtomicU64,
    /// TASK-345: Link frames whose peer the transport refused; the route
    /// was dropped and the frame went to every neighbour.
    pub link_tx_route_lost: AtomicU64,
    /// TASK-349: client legs that rode a Link this node had already raised
    /// and upgraded to the same destination, instead of raising their own.
    pub client_link_reused: AtomicU64,
    /// TASK-350: 1-1 bodies that arrived again after their first copy was
    /// stored; the second copy is dropped before `LxmfReceived`.
    pub lxmf_duplicate_received: AtomicU64,
    /// TASK-170 §5: MLS generations this node spent on group messages, one
    /// per `session.encrypt` of a group session. Catch-up delivery does not
    /// move it; re-encrypting deferred messages in MLS would.
    pub group_mls_encrypted: AtomicU64,
    /// TASK-170 §9: a live group message for a group this node does not
    /// hold (it came before the Welcome was read), dropped.
    pub group_msg_unknown_group: AtomicU64,
    /// TASK-245: a member's copy of a group message dropped at the sender,
    /// no path resolving the member's signature key.
    pub group_fanout_no_path: AtomicU64,
    /// TASK-245: copies of group messages handed to a storage node for a
    /// member who showed no life.
    pub group_parked_on_node: AtomicU64,
    /// TASK-245: copies to park that did not go: no fit prekey to seal to,
    /// or no storage node took them.
    pub group_park_lost: AtomicU64,
    /// TASK-256: a new cut of group meta refused, every reassembly
    /// buffer taken by unfinished cuts younger than their TTL.
    pub group_frag_refused_full: AtomicU64,
    /// TASK-170 §5: the in-memory dedup set pushed out an entry younger than
    /// `GROUP_CATCHUP_MAX_AGE_MS`; a late copy of it would pass that layer.
    pub group_dedup_mem_evicted_young: AtomicU64,
    /// TASK-170 §5 step 1: a catch-up signed for another dest, dropped.
    pub group_catchup_wrong_dest: AtomicU64,
    /// TASK-170 §5 step 2: a catch-up message older than
    /// `GROUP_CATCHUP_MAX_AGE_MS`, dropped (the rest of its batch is not).
    pub group_catchup_stale: AtomicU64,
    /// TASK-245 step 4: a catch-up message a node kept, taken older than
    /// `GROUP_CATCHUP_MAX_AGE_MS`. The dedup set may have let its first copy
    /// go, so on a locked store it can show twice.
    pub group_catchup_past_dedup: AtomicU64,
    /// TASK-170 §5 step 3, §9: a catch-up for a group this node does not
    /// hold (it came before the Welcome was read), dropped.
    pub group_catchup_unheld: AtomicU64,
    /// TASK-170 §5: a held catch-up of a stranger pushed out by a bound (§5).
    pub group_catchup_held_evicted_stranger: AtomicU64,
    /// TASK-170 §5: a held catch-up of a known sender pushed out by another sender's hold, its sender holding the largest share.
    pub group_catchup_held_evicted_share: AtomicU64,
    /// TASK-170 §5: a held catch-up pushed out by a newer one of its own sender.
    pub group_catchup_held_evicted_age: AtomicU64,
    /// TASK-170 §5: a held catch-up whose sender did not become a leaf within `GROUP_CATCHUP_HOLD_TTL_MS`.
    pub group_catchup_held_expired_ttl: AtomicU64,
    /// TASK-170 §5: a held catch-up dropped because this node left its group.
    pub group_catchup_held_expired_left: AtomicU64,
    /// TASK-170 §3.2 step 4: a pair transfer whose `bind_sig` fails; the message still goes on.
    pub pair_bind_rejected: AtomicU64,
    /// TASK-170 §3.2 step 5: a pair transfer established before the window.
    pub pair_refused_too_old: AtomicU64,
    /// TASK-170 §3.2 step 5: a pair transfer established past the clock skew.
    pub pair_refused_in_future: AtomicU64,
    /// TASK-170 §3.2 step 6: a pair transfer from a blocked sender.
    pub pair_refused_blocked: AtomicU64,
    /// TASK-170 §3.3: a pair id already held under another seed; no ack.
    pub pair_id_collision: AtomicU64,
    /// TASK-170 §6: a pair transfer older than the sender's held pairs.
    pub pair_refused_older: AtomicU64,
    /// TASK-170 §6: a pair transfer with no room its sender's trust may take.
    pub inbound_pair_refused_full: AtomicU64,
    /// TASK-170 §6: a stranger's held pair pushed out by a new one.
    pub inbound_pair_evicted_stranger: AtomicU64,
    /// TASK-170 §6: a co-member's held pair pushed out by a new one.
    pub inbound_pair_evicted_co_member: AtomicU64,
    /// TASK-170 §6: a contact's held pair pushed out by a new one.
    pub inbound_pair_evicted_contact: AtomicU64,
    /// TASK-170 §3.2 step 1: a pair body opened by the legacy epoch 0 key.
    pub pair_refused_legacy_epoch: AtomicU64,
    /// TASK-170 §3.2 step 3: a pair whose message is unverified or waits for its sender's bundle.
    pub pair_refused_unverified: AtomicU64,
    /// TASK-170 §3.2 step 3: a pair held with a message that waits for its sender's bundle.
    pub pair_held: AtomicU64,
    /// TASK-170 §3.3: an ack sent over the Link the transfer came by.
    pub pair_ack_sent_link: AtomicU64,
    /// TASK-170 §3.3: an ack sent as a single Data packet to the sender's LXMF address.
    pub pair_ack_sent_single: AtomicU64,
    /// TASK-170 §3.3: a re-ack withheld, the peer acked under `PAIR_REACK_MIN_MS` ago.
    pub pair_ack_throttled: AtomicU64,
    /// TASK-236: a receipt that the SPK lives, for a pair opened but not taken.
    pub pair_alive_sent: AtomicU64,
    /// TASK-236: a receipt withheld, the sender had one under `PAIR_REACK_MIN_MS` ago.
    pub pair_alive_throttled: AtomicU64,
    /// TASK-170 §7.3: the acks of a sender's live pairs repeated over a Link it raised.
    pub pair_reack_sent_link: AtomicU64,
    /// TASK-170 §3.1 at A: a classic Link raised to carry an envelope.
    pub pair_carry_link_raised: AtomicU64,
    /// TASK-170 §3.1 at A: an envelope sent on a Link raised to carry it.
    pub pair_carry_sent_direct: AtomicU64,
    /// TASK-170 §3.1 at A: an envelope sent on the storage node's Link after
    /// the direct one got no proof.
    pub pair_carry_sent_node: AtomicU64,
    /// TASK-170 §3.1 at A: an envelope a leg lost (cap, no proof and no node, bad proof).
    pub pair_carry_lost: AtomicU64,
    /// TASK-256 at A: an envelope that waits for a slot to raise its Link.
    pub pair_carry_waiting: AtomicU64,
    /// TASK-839 at A: a held Link barred from carrying, an owed envelope on
    /// it having got no proof.
    pub pair_carry_held_silent: AtomicU64,
    /// TASK-170 §3.0 at A: the storage node asked about a waiting peer.
    pub bundle_cached_asked: AtomicU64,
    /// TASK-170 §3.0 at A: a cache answer bound.
    pub bundle_cached_bound: AtomicU64,
    /// TASK-170 §3.0: part B refused past the future ceiling, any source.
    pub bundle_part_b_future: AtomicU64,
    /// TASK-170 §3.0: part B refused as older than the held one, any source.
    pub bundle_part_b_rollback: AtomicU64,
    /// TASK-170 §3.0 at the storage node: a client's push refused, the table full of recent clients.
    pub bundle_cache_refused_full: AtomicU64,
    /// TASK-170 §3.0: a bundle request within the right but past its share, answered `0xCA`.
    pub bundle_busy_sent: AtomicU64,
    /// TASK-170 §3.0 at A: a `0xCA` taken on a Link of this node's pull or question.
    pub bundle_busy_heard: AtomicU64,
    /// TASK-170 §3.0 order item 3: a member of a shared group asked about a waiting peer.
    pub bundle_member_asked: AtomicU64,
    /// TASK-827 at the client: its own bundle pushed onto its storage node.
    pub bundle_own_pushed: AtomicU64,
    /// TASK-209: a roster invite pushed again while its question is open.
    pub roster_invite_repeat: AtomicU64,
    /// TASK-209: a roster invite refused, its owner or all owners at their open questions.
    pub roster_invite_refused: AtomicU64,
    /// TASK-170 §7.1 at A: a send put to wait for its peer's bundle.
    pub needs_bundle_queued: AtomicU64,
    /// TASK-170 §7.1 at A: a waiting send released once its peer sealed.
    pub needs_bundle_released: AtomicU64,
    /// TASK-170 §7.1 at A: a waiting send dropped past its term.
    pub needs_bundle_dropped_ttl: AtomicU64,
    /// TASK-170 §7.1 at A: a send refused by the peer's or the byte ceiling.
    pub needs_bundle_dropped_cap: AtomicU64,
    /// TASK-170 §5 step 5 at A: a waiting group message whose group was gone at release.
    pub needs_bundle_dropped_group: AtomicU64,
    /// TASK-170 §5 step 5 at A: a waiting group message to a peer no longer a member.
    pub needs_bundle_dropped_member: AtomicU64,
    /// TASK-170 §5 step 5 at A: a catch-up the builder refused as too large.
    pub group_catchup_too_large: AtomicU64,
    /// TASK-170 §7.3 at A: an unproven message pushed out by its peer's cap.
    pub pair_unproven_evicted: AtomicU64,
    /// TASK-170 §7.3 at A: an unproven message pushed out by the byte ceiling.
    pub pair_unproven_evicted_bytes: AtomicU64,
    /// TASK-170 §7.3 at A: a message not recorded, the registry full of peers.
    pub pair_unproven_overflow: AtomicU64,
    /// TASK-170 §7.3 at A, gauge: unique resend bytes the registry holds.
    pub pair_unproven_bytes: AtomicU64,
    /// TASK-170 §3.0, gauge: the epoch of this node's own prekey slot that
    /// part B carries now — a reissue or a rotation moves it.
    pub own_prekey_epoch: AtomicU64,
    /// TASK-170 §7.3 at A: a pair found dead — unproven past the wait while
    /// its peer showed life — and dropped.
    pub pair_dead: AtomicU64,
    /// TASK-170 §7.3 at A: a message sent again after its pair died.
    pub pair_resent: AtomicU64,
    /// TASK-170 §7.3 at A: an SPK found stale — transfers on it unacked
    /// while its peer showed life — so part B is pulled from the peer.
    pub pair_spk_stale: AtomicU64,
    /// TASK-170 §7.3 at A: a group message not resent, its group gone.
    pub pair_resend_dropped_group: AtomicU64,
    /// TASK-170 §7.3 at A: a group message not resent, its peer no member.
    pub pair_resend_dropped_member: AtomicU64,
    /// TASK-220 at B: group messages it can never open, named back to
    /// their carriers in a `min:group_nack` that left.
    pub group_nack_named: AtomicU64,
    /// TASK-220 at B: such messages left unnamed — the NACK queue was full,
    /// the carrier had no path, or the send was dropped.
    pub group_nack_unnamed: AtomicU64,
    /// TASK-220 at A: group messages resent as a catch-up on a NACK.
    pub group_nack_resent: AtomicU64,
    /// TASK-220 at A: named messages not resent — not kept, not sent to
    /// that member, resent to it already, or the member or group gone.
    pub group_nack_refused: AtomicU64,
    /// TASK-170 §3.3 at A: an ack that confirmed an outbound pair.
    pub pair_ack_confirmed: AtomicU64,
    /// TASK-170 §3.3 at A: an ack naming no outbound pair, or with a wrong tag.
    pub pair_ack_unmatched: AtomicU64,
    /// TASK-236 at A: a receipt that took transfers off their SPK's misses.
    pub pair_alive_taken: AtomicU64,
    /// TASK-170 §5: a one-packet envelope opened under a live inbound pair.
    pub pair_envelope_opened: AtomicU64,
    /// TASK-170 §5: a packet neither classic nor under a live pair (until
    /// step 6 also garbage that only looked like an envelope).
    pub pair_envelope_unknown_pair: AtomicU64,
    /// TASK-170 §5: an envelope whose LXMF source is not its pair's sender.
    pub pair_envelope_source_mismatch: AtomicU64,
    /// `QUEUE-1`: the queue of sends held for a peer was destroyed whole, because
    /// the path to it vanished (`PqReadiness::Unknown`).
    ///
    /// The second site of the same class, one floor up: `drive_blocked_sends` did a
    /// `remove` silently. The NUMBER OF THROWN-AWAY SENDS is counted, not the number
    /// of peers — otherwise "lost one" and "lost eight" would merge again.
    pub opportunistic_dropped_no_path: AtomicU64,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: the queue of held sends was thrown out
    /// on expiry — the peer is known, but never gave the bundle.
    ///
    /// Deliberately separate from [`Self::opportunistic_dropped_no_path`]: "the path
    /// vanished" is cured by a route, "the peer does not give the bundle" is cured by the peer
    /// itself, and one counter cannot tell them apart.
    pub opportunistic_dropped_expired: AtomicU64,
    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: how many held sends were
    /// ACTUALLY released after the peer was bound.
    ///
    /// Introduced because the release had no instrument at all, while the loss had four.
    /// The silence of all four read as "nothing was lost", although it also means
    /// "the queue vanished with the process": a restart takes `blocked_sends` out of RAM
    /// without passing through a single `dropped` site. Without this counter, a measurement
    /// of "did the queue survive the restart" is indistinguishable from "the scene
    /// did not come together".
    ///
    /// SENDS are counted, not peers — for the same reason as the counters above.
    /// [`Self::opportunistic_dropped_no_path`].
    pub opportunistic_released: AtomicU64,
    /// TASK-234: newcomers' Welcomes this node forwarded as a named
    /// forwarder (`node.rs` arm (4b)).
    pub welcome_relay_forwarded: AtomicU64,
    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: how many held sends were NOT
    /// released at the binding event, because the bound identity did not
    /// assemble — the queue stays intact and waits for the engine.
    ///
    /// Separate from `released` and from all the `dropped_*`: this is neither a release
    /// nor a loss, but a deferred release, and merging it with any neighbour would
    /// yield a number answering none of the questions. Whether the branch is reachable
    /// is not proven — the counter was introduced to answer this by measurement.
    pub opportunistic_release_deferred: AtomicU64,
    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: how many held sends were REFUSED
    /// by the ceiling AT STARTUP — a separate number for each queue.
    ///
    /// Counters, not only a line in the log: the branch runs once per
    /// process lifetime, and the log sees it only for whoever is looking at that log.
    /// A non-zero refusal with an unchanged mirror is the only sign by which the RAM/disk
    /// divergence at startup is measurably visible at all.
    pub opportunistic_restore_refused: AtomicU64,
    /// Held incoming messages refused by the ceiling when restored at startup.
    pub held_inbound_restore_refused: AtomicU64,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: an incoming message is NOT held, because this
    /// sender already has a full queue (`MAX_HELD_PER_SENDER`).
    pub held_inbound_refused_depth: AtomicU64,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: an incoming message is NOT held, because the map
    /// already holds `MAX_HELD_SENDERS` senders and this one is new.
    ///
    /// The reasons are separated from [`Self::held_inbound_refused_depth`] for the same
    /// reason they are separated on the send side: one means "this correspondent is noisy",
    /// the other means "intake choked on strangers".
    pub held_inbound_refused_senders: AtomicU64,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: an incoming message is NOT held by size —
    /// either it is itself larger than `MAX_HELD_WIRE` (an attachment from an unverifiable
    /// sender), or the `MAX_HELD_BYTES` budget of the map is exhausted.
    pub held_inbound_refused_size: AtomicU64,
    /// TASK-196: an incoming message is NOT held, because its signature does not match the
    /// key from the card of the declared sender — a forgery under a known
    /// address.
    pub held_inbound_refused_forged: AtomicU64,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: held incoming messages thrown out on
    /// expiry (`HELD_INBOUND_TTL`) — the sender's card never arrived.
    /// MESSAGES are counted, not senders.
    pub held_inbound_expired: AtomicU64,
    /// `QUEUE-2`: a mirror of [`Transport::dropped_frames`] — frames dropped by
    /// the transports on full queues, summed over the node's lifetime.
    ///
    /// The counter existed in `min-transport` since `df5c3c2`, but **had no single consumer
    /// outside the crate**: `node_loop` did not ask for it, it did not get out, and it did not
    /// reach the sim reports. An instrument
    /// whose readings nobody takes gives no coverage.
    pub transport_dropped_frames: AtomicU64,
    /// `QUEUE-3`: messages evicted from the fast RAM queue 1-1 by the cap.
    ///
    /// Not a loss: the durable outbox row is written before the RAM enqueue, and
    /// the evicted one goes by the slow path. But this is a MEASURABLE cost — a delay
    /// from milliseconds up to the `outbox_tick` period — and without the counter "the cap never
    /// fired" would be indistinguishable from "the cap fires constantly".
    pub pending_secure_send_evicted: AtomicU64,
    /// `COLD-START-STALL-UNDER-LOSS`: handshakes removed on exhaustion of the
    /// stage's retransmits, not by the 30-second TTL.
    ///
    /// The distinguisher of the measurement arms: with fail-fast switched off the counter stays at
    /// zero, and "the session did not come up" would look the same in both arms.
    pub ratchet_hs_exhausted: AtomicU64,
    /// TASK-177: 1-1 sessions dropped because the peer sealed a new message
    /// under a spent generation (its state was rolled back).
    pub ratchet_stale_sender: AtomicU64,
    /// `LINK-COUNT-UNCAPPED`: unsolicited (responder) Link sessions evicted
    /// by the [`crate::link::state::MAX_RESPONDER_LINKS`] cap.
    ///
    /// A non-zero value is either a `LinkRequest` flood, or an honestly
    /// exhausted ceiling on a large scene, and only the magnitude tells them apart.
    /// Without the counter both would look like "for some reason the peer's Link dropped".
    pub responder_links_evicted: AtomicU64,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: the **maximum** of envelopes that the node
    /// was handling simultaneously — both phases (the Link waits for `LinkProof` + the
    /// Resource started on it). This is the quantity held by
    /// `propagation.max_concurrent_deliveries`.
    ///
    /// Deliberately separate from [`Self::prop_delivery_links_inflight_max`]: phase 1 empties
    /// before phase 2 arrives, and merged into one number they answer neither "how many went
    /// out at once" nor "how many the node is handling".
    pub prop_delivery_inflight_max: AtomicU64,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: the deepest remainder that the
    /// ceiling held back in a single pass.
    ///
    /// A peak, not a sum, and this is a choice of measurement, not taste: the pickup of the
    /// remainder goes on a 500 ms tick, so a cumulative counter would count TICKS, not
    /// envelopes, and would grow merely because the queue is deep. The peak
    /// answers both questions at once — whether the ceiling fired (`> 0`) and by how much the
    /// queue was deeper than it.
    pub prop_delivery_deferred_max: AtomicU64,
    /// `PROP-FANOUT-CAP-FLAKE` (TASK-189): the most envelopes one delivery
    /// pass found queued and not yet in flight — what the pass had to start.
    /// An envelope that reaches the node after a pass rides the next one, so
    /// a fan-out is checked against this, not against the number of sends.
    pub prop_delivery_pass_eligible_max: AtomicU64,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: the **maximum** of simultaneously waiting
    /// `LinkProof` delivery Links from the propagation node over the node's lifetime.
    ///
    /// Not a counter but a peak gauge (`fetch_max`): the question of the line is "how many
    /// LinkRequests go onto the air AT ONCE", and a sum does not answer it, because
    /// it does not distinguish N sequential from N concurrent. It is read in
    /// [`deliver_propagation_queue`] right after insertion, that is, by the number of
    /// those awaiting the `ClientLeg::Deliver` upgrade (until §16.4 — the map
    /// `pending_delivery_links`) — the only place where "sent and not yet confirmed" exists
    /// explicitly.
    pub prop_delivery_links_inflight_max: AtomicU64,
    /// `PROP-PEER-SYNC-INSTRUMENT`: an envelope landed in the node's queue — outcome
    /// `IngestOutcome::Stored` on ANY of the three intake entries (Resource over a
    /// Link, a single packet, a link packet). All three call one
    /// [`EventSink::note_propagation_ingest`], so the breakdown below is one for
    /// all entries, not a copy for each.
    ///
    /// Instrument of layer 3 (`PROP-PEER-SYNC-ABSENT`): by decision F9 (2026-09-19) a peer
    /// uploads to its neighbour through the same arm as a client, so "B accepted the body from A"
    /// is visible here, and there is no separate peer counter for intake. Before this fix
    /// the intake outcome went only to `tracing`.
    ///
    /// ⚠️ The four fields of this group do NOT exhaust the outcomes: `QueueFull`,
    /// `InvalidData`, `Throttled` and `NodeFault` are not counted. The sum of the group is
    /// a lower bound on the number of intakes, not their count.
    pub prop_ingest_stored: AtomicU64,
    /// See [`Self::prop_ingest_stored`]: outcome `Duplicate` — the envelope was already in
    /// the queue. For the uploader the outcome is the same as `Stored`; for the instrument it is
    /// not: a peer that re-uploaded what was already accepted is visible only here.
    pub prop_ingest_duplicate: AtomicU64,
    /// F2 (decision 2026-09-19): refusal `InvalidStamp` — the envelope is not paid at the
    /// price of THIS node. The peer's body is checked at the recipient's price, as for a client,
    /// so mail paid at a neighbour's price may fail here.
    ///
    /// The peer-ness of the refusal is decided by the scene, not by the counter: the node does not
    /// know that the uploader is its peer. In the `prop_peer_*` scenes B's only uploader is A.
    pub prop_ingest_refused_stamp: AtomicU64,
    /// F2: refusal `NotAdmitted` — a private node (`AllowList`) does not admit
    /// the uploader. Separate from [`Self::prop_ingest_refused_stamp`]: "did not
    /// pay" is cured by the price, "not admitted" by the operator's list.
    pub prop_ingest_refused_admission: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER`: a sync round with a peer started — the peer whose
    /// time has come has something to take, and the session was requested. Once per round, not per
    /// tick: zero here means "A never went", and this is told apart from
    /// "went and did not arrive" by the fields below.
    pub prop_peer_sync_started: AtomicU64,
    /// TASK-594: syncs with the own storage node raised under a throwaway
    /// identity. Zero with a sync expected says the node collected by name.
    pub prop_sync_unnamed: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER` (**decision F1(b)**): the peer has something to give, but no
    /// card ever brought us its key. The node sends no route request — the path to a peer
    /// is taken only from its card — so an unreachable peer is visible ONLY here.
    /// Zero with a non-zero
    /// [`Self::prop_peer_sync_started`] means "the cards arrive".
    pub prop_peer_no_path: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER`: the session with a peer ended with nothing carried —
    /// a refusal of the upgrade, or a write-off on the round's deadline.
    pub prop_peer_link_failed: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER`: a body handed into the session with a peer. Together with
    /// [`Self::prop_peer_bodies_accepted`] and [`Self::prop_peer_bodies_refused`]
    /// it lays out the round: sent but unanswered is the difference.
    pub prop_peer_bodies_sent: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER`: the peer answered `Accepted` (stored it or already
    /// had it — for the sending side this is one outcome).
    pub prop_peer_bodies_accepted: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER` (**decision F2(a)**): the peer rejected the body with a
    /// named reason — it checks the envelope at ITS OWN price, as for a client, so
    /// mail paid at a neighbour's price may fail here. The row on the sender's side is resolved
    /// anyway: otherwise the cursor would stick on it forever.
    pub prop_peer_bodies_refused: AtomicU64,
    /// `PROP-PEER-SYNC-DRIVER`: the peer answered `Throttled` — the round is stopped, and
    /// the row is NOT resolved. Separate from [`Self::prop_peer_bodies_refused`]:
    /// "you are sending too often" is about the moment, not the envelope, and is cured by a pause.
    pub prop_peer_throttled: AtomicU64,
    /// `PROP-OFFER-WIRE`: side A put a REQUEST `/offer` on the wire.
    /// Once per round. This is the cost of the phase itself in packets — a quantity that the
    /// measurement `docs/measure_prop_peer_push_cost_2026-09-21.txt` left
    /// `UNCONFIRMED`, because there was nothing to measure.
    pub prop_peer_offers_sent: AtomicU64,
    /// `PROP-OFFER-WIRE`: how many `transient_id`s went out in these offers
    /// (added, not incremented). Divided by
    /// [`Self::prop_peer_offers_sent`] — the average page of the round.
    pub prop_peer_offer_ids: AtomicU64,
    /// `PROP-OFFER-WIRE`: how many bits the mask returned as set. The difference from
    /// [`Self::prop_peer_offer_ids`] — the bodies that the phase did NOT carry, that is,
    /// its whole gain in one number.
    pub prop_peer_offer_wanted: AtomicU64,
    /// `PROP-OFFER-WIRE`: a round whose mask came back empty — the Link, the upgrade
    /// and the packet were paid for, and nothing is carried. Under a separate name, as this is
    /// exactly the round that the phase pays for in vain, and its
    /// share cannot be discussed without a number.
    pub prop_peer_offer_empty: AtomicU64,
    /// `PROP-OFFER-WIRE`: the peer answered with a status other than `Ok`, or with a mask that
    /// this node does not read (bit beyond the page, a foreign version). The round
    /// ends; we do not send blindly.
    pub prop_peer_offer_refused: AtomicU64,
    /// `PROP-OFFER-WIRE` (risk R8): there was no answer for the whole deadline. A node without
    /// `/offer` drops an unknown path silently, so there is no refusal at all —
    /// only this counter tells "an old peer" from "no peer".
    pub prop_peer_offer_timeout: AtomicU64,
    /// `PROP-OFFER-WIRE`, side B: the peer's offer was served with a mask.
    pub prop_peer_offers_served: AtomicU64,
    /// `PROP-OFFER-WIRE`, side B: the offer was rejected by the gate "only peers from the
    /// list" — risk R3 in the form of a number. Zero here reads as "nobody
    /// tried" only where the arm asserts that the asker was not a peer.
    pub prop_peer_offers_denied: AtomicU64,
    /// `DELIVERY-REDRIVE-POLICY`: queue rows taken off backoff by the peer's announce
    /// that have ALREADY failed at least one ACK deadline (`attempts > 1`).
    /// Both arms of the policy pull them in — this is a cost common to either of them.
    pub delivery_redrive_backoff: AtomicU64,
    /// `DELIVERY-REDRIVE-POLICY`: rows taken off backoff by the announce, for which
    /// the ACK wait window is still OPEN (`attempts <= 1`).
    ///
    /// Together with [`Self::delivery_redrive_backoff`] it lays out the re-drive without
    /// remainder, and it is exactly this counter that tells the policy arms apart: the narrow arm
    /// (`RedriveOnAnnounce::Retried`) does not touch these rows. Zero here over the
    /// whole scene means the arms are indistinguishable on it — and not that the wide
    /// arm is harmless.
    pub delivery_redrive_ack_window: AtomicU64,
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: a data packet was suppressed by the address
    /// gate of the receiver — it is addressed NOT to our delivery destination and not to our
    /// propagation destination ([`crate::handlers::handle_incoming_data`]).
    ///
    /// The gate was silent entirely: no counter, no log line, so "the packet died
    /// here" was indistinguishable from "there was no packet". `DataDropCounts` in
    /// `min-transport` does not reach this branch by construction — it sits higher
    /// in the stack and counts only what was not understood.
    pub data_dropped_not_our_dest: AtomicU64,
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: a Link-addressed data packet
    /// was suppressed because we have no live session with such a `link_id` (a foreign
    /// or an expired Link). TASK-377: a Link this node carries as a relay is
    /// not counted — its packets are transit, forwarded before the dispatch.
    ///
    /// There was a log line here (`debug!`), but no number: "a neighbour sends into a
    /// dead Link" could be told apart from "there is no traffic" only by grepping the log.
    pub link_data_dropped_no_session: AtomicU64,
    /// TASK-695 (`plans/user-data-migration.md` §4.2 item 4): a single data
    /// packet to one of our addresses on a context the single-packet path does
    /// not read — a newer build's packet. Refused before its body is opened,
    /// so a body that would open under a pair is not read as LXMF either.
    pub data_refused_unknown_context: AtomicU64,
    /// TASK-695: a packet that opened on a live Link of ours on a context no
    /// arm of `handle_incoming_link_data` decodes (`unknown_context`). It
    /// keeps the Link alive and is otherwise ignored, as before.
    pub link_data_unknown_context: AtomicU64,
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: a pre-Link PQ fragment rejected by the
    /// DoS guard (per-source cap / TTL / dedup).
    ///
    /// Exactly the REFUSAL branch is counted, not every unfinished handshake:
    /// a normal "still waiting for fragments" does not pass through this counter.
    pub preauth_fragment_dropped_guard: AtomicU64,
    /// `LP-FORGED-DROPS-PENDING-HANDSHAKE`: a `LinkProof` suppressed — its signature did not
    /// match the pending record that it named with its own `link_id`.
    ///
    /// The gate is silent outwardly on purpose: `link_id` is computed by anyone who heard the
    /// broadcast LR, so the reaction to an invalid LP has no right to
    /// remove the record or print an error to the user on behalf of the peer.
    /// Without a number, "a forgery was suppressed" would be indistinguishable from "no LP came".
    pub link_proof_verify_rejected: AtomicU64,
    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: an assembled pre-auth
    /// PQ `LinkRequest` to our destination got NO answer — the window
    /// budget is exhausted (`pq_link::PQ_RESPOND_BUDGET_PER_WINDOW`).
    ///
    /// Separate from [`Self::preauth_fragment_dropped_guard`]: that one counts the refusal of the
    /// DoS guard of reassembly, this one — the refusal to answer an already assembled LR.
    /// A non-zero value reads as "we are being loaded with pre-auth PQ work", and it
    /// cannot be confused with an ordinary fragment drop.
    pub pq_respond_budget_exhausted: AtomicU64,
    /// `RELAY-HOP-GATES-OBSERVED-THREE-WAYS`: a frame was not relayed — the hop
    /// counter is exhausted. **Six fields, one per relayable type**, and this is a
    /// decision, not taste: "a storm of cards" and "a storm of data" are different diagnoses,
    /// and one shared counter would not tell them apart (the same argument as for
    /// `PKT-F20`: a value answering two questions answers neither).
    ///
    /// The gate stands six times (`relay.rs:505/604/618/721/783/918`), all six of them
    /// pure functions without a log; the observation lives in the single caller
    /// [`relay_packet`], and all six now ARE one.
    pub relay_hop_limit_announce: AtomicU64,
    /// See [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_data: AtomicU64,
    /// See [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_path_request: AtomicU64,
    /// See [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_link_request: AtomicU64,
    /// See [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_link_proof: AtomicU64,
    /// See [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_proof: AtomicU64,
    /// `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: a frame was not relayed because
    /// it is a REPEAT within the dedup window. Four fields — one per type that has
    /// dedup at all; `Proof`/`LinkProof` do not have it, they go unicast
    /// along the return path.
    ///
    /// Before this fix the repeat had no number at all, only a `trace!`, and for Data
    /// and cards the SECOND case merged into the same branch — "the hash did not compute".
    /// The merged value answered neither "how many loops" nor "how many broken
    /// frames" (the same argument as for `PKT-F20`).
    pub relay_duplicate_announce: AtomicU64,
    /// See [`Self::relay_duplicate_announce`].
    pub relay_duplicate_data: AtomicU64,
    /// See [`Self::relay_duplicate_announce`].
    pub relay_duplicate_path_request: AtomicU64,
    /// See [`Self::relay_duplicate_announce`].
    pub relay_duplicate_link_request: AtomicU64,
    /// `LINK-PQ-UPGRADE`: one reason per
    /// counter, each named after its reason. The mapping from outcomes lives
    /// in one place, `crate::link::pq::LinkPqCounter`.
    pub link_pq_upgrade_started: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_upgrade_ok: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_announce_not_admitted: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_announce_resent: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_announce_unacked: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_ack_mismatch: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_timeout: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_resource_rx: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_resource_tx: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_codec: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_no_common_version: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_claim_mismatch: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_bad_responder_sig: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_responder_addr_mismatch: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_bad_initiator_sig: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_aead: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_degenerate_x25519: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_budget_anon: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_budget_peer: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_budget_known: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_budget_anon_global: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_budget_known_global: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_failed_link_closed: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_responder_key_inline: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_peer_unknown: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_claim_unverifiable: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_ticket_unknown: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_ticket_known: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_claim_bad: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_quarantine_drops: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_unopened_after_switch: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_classic_ratchet_drop: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_classic_lxmf_drop: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_restore_peer_mismatch: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_pair_peer_mismatch: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_identify_peer_core_classic: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_stale_duplicate: AtomicU64,
    /// See [`Self::link_pq_upgrade_started`].
    pub link_pq_m1_len_conflict: AtomicU64,
    /// `LINK-PQ-UPGRADE` §10: a pre-auth PQ `LinkRequest` to one of our
    /// destinations was reassembled and not answered — the responder side of
    /// the pre-auth handshake is disabled.
    pub pq_link_responder_disabled: AtomicU64,
    /// TASK-274: inbound BLE events (chunks, connects) the app handed over while
    /// the bounded inbound lane was full. Counted at the FFI hand-off; the
    /// chunk is lost and the app only sees an error it does not act on.
    pub ble_inbound_dropped: AtomicU64,
    /// TASK-387: frames this node handed to its transport, by mechanism
    /// ([`WireCtx`]), counted once per frame as `min-sim` counts `tx_by_ctx`.
    /// The seam is `LinkRouted`, which every send of the node goes through.
    pub tx_by_ctx: TxByCtx,
}

impl Metrics {
    /// Snapshot of the current values (`Relaxed` — the counters are independent, exact
    /// cross-counter consistency is not required for diagnostics).
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            rx: self.rx.load(Ordering::Relaxed),
            tx: self.tx.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            spooled: self.spooled.load(Ordering::Relaxed),
            resource_retransmits: self.resource_retransmits.load(Ordering::Relaxed),
            resource_proof_knocks: self.resource_proof_knocks.load(Ordering::Relaxed),
            resource_proof_echoes: self.resource_proof_echoes.load(Ordering::Relaxed),
            announce_rx: self.announce_rx.load(Ordering::Relaxed),
            announce_rx_rate_limited: self.announce_rx_rate_limited.load(Ordering::Relaxed),
            announce_tx_capped: self.announce_tx_capped.load(Ordering::Relaxed),
            announce_relayed: self.announce_relayed.load(Ordering::Relaxed),
            announce_relay_fanout: self.announce_relay_fanout.load(Ordering::Relaxed),
            path_evictions: self.path_evictions.load(Ordering::Relaxed),
            pq_bundle_pull_started: self.pq_bundle_pull_started.load(Ordering::Relaxed),
            pq_bundle_pull_requested: self.pq_bundle_pull_requested.load(Ordering::Relaxed),
            pq_bundle_request_rx: self.pq_bundle_request_rx.load(Ordering::Relaxed),
            pq_bundle_request_served: self.pq_bundle_request_served.load(Ordering::Relaxed),
            pq_bundle_pull_bound: self.pq_bundle_pull_bound.load(Ordering::Relaxed),
            pq_bundle_pull_timeout_handshake: self
                .pq_bundle_pull_timeout_handshake
                .load(Ordering::Relaxed),
            pq_bundle_pull_timeout_transfer: self
                .pq_bundle_pull_timeout_transfer
                .load(Ordering::Relaxed),
            pq_bundle_parts_discarded: self.pq_bundle_parts_discarded.load(Ordering::Relaxed),
            pq_bundle_parts_expected: self.pq_bundle_parts_expected.load(Ordering::Relaxed),
            link_proof_timeout: self.link_proof_timeout.load(Ordering::Relaxed),
            resource_rx_timeout_requests: self.resource_rx_timeout_requests.load(Ordering::Relaxed),
            resource_rx_window_requests: self.resource_rx_window_requests.load(Ordering::Relaxed),
            resource_rx_gave_up: self.resource_rx_gave_up.load(Ordering::Relaxed),
            resource_rx_premature_after_timeout: self
                .resource_rx_premature_after_timeout
                .load(Ordering::Relaxed),
            resource_rx_premature_after_progress: self
                .resource_rx_premature_after_progress
                .load(Ordering::Relaxed),
            resource_tx_rejected: self.resource_tx_rejected.load(Ordering::Relaxed),
            resource_rx_refused_oversize: self.resource_rx_refused_oversize.load(Ordering::Relaxed),
            resource_rx_refused_sessions: self.resource_rx_refused_sessions.load(Ordering::Relaxed),
            resource_rx_refused_bytes: self.resource_rx_refused_bytes.load(Ordering::Relaxed),
            resource_rx_accepted: self.resource_rx_accepted.load(Ordering::Relaxed),
            resource_rx_markup_bytes_max: self.resource_rx_markup_bytes_max.load(Ordering::Relaxed),
            resource_rx_declared_bytes_max: self
                .resource_rx_declared_bytes_max
                .load(Ordering::Relaxed),
            resource_rx_refused_global: self.resource_rx_refused_global.load(Ordering::Relaxed),
            resource_rx_refused_reserved: self.resource_rx_refused_reserved.load(Ordering::Relaxed),
            resource_rx_budget_drift: self.resource_rx_budget_drift.load(Ordering::Relaxed),
            resource_tx_started: self.resource_tx_started.load(Ordering::Relaxed),
            resource_tx_readvertised: self.resource_tx_readvertised.load(Ordering::Relaxed),
            offline_seal_no_prekey: self.offline_seal_no_prekey.load(Ordering::Relaxed),
            offline_seal_no_node: self.offline_seal_no_node.load(Ordering::Relaxed),
            offline_seal_node_unreachable: self
                .offline_seal_node_unreachable
                .load(Ordering::Relaxed),
            offline_seal_node_declines: self.offline_seal_node_declines.load(Ordering::Relaxed),
            offline_seal_recipient_unknown: self
                .offline_seal_recipient_unknown
                .load(Ordering::Relaxed),
            offline_seal_no_mailbox: self.offline_seal_no_mailbox.load(Ordering::Relaxed),
            offline_wait_surfaced: self.offline_wait_surfaced.load(Ordering::Relaxed),
            opportunistic_dropped_overflow: self
                .opportunistic_dropped_overflow
                .load(Ordering::Relaxed),
            opportunistic_dropped_queue_full: self
                .opportunistic_dropped_queue_full
                .load(Ordering::Relaxed),
            group_meta_refused_over_cap: self.group_meta_refused_over_cap.load(Ordering::Relaxed),
            group_decrypt_failed_past: self.group_decrypt_failed_past.load(Ordering::Relaxed),
            group_decrypt_failed_future: self.group_decrypt_failed_future.load(Ordering::Relaxed),
            group_decrypt_failed_epoch: self.group_decrypt_failed_epoch.load(Ordering::Relaxed),
            group_decrypt_failed_other: self.group_decrypt_failed_other.load(Ordering::Relaxed),
            ratchet_rx_failed: self.ratchet_rx_failed.load(Ordering::Relaxed),
            ratchet_rx_copies: self.ratchet_rx_copies.load(Ordering::Relaxed),
            link_tx_unicast: self.link_tx_unicast.load(Ordering::Relaxed),
            link_tx_unrouted: self.link_tx_unrouted.load(Ordering::Relaxed),
            link_tx_route_lost: self.link_tx_route_lost.load(Ordering::Relaxed),
            client_link_reused: self.client_link_reused.load(Ordering::Relaxed),
            lxmf_duplicate_received: self.lxmf_duplicate_received.load(Ordering::Relaxed),
            group_mls_encrypted: self.group_mls_encrypted.load(Ordering::Relaxed),
            group_msg_unknown_group: self.group_msg_unknown_group.load(Ordering::Relaxed),
            group_fanout_no_path: self.group_fanout_no_path.load(Ordering::Relaxed),
            group_parked_on_node: self.group_parked_on_node.load(Ordering::Relaxed),
            group_park_lost: self.group_park_lost.load(Ordering::Relaxed),
            group_frag_refused_full: self.group_frag_refused_full.load(Ordering::Relaxed),
            group_dedup_mem_evicted_young: self
                .group_dedup_mem_evicted_young
                .load(Ordering::Relaxed),
            group_catchup_wrong_dest: self.group_catchup_wrong_dest.load(Ordering::Relaxed),
            group_catchup_stale: self.group_catchup_stale.load(Ordering::Relaxed),
            group_catchup_past_dedup: self.group_catchup_past_dedup.load(Ordering::Relaxed),
            group_catchup_unheld: self.group_catchup_unheld.load(Ordering::Relaxed),
            group_catchup_held_evicted_stranger: self
                .group_catchup_held_evicted_stranger
                .load(Ordering::Relaxed),
            group_catchup_held_evicted_share: self
                .group_catchup_held_evicted_share
                .load(Ordering::Relaxed),
            group_catchup_held_evicted_age: self
                .group_catchup_held_evicted_age
                .load(Ordering::Relaxed),
            group_catchup_held_expired_ttl: self
                .group_catchup_held_expired_ttl
                .load(Ordering::Relaxed),
            group_catchup_held_expired_left: self
                .group_catchup_held_expired_left
                .load(Ordering::Relaxed),
            pair_bind_rejected: self.pair_bind_rejected.load(Ordering::Relaxed),
            pair_refused_too_old: self.pair_refused_too_old.load(Ordering::Relaxed),
            pair_refused_in_future: self.pair_refused_in_future.load(Ordering::Relaxed),
            pair_refused_blocked: self.pair_refused_blocked.load(Ordering::Relaxed),
            pair_id_collision: self.pair_id_collision.load(Ordering::Relaxed),
            pair_refused_older: self.pair_refused_older.load(Ordering::Relaxed),
            inbound_pair_refused_full: self.inbound_pair_refused_full.load(Ordering::Relaxed),
            inbound_pair_evicted_stranger: self
                .inbound_pair_evicted_stranger
                .load(Ordering::Relaxed),
            inbound_pair_evicted_co_member: self
                .inbound_pair_evicted_co_member
                .load(Ordering::Relaxed),
            inbound_pair_evicted_contact: self.inbound_pair_evicted_contact.load(Ordering::Relaxed),
            pair_refused_legacy_epoch: self.pair_refused_legacy_epoch.load(Ordering::Relaxed),
            pair_refused_unverified: self.pair_refused_unverified.load(Ordering::Relaxed),
            pair_held: self.pair_held.load(Ordering::Relaxed),
            pair_ack_sent_link: self.pair_ack_sent_link.load(Ordering::Relaxed),
            pair_ack_sent_single: self.pair_ack_sent_single.load(Ordering::Relaxed),
            pair_ack_throttled: self.pair_ack_throttled.load(Ordering::Relaxed),
            pair_alive_sent: self.pair_alive_sent.load(Ordering::Relaxed),
            pair_alive_throttled: self.pair_alive_throttled.load(Ordering::Relaxed),
            pair_reack_sent_link: self.pair_reack_sent_link.load(Ordering::Relaxed),
            pair_carry_link_raised: self.pair_carry_link_raised.load(Ordering::Relaxed),
            pair_carry_sent_direct: self.pair_carry_sent_direct.load(Ordering::Relaxed),
            pair_carry_sent_node: self.pair_carry_sent_node.load(Ordering::Relaxed),
            pair_carry_lost: self.pair_carry_lost.load(Ordering::Relaxed),
            pair_carry_waiting: self.pair_carry_waiting.load(Ordering::Relaxed),
            pair_carry_held_silent: self.pair_carry_held_silent.load(Ordering::Relaxed),
            bundle_cached_asked: self.bundle_cached_asked.load(Ordering::Relaxed),
            bundle_cached_bound: self.bundle_cached_bound.load(Ordering::Relaxed),
            bundle_part_b_future: self.bundle_part_b_future.load(Ordering::Relaxed),
            bundle_part_b_rollback: self.bundle_part_b_rollback.load(Ordering::Relaxed),
            bundle_cache_refused_full: self.bundle_cache_refused_full.load(Ordering::Relaxed),
            bundle_busy_sent: self.bundle_busy_sent.load(Ordering::Relaxed),
            bundle_busy_heard: self.bundle_busy_heard.load(Ordering::Relaxed),
            bundle_member_asked: self.bundle_member_asked.load(Ordering::Relaxed),
            bundle_own_pushed: self.bundle_own_pushed.load(Ordering::Relaxed),
            roster_invite_repeat: self.roster_invite_repeat.load(Ordering::Relaxed),
            roster_invite_refused: self.roster_invite_refused.load(Ordering::Relaxed),
            needs_bundle_queued: self.needs_bundle_queued.load(Ordering::Relaxed),
            needs_bundle_released: self.needs_bundle_released.load(Ordering::Relaxed),
            needs_bundle_dropped_ttl: self.needs_bundle_dropped_ttl.load(Ordering::Relaxed),
            needs_bundle_dropped_cap: self.needs_bundle_dropped_cap.load(Ordering::Relaxed),
            needs_bundle_dropped_group: self.needs_bundle_dropped_group.load(Ordering::Relaxed),
            needs_bundle_dropped_member: self.needs_bundle_dropped_member.load(Ordering::Relaxed),
            group_catchup_too_large: self.group_catchup_too_large.load(Ordering::Relaxed),
            pair_unproven_evicted: self.pair_unproven_evicted.load(Ordering::Relaxed),
            pair_unproven_evicted_bytes: self.pair_unproven_evicted_bytes.load(Ordering::Relaxed),
            pair_unproven_overflow: self.pair_unproven_overflow.load(Ordering::Relaxed),
            pair_unproven_bytes: self.pair_unproven_bytes.load(Ordering::Relaxed),
            own_prekey_epoch: self.own_prekey_epoch.load(Ordering::Relaxed),
            pair_dead: self.pair_dead.load(Ordering::Relaxed),
            pair_resent: self.pair_resent.load(Ordering::Relaxed),
            pair_spk_stale: self.pair_spk_stale.load(Ordering::Relaxed),
            pair_resend_dropped_group: self.pair_resend_dropped_group.load(Ordering::Relaxed),
            pair_resend_dropped_member: self.pair_resend_dropped_member.load(Ordering::Relaxed),
            group_nack_named: self.group_nack_named.load(Ordering::Relaxed),
            group_nack_unnamed: self.group_nack_unnamed.load(Ordering::Relaxed),
            group_nack_resent: self.group_nack_resent.load(Ordering::Relaxed),
            group_nack_refused: self.group_nack_refused.load(Ordering::Relaxed),
            pair_ack_confirmed: self.pair_ack_confirmed.load(Ordering::Relaxed),
            pair_ack_unmatched: self.pair_ack_unmatched.load(Ordering::Relaxed),
            pair_alive_taken: self.pair_alive_taken.load(Ordering::Relaxed),
            pair_envelope_opened: self.pair_envelope_opened.load(Ordering::Relaxed),
            pair_envelope_unknown_pair: self.pair_envelope_unknown_pair.load(Ordering::Relaxed),
            pair_envelope_source_mismatch: self
                .pair_envelope_source_mismatch
                .load(Ordering::Relaxed),
            opportunistic_dropped_no_path: self
                .opportunistic_dropped_no_path
                .load(Ordering::Relaxed),
            opportunistic_dropped_expired: self
                .opportunistic_dropped_expired
                .load(Ordering::Relaxed),
            opportunistic_released: self.opportunistic_released.load(Ordering::Relaxed),
            welcome_relay_forwarded: self.welcome_relay_forwarded.load(Ordering::Relaxed),
            opportunistic_release_deferred: self
                .opportunistic_release_deferred
                .load(Ordering::Relaxed),
            opportunistic_restore_refused: self
                .opportunistic_restore_refused
                .load(Ordering::Relaxed),
            held_inbound_restore_refused: self.held_inbound_restore_refused.load(Ordering::Relaxed),
            held_inbound_refused_depth: self.held_inbound_refused_depth.load(Ordering::Relaxed),
            held_inbound_refused_senders: self.held_inbound_refused_senders.load(Ordering::Relaxed),
            held_inbound_refused_size: self.held_inbound_refused_size.load(Ordering::Relaxed),
            held_inbound_refused_forged: self.held_inbound_refused_forged.load(Ordering::Relaxed),
            held_inbound_expired: self.held_inbound_expired.load(Ordering::Relaxed),
            transport_dropped_frames: self.transport_dropped_frames.load(Ordering::Relaxed),
            pending_secure_send_evicted: self.pending_secure_send_evicted.load(Ordering::Relaxed),
            responder_links_evicted: self.responder_links_evicted.load(Ordering::Relaxed),
            prop_delivery_links_inflight_max: self
                .prop_delivery_links_inflight_max
                .load(Ordering::Relaxed),
            prop_delivery_inflight_max: self.prop_delivery_inflight_max.load(Ordering::Relaxed),
            prop_delivery_deferred_max: self.prop_delivery_deferred_max.load(Ordering::Relaxed),
            prop_delivery_pass_eligible_max: self
                .prop_delivery_pass_eligible_max
                .load(Ordering::Relaxed),
            prop_ingest_stored: self.prop_ingest_stored.load(Ordering::Relaxed),
            prop_ingest_duplicate: self.prop_ingest_duplicate.load(Ordering::Relaxed),
            prop_ingest_refused_stamp: self.prop_ingest_refused_stamp.load(Ordering::Relaxed),
            prop_ingest_refused_admission: self
                .prop_ingest_refused_admission
                .load(Ordering::Relaxed),
            ratchet_hs_exhausted: self.ratchet_hs_exhausted.load(Ordering::Relaxed),
            ratchet_stale_sender: self.ratchet_stale_sender.load(Ordering::Relaxed),
            prop_peer_sync_started: self.prop_peer_sync_started.load(Ordering::Relaxed),
            prop_sync_unnamed: self.prop_sync_unnamed.load(Ordering::Relaxed),
            prop_peer_no_path: self.prop_peer_no_path.load(Ordering::Relaxed),
            prop_peer_link_failed: self.prop_peer_link_failed.load(Ordering::Relaxed),
            prop_peer_bodies_sent: self.prop_peer_bodies_sent.load(Ordering::Relaxed),
            prop_peer_bodies_accepted: self.prop_peer_bodies_accepted.load(Ordering::Relaxed),
            prop_peer_bodies_refused: self.prop_peer_bodies_refused.load(Ordering::Relaxed),
            prop_peer_throttled: self.prop_peer_throttled.load(Ordering::Relaxed),
            prop_peer_offers_sent: self.prop_peer_offers_sent.load(Ordering::Relaxed),
            prop_peer_offer_ids: self.prop_peer_offer_ids.load(Ordering::Relaxed),
            prop_peer_offer_wanted: self.prop_peer_offer_wanted.load(Ordering::Relaxed),
            prop_peer_offer_empty: self.prop_peer_offer_empty.load(Ordering::Relaxed),
            prop_peer_offer_refused: self.prop_peer_offer_refused.load(Ordering::Relaxed),
            prop_peer_offer_timeout: self.prop_peer_offer_timeout.load(Ordering::Relaxed),
            prop_peer_offers_served: self.prop_peer_offers_served.load(Ordering::Relaxed),
            prop_peer_offers_denied: self.prop_peer_offers_denied.load(Ordering::Relaxed),
            delivery_redrive_backoff: self.delivery_redrive_backoff.load(Ordering::Relaxed),
            delivery_redrive_ack_window: self.delivery_redrive_ack_window.load(Ordering::Relaxed),
            data_dropped_not_our_dest: self.data_dropped_not_our_dest.load(Ordering::Relaxed),
            link_data_dropped_no_session: self.link_data_dropped_no_session.load(Ordering::Relaxed),
            data_refused_unknown_context: self.data_refused_unknown_context.load(Ordering::Relaxed),
            link_data_unknown_context: self.link_data_unknown_context.load(Ordering::Relaxed),
            preauth_fragment_dropped_guard: self
                .preauth_fragment_dropped_guard
                .load(Ordering::Relaxed),
            link_proof_verify_rejected: self.link_proof_verify_rejected.load(Ordering::Relaxed),
            pq_respond_budget_exhausted: self.pq_respond_budget_exhausted.load(Ordering::Relaxed),
            relay_hop_limit_announce: self.relay_hop_limit_announce.load(Ordering::Relaxed),
            relay_hop_limit_data: self.relay_hop_limit_data.load(Ordering::Relaxed),
            relay_hop_limit_path_request: self.relay_hop_limit_path_request.load(Ordering::Relaxed),
            relay_hop_limit_link_request: self.relay_hop_limit_link_request.load(Ordering::Relaxed),
            relay_hop_limit_link_proof: self.relay_hop_limit_link_proof.load(Ordering::Relaxed),
            relay_hop_limit_proof: self.relay_hop_limit_proof.load(Ordering::Relaxed),
            relay_duplicate_announce: self.relay_duplicate_announce.load(Ordering::Relaxed),
            relay_duplicate_data: self.relay_duplicate_data.load(Ordering::Relaxed),
            relay_duplicate_path_request: self.relay_duplicate_path_request.load(Ordering::Relaxed),
            relay_duplicate_link_request: self.relay_duplicate_link_request.load(Ordering::Relaxed),
            link_pq_upgrade_started: self.link_pq_upgrade_started.load(Ordering::Relaxed),
            link_pq_upgrade_ok: self.link_pq_upgrade_ok.load(Ordering::Relaxed),
            link_pq_announce_not_admitted: self
                .link_pq_announce_not_admitted
                .load(Ordering::Relaxed),
            link_pq_announce_resent: self.link_pq_announce_resent.load(Ordering::Relaxed),
            link_pq_failed_announce_unacked: self
                .link_pq_failed_announce_unacked
                .load(Ordering::Relaxed),
            link_pq_failed_ack_mismatch: self.link_pq_failed_ack_mismatch.load(Ordering::Relaxed),
            link_pq_failed_timeout: self.link_pq_failed_timeout.load(Ordering::Relaxed),
            link_pq_failed_resource_rx: self.link_pq_failed_resource_rx.load(Ordering::Relaxed),
            link_pq_failed_resource_tx: self.link_pq_failed_resource_tx.load(Ordering::Relaxed),
            link_pq_failed_codec: self.link_pq_failed_codec.load(Ordering::Relaxed),
            link_pq_failed_no_common_version: self
                .link_pq_failed_no_common_version
                .load(Ordering::Relaxed),
            link_pq_failed_claim_mismatch: self
                .link_pq_failed_claim_mismatch
                .load(Ordering::Relaxed),
            link_pq_failed_bad_responder_sig: self
                .link_pq_failed_bad_responder_sig
                .load(Ordering::Relaxed),
            link_pq_failed_responder_addr_mismatch: self
                .link_pq_failed_responder_addr_mismatch
                .load(Ordering::Relaxed),
            link_pq_failed_bad_initiator_sig: self
                .link_pq_failed_bad_initiator_sig
                .load(Ordering::Relaxed),
            link_pq_failed_aead: self.link_pq_failed_aead.load(Ordering::Relaxed),
            link_pq_failed_degenerate_x25519: self
                .link_pq_failed_degenerate_x25519
                .load(Ordering::Relaxed),
            link_pq_failed_budget_anon: self.link_pq_failed_budget_anon.load(Ordering::Relaxed),
            link_pq_failed_budget_peer: self.link_pq_failed_budget_peer.load(Ordering::Relaxed),
            link_pq_failed_budget_known: self.link_pq_failed_budget_known.load(Ordering::Relaxed),
            link_pq_failed_budget_anon_global: self
                .link_pq_failed_budget_anon_global
                .load(Ordering::Relaxed),
            link_pq_failed_budget_known_global: self
                .link_pq_failed_budget_known_global
                .load(Ordering::Relaxed),
            link_pq_failed_link_closed: self.link_pq_failed_link_closed.load(Ordering::Relaxed),
            link_pq_responder_key_inline: self.link_pq_responder_key_inline.load(Ordering::Relaxed),
            link_pq_peer_unknown: self.link_pq_peer_unknown.load(Ordering::Relaxed),
            link_pq_claim_unverifiable: self.link_pq_claim_unverifiable.load(Ordering::Relaxed),
            link_pq_ticket_unknown: self.link_pq_ticket_unknown.load(Ordering::Relaxed),
            link_pq_ticket_known: self.link_pq_ticket_known.load(Ordering::Relaxed),
            link_pq_claim_bad: self.link_pq_claim_bad.load(Ordering::Relaxed),
            link_pq_quarantine_drops: self.link_pq_quarantine_drops.load(Ordering::Relaxed),
            link_pq_unopened_after_switch: self
                .link_pq_unopened_after_switch
                .load(Ordering::Relaxed),
            link_pq_classic_ratchet_drop: self.link_pq_classic_ratchet_drop.load(Ordering::Relaxed),
            link_pq_classic_lxmf_drop: self.link_pq_classic_lxmf_drop.load(Ordering::Relaxed),
            link_pq_restore_peer_mismatch: self
                .link_pq_restore_peer_mismatch
                .load(Ordering::Relaxed),
            link_pq_pair_peer_mismatch: self.link_pq_pair_peer_mismatch.load(Ordering::Relaxed),
            link_identify_peer_core_classic: self
                .link_identify_peer_core_classic
                .load(Ordering::Relaxed),
            link_pq_stale_duplicate: self.link_pq_stale_duplicate.load(Ordering::Relaxed),
            link_pq_m1_len_conflict: self.link_pq_m1_len_conflict.load(Ordering::Relaxed),
            pq_link_responder_disabled: self.pq_link_responder_disabled.load(Ordering::Relaxed),
            ble_inbound_dropped: self.ble_inbound_dropped.load(Ordering::Relaxed),
            tx_by_ctx: self.tx_by_ctx.load(Ordering::Relaxed),
        }
    }
}

/// Plain snapshot of [`Metrics`] for passing across the FFI boundary.
///
/// `Serialize` — for the `min-sim` artifacts (`summary.json`); it does not
/// affect the FFI path.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct MetricsSnapshot {
    /// Incoming LXMF messages delivered to the application.
    pub rx: u64,
    /// Outgoing messages put on the wire, one per send.
    pub tx: u64,
    /// UI events lost to an overflow of the bounded events lane.
    pub dropped: u64,
    /// Incoming messages deferred to the sealed spool while the DEK was locked.
    pub spooled: u64,
    /// Resource packets re-sent by the watchdog tick on a part timeout.
    pub resource_retransmits: u64,
    /// `PKT-F1` (see the same-named fields of [`Metrics`]).
    pub resource_proof_knocks: u64,
    /// Repeated Resource proofs sent by the receiver from its finished-transfer trace.
    pub resource_proof_echoes: u64,
    /// P0 capacity (see the same-named fields of [`Metrics`]).
    pub announce_rx: u64,
    /// Foreign announces dropped by the per-source limiter before verification.
    pub announce_rx_rate_limited: u64,
    /// Own announces held back by the announce lane cap.
    pub announce_tx_capped: u64,
    /// Announces relayed further by flooding.
    pub announce_relayed: u64,
    /// Total recipients of relayed announces, i.e. the flood cost in transmissions.
    pub announce_relay_fanout: u64,
    /// Path table entries evicted by the `MAX_KNOWN_DESTINATIONS` cap.
    pub path_evictions: u64,
    /// `SIM-FIND-13-S3` outcomes of the bundle pull (see the same-named fields of [`Metrics`]).
    pub pq_bundle_pull_started: u64,
    /// Bundle pulls whose Link came up and whose request went out.
    pub pq_bundle_pull_requested: u64,
    /// Foreign bundle requests that reached this node, before any check.
    pub pq_bundle_request_rx: u64,
    /// Foreign bundle requests this node answered with a Resource.
    pub pq_bundle_request_served: u64,
    /// Bundle pulls that reached the verified key binding.
    pub pq_bundle_pull_bound: u64,
    /// Bundle pulls that expired before their Link came up.
    pub pq_bundle_pull_timeout_handshake: u64,
    /// Bundle pulls that expired during the bundle transfer.
    pub pq_bundle_pull_timeout_transfer: u64,
    /// Parts collected by expired bundle transfers and discarded with them.
    pub pq_bundle_parts_discarded: u64,
    /// Parts the same expired transfers needed in total; the denominator of [`Self::pq_bundle_parts_discarded`].
    pub pq_bundle_parts_expected: u64,
    /// `PKT-F16` (see the same-named field of [`Metrics`]).
    pub link_proof_timeout: u64,
    /// `PKT-F20` breakdown of Resource-REQs and restarts (see the same-named fields
    /// [`Metrics`]).
    pub resource_rx_timeout_requests: u64,
    /// Resource part requests sent while a receive was progressing (window closed or a hashmap continuation).
    pub resource_rx_window_requests: u64,
    /// Incoming Resources abandoned after `MAX_RETRIES`, with a cancel sent to the sender.
    pub resource_rx_gave_up: u64,
    /// Parts asked again on the part timeout that then arrived twice.
    pub resource_rx_premature_after_timeout: u64,
    /// Parts asked again after progress that then arrived twice.
    pub resource_rx_premature_after_progress: u64,
    /// Outgoing Resources cancelled by the receiver.
    pub resource_tx_rejected: u64,
    /// Incoming Resources refused because the declared size exceeds what an honest sender can produce.
    pub resource_rx_refused_oversize: u64,
    /// Incoming Resources refused because the Link already has `MAX_INCOMING_RESOURCES` live receivers.
    pub resource_rx_refused_sessions: u64,
    /// Incoming Resources refused because the Link's `MAX_INCOMING_BYTES` budget of declared bytes is spent.
    pub resource_rx_refused_bytes: u64,
    /// `LINK-BUDGET-PRODUCT` (see the same-named fields of [`Metrics`]).
    pub resource_rx_accepted: u64,
    /// Peak markup bytes held by incoming Resource transfers across all Links (a gauge).
    pub resource_rx_markup_bytes_max: u64,
    /// Peak declared body bytes of incoming Resource transfers across all Links (a gauge).
    pub resource_rx_declared_bytes_max: u64,
    /// Incoming Resources refused by the node-wide receive budget.
    pub resource_rx_refused_global: u64,
    /// Incoming Resource advertisements refused for a reserved flag bit (see the same-named field of [`Metrics`]).
    pub resource_rx_refused_reserved: u64,
    /// Last observed count of divergences between the global receive budget's level and its map; zero means the level is honest.
    pub resource_rx_budget_drift: u64,
    /// Outgoing Resources started under a send-queue row; with [`Self::resource_tx_readvertised`] it sums to the advertisements sent.
    pub resource_tx_started: u64,
    /// Advertisements of an outgoing Resource repeated because the transfer had not started.
    pub resource_tx_readvertised: u64,
    /// `BUNDLE-B-LAZY-PULL` (see the same-named field of [`Metrics`]).
    pub offline_seal_no_prekey: u64,
    /// `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY` (see the same-named fields
    /// of [`Metrics`]). Invariant: the six sum to the number of the shoulder's refusals, and on
    /// one refusal exactly one is non-zero — the reason counted is the FIRST
    /// blocking one.
    pub offline_seal_no_node: u64,
    /// See [`Self::offline_seal_no_node`].
    pub offline_seal_node_unreachable: u64,
    /// See [`Self::offline_seal_no_node`].
    pub offline_seal_node_declines: u64,
    /// See [`Self::offline_seal_no_node`].
    pub offline_seal_recipient_unknown: u64,
    /// TASK-617 (see the same-named field of [`Metrics`]).
    pub offline_seal_no_mailbox: u64,
    /// Times a message was reported outward as waiting for its addressee.
    pub offline_wait_surfaced: u64,
    /// `QUEUE-1` (see the same-named field of [`Metrics`]).
    pub opportunistic_dropped_overflow: u64,
    /// `QUEUE-1` (see the field of the same name in [`Metrics`]).
    /// Invariant: `queue_full == overflow`.
    pub opportunistic_dropped_queue_full: u64,
    /// `GROUP-SIZE-CEILING-IS-SILENT` (see the same-named field of [`Metrics`]).
    pub group_meta_refused_over_cap: u64,
    /// TASK-170 §5 (see the fields of the same name in [`Metrics`]).
    pub group_decrypt_failed_past: u64,
    /// Group messages refused because their generation is past the forward window.
    pub group_decrypt_failed_future: u64,
    /// Group messages refused because they belong to another epoch.
    pub group_decrypt_failed_epoch: u64,
    /// Group messages refused for any other decryption reason.
    pub group_decrypt_failed_other: u64,
    /// 1:1 ratchet frames on a Link that failed to open or decrypt.
    pub ratchet_rx_failed: u64,
    /// Copies of a 1:1 ratchet frame already decrypted, dropped before MLS.
    pub ratchet_rx_copies: u64,
    /// Link frames sent to the Link's peer alone.
    pub link_tx_unicast: u64,
    /// Link frames sent to every neighbour for want of a bound peer.
    pub link_tx_unrouted: u64,
    /// Link frames whose bound peer was refused, sent to every neighbour instead.
    pub link_tx_route_lost: u64,
    /// Client legs that rode an upgraded Link already raised to the same destination.
    pub client_link_reused: u64,
    /// 1-1 bodies received again after their first copy was stored.
    pub lxmf_duplicate_received: u64,
    /// MLS generations spent on group messages, one per encryption by a group session.
    pub group_mls_encrypted: u64,
    /// Live group messages dropped because this node does not hold the group yet.
    pub group_msg_unknown_group: u64,
    /// Member copies of group messages dropped at the sender for lack of a path to the member.
    pub group_fanout_no_path: u64,
    /// Copies of group messages handed to a storage node for a member that showed no life.
    pub group_parked_on_node: u64,
    /// Copies meant for parking that could not be sealed or that no storage node took.
    pub group_park_lost: u64,
    /// New group meta cuts refused because every reassembly buffer is taken.
    pub group_frag_refused_full: u64,
    /// Entries evicted from the in-memory group dedup set while younger than the catch-up age limit.
    pub group_dedup_mem_evicted_young: u64,
    /// Catch-ups dropped because they were signed for another destination.
    pub group_catchup_wrong_dest: u64,
    /// Catch-up messages dropped as older than `GROUP_CATCHUP_MAX_AGE_MS`.
    pub group_catchup_stale: u64,
    /// Catch-up messages kept by a node and taken although older than `GROUP_CATCHUP_MAX_AGE_MS`, so they may show twice.
    pub group_catchup_past_dedup: u64,
    /// Catch-ups dropped because this node does not hold the group yet.
    pub group_catchup_unheld: u64,
    /// Held catch-ups of a stranger evicted by a bound.
    pub group_catchup_held_evicted_stranger: u64,
    /// Held catch-ups evicted because their sender held the largest share.
    pub group_catchup_held_evicted_share: u64,
    /// Held catch-ups evicted by a newer one from the same sender.
    pub group_catchup_held_evicted_age: u64,
    /// Held catch-ups expired because the sender did not become a leaf within `GROUP_CATCHUP_HOLD_TTL_MS`.
    pub group_catchup_held_expired_ttl: u64,
    /// Held catch-ups dropped because this node left the group.
    pub group_catchup_held_expired_left: u64,
    /// Pair transfers whose binding signature failed; the message is still processed.
    pub pair_bind_rejected: u64,
    /// Pair transfers refused as established before the acceptance window.
    pub pair_refused_too_old: u64,
    /// Pair transfers refused as established beyond the allowed clock skew.
    pub pair_refused_in_future: u64,
    /// Pair transfers refused because the sender is blocked.
    pub pair_refused_blocked: u64,
    /// Pair transfers whose id is already held under another seed; not acked.
    pub pair_id_collision: u64,
    /// Pair transfers refused as older than the sender's held pairs.
    pub pair_refused_older: u64,
    /// Pair transfers refused because the sender's trust level has no room left.
    pub inbound_pair_refused_full: u64,
    /// Held pairs of a stranger evicted by a new one.
    pub inbound_pair_evicted_stranger: u64,
    /// Held pairs of a co-member evicted by a new one.
    pub inbound_pair_evicted_co_member: u64,
    /// Held pairs of a contact evicted by a new one.
    pub inbound_pair_evicted_contact: u64,
    /// Pair bodies refused because they opened under the legacy epoch-0 key.
    pub pair_refused_legacy_epoch: u64,
    /// Pair transfers refused because their message is unverified or waits for the sender's bundle.
    pub pair_refused_unverified: u64,
    /// Pairs held together with a message that waits for the sender's bundle.
    pub pair_held: u64,
    /// Pair acks sent over the Link the transfer came by.
    pub pair_ack_sent_link: u64,
    /// Pair acks sent as a single Data packet to the sender's LXMF address.
    pub pair_ack_sent_single: u64,
    /// Pair re-acks withheld because the peer was acked less than `PAIR_REACK_MIN_MS` ago.
    pub pair_ack_throttled: u64,
    /// Receipts sent that an SPK is alive, for a pair opened but not taken.
    pub pair_alive_sent: u64,
    /// Alive receipts withheld because the sender got one less than `PAIR_REACK_MIN_MS` ago.
    pub pair_alive_throttled: u64,
    /// Acks of a sender's live pairs repeated over a Link it raised.
    pub pair_reack_sent_link: u64,
    /// Classic Links raised by the sender to carry a pair envelope.
    pub pair_carry_link_raised: u64,
    /// Pair envelopes sent on a Link raised to carry them.
    pub pair_carry_sent_direct: u64,
    /// Pair envelopes sent via the storage node after the direct Link got no proof.
    pub pair_carry_sent_node: u64,
    /// Pair envelopes lost on a leg (cap, no proof and no node, or a bad proof).
    pub pair_carry_lost: u64,
    /// Pair envelopes waiting for a slot to raise their Link.
    pub pair_carry_waiting: u64,
    /// Held Links barred from carrying: an owed envelope on one got no proof.
    pub pair_carry_held_silent: u64,
    /// Times the sender asked its storage node about a waiting peer's bundle.
    pub bundle_cached_asked: u64,
    /// Cached bundle answers that bound.
    pub bundle_cached_bound: u64,
    /// Bundle part B refused as beyond the future ceiling, from any source.
    pub bundle_part_b_future: u64,
    /// Bundle part B refused as older than the held one, from any source.
    pub bundle_part_b_rollback: u64,
    /// Client bundle pushes refused by a storage node whose table is full of recent clients.
    pub bundle_cache_refused_full: u64,
    /// Bundle requests answered busy (`0xCA`) because the requester is past its share.
    pub bundle_busy_sent: u64,
    /// Busy answers (`0xCA`) received on this node's bundle pull or question.
    pub bundle_busy_heard: u64,
    /// Times a member of a shared group was asked about a waiting peer's bundle.
    pub bundle_member_asked: u64,
    /// Pushes of this node's own bundle onto its storage node.
    pub bundle_own_pushed: u64,
    /// Roster invites pushed again while their question is still open.
    pub roster_invite_repeat: u64,
    /// Roster invites refused because their owners are at their limit of open questions.
    pub roster_invite_refused: u64,
    /// Sends put to wait for the peer's bundle.
    pub needs_bundle_queued: u64,
    /// Waiting sends released once the peer's bundle was sealed.
    pub needs_bundle_released: u64,
    /// Waiting sends dropped past their term.
    pub needs_bundle_dropped_ttl: u64,
    /// Sends refused by the per-peer or byte ceiling of the waiting queue.
    pub needs_bundle_dropped_cap: u64,
    /// Waiting group messages dropped because the group was gone at release.
    pub needs_bundle_dropped_group: u64,
    /// Waiting group messages dropped because the peer is no longer a member.
    pub needs_bundle_dropped_member: u64,
    /// Catch-ups the builder refused as too large.
    pub group_catchup_too_large: u64,
    /// Unproven messages evicted by their peer's cap.
    pub pair_unproven_evicted: u64,
    /// Unproven messages evicted by the byte ceiling.
    pub pair_unproven_evicted_bytes: u64,
    /// Messages not recorded as unproven because the registry is full of peers.
    pub pair_unproven_overflow: u64,
    /// Unique resend bytes the unproven registry holds now (a gauge).
    pub pair_unproven_bytes: u64,
    /// Epoch of this node's own prekey slot that part B carries now (a gauge).
    pub own_prekey_epoch: u64,
    /// Pairs found dead (unproven past the wait while the peer showed life) and dropped.
    pub pair_dead: u64,
    /// Messages sent again after their pair died.
    pub pair_resent: u64,
    /// SPKs found stale, so part B is pulled from the peer.
    pub pair_spk_stale: u64,
    /// Group messages not resent because their group is gone.
    pub pair_resend_dropped_group: u64,
    /// Group messages not resent because the peer is no longer a member.
    pub pair_resend_dropped_member: u64,
    /// Undecryptable group messages named back to their carriers in a sent NACK.
    pub group_nack_named: u64,
    /// Undecryptable group messages left unnamed (NACK queue full, no path, or send dropped).
    pub group_nack_unnamed: u64,
    /// Group messages resent as a catch-up in answer to a NACK.
    pub group_nack_resent: u64,
    /// NACK-named group messages not resent.
    pub group_nack_refused: u64,
    /// Acks that confirmed an outbound pair.
    pub pair_ack_confirmed: u64,
    /// Acks naming no outbound pair or carrying a wrong tag.
    pub pair_ack_unmatched: u64,
    /// Alive receipts that cleared transfers from their SPK's misses.
    pub pair_alive_taken: u64,
    /// One-packet envelopes opened under a live inbound pair.
    pub pair_envelope_opened: u64,
    /// Packets neither classic nor under a live pair.
    pub pair_envelope_unknown_pair: u64,
    /// Envelopes whose LXMF source is not their pair's sender.
    pub pair_envelope_source_mismatch: u64,
    /// `QUEUE-1` (see the same-named field of [`Metrics`]).
    pub opportunistic_dropped_no_path: u64,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS` (see the same-named fields of [`Metrics`]).
    pub opportunistic_dropped_expired: u64,
    /// Held sends actually released after their peer was bound.
    pub opportunistic_released: u64,
    /// TASK-234 (see the field of the same name on [`Metrics`]).
    pub welcome_relay_forwarded: u64,
    /// Held sends not released at binding because the bound identity did not assemble.
    pub opportunistic_release_deferred: u64,
    /// Held outgoing sends refused by the ceiling when restored at startup.
    pub opportunistic_restore_refused: u64,
    /// Held incoming messages refused by the ceiling when restored at startup.
    pub held_inbound_restore_refused: u64,
    /// Incoming messages not held because the sender's queue is full (`MAX_HELD_PER_SENDER`).
    pub held_inbound_refused_depth: u64,
    /// Incoming messages not held because `MAX_HELD_SENDERS` other senders are already held.
    pub held_inbound_refused_senders: u64,
    /// Incoming messages not held by size: over `MAX_HELD_WIRE` or past the `MAX_HELD_BYTES` budget.
    pub held_inbound_refused_size: u64,
    /// Incoming messages not held because their signature does not match the declared sender's card key.
    pub held_inbound_refused_forged: u64,
    /// Held incoming messages dropped on `HELD_INBOUND_TTL` expiry, counted per message.
    pub held_inbound_expired: u64,
    /// `QUEUE-2` (see the same-named field of [`Metrics`]).
    pub transport_dropped_frames: u64,
    /// `QUEUE-3` (see the same-named field of [`Metrics`]).
    pub pending_secure_send_evicted: u64,
    /// `LINK-COUNT-UNCAPPED` (see the same-named field of [`Metrics`]).
    pub responder_links_evicted: u64,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED` (see the same-named field of [`Metrics`]).
    pub prop_delivery_links_inflight_max: u64,
    /// `PROP-DELIVERY-FANOUT-UNCAPPED` (see the same-named fields of [`Metrics`]).
    pub prop_delivery_inflight_max: u64,
    /// See [`Self::prop_delivery_inflight_max`].
    pub prop_delivery_deferred_max: u64,
    /// `PROP-FANOUT-CAP-FLAKE` (see the same-named field of [`Metrics`]).
    pub prop_delivery_pass_eligible_max: u64,
    /// `PROP-PEER-SYNC-INSTRUMENT` — outcomes of envelope intake on the node (see
    /// the same-named fields of [`Metrics`]; the breakdown is not exhaustive).
    pub prop_ingest_stored: u64,
    /// See [`Self::prop_ingest_stored`].
    pub prop_ingest_duplicate: u64,
    /// See [`Self::prop_ingest_stored`].
    pub prop_ingest_refused_stamp: u64,
    /// See [`Self::prop_ingest_stored`].
    pub prop_ingest_refused_admission: u64,
    /// `COLD-START-STALL-UNDER-LOSS` (see the same-named field of [`Metrics`]).
    pub ratchet_hs_exhausted: u64,
    /// 1-1 sessions dropped because the peer sealed under a spent generation.
    pub ratchet_stale_sender: u64,
    /// `PROP-PEER-SYNC-DRIVER` — rounds, sessions and bodies of the sync with peers (see
    /// the same-named fields of [`Metrics`]). Zero on any of them reads as
    /// "the mechanism did not exist" only where the arm asserts that the path
    /// was executed.
    pub prop_peer_sync_started: u64,
    /// See [`Metrics::prop_sync_unnamed`].
    pub prop_sync_unnamed: u64,
    /// See [`Self::prop_peer_sync_started`].
    pub prop_peer_no_path: u64,
    /// See [`Self::prop_peer_sync_started`].
    pub prop_peer_link_failed: u64,
    /// See [`Self::prop_peer_sync_started`].
    pub prop_peer_bodies_sent: u64,
    /// See [`Self::prop_peer_sync_started`].
    pub prop_peer_bodies_accepted: u64,
    /// See [`Self::prop_peer_sync_started`].
    pub prop_peer_bodies_refused: u64,
    /// See [`Self::prop_peer_sync_started`].
    pub prop_peer_throttled: u64,
    /// `PROP-OFFER-WIRE` — the offer phase: packets, ids, raised bits and rounds
    /// paid for in vain (see the same-named fields of [`Metrics`]). These are the numbers
    /// by which the cost of the phase itself is closed.
    pub prop_peer_offers_sent: u64,
    /// See [`Self::prop_peer_offers_sent`].
    pub prop_peer_offer_ids: u64,
    /// See [`Self::prop_peer_offers_sent`].
    pub prop_peer_offer_wanted: u64,
    /// See [`Self::prop_peer_offers_sent`].
    pub prop_peer_offer_empty: u64,
    /// See [`Self::prop_peer_offers_sent`].
    pub prop_peer_offer_refused: u64,
    /// See [`Self::prop_peer_offers_sent`].
    pub prop_peer_offer_timeout: u64,
    /// See [`Self::prop_peer_offers_sent`].
    pub prop_peer_offers_served: u64,
    /// `PROP-OFFER-WIRE`, risk R3: offers rejected by the gate (see the same-named
    /// field of [`Metrics`]).
    pub prop_peer_offers_denied: u64,
    /// `DELIVERY-REDRIVE-POLICY` (see the same-named fields of [`Metrics`]).
    pub delivery_redrive_backoff: u64,
    /// Rows taken off backoff by an announce while their ACK wait window is still open.
    pub delivery_redrive_ack_window: u64,
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED` — four silent gates
    /// (see the same-named fields of [`Metrics`]). Zero on any of them reads as
    /// "nothing passed through the gate" only where the arm ASSERTS that it
    /// executed the path; otherwise it means "not visible".
    pub data_dropped_not_our_dest: u64,
    /// See [`Self::data_dropped_not_our_dest`].
    pub link_data_dropped_no_session: u64,
    /// TASK-695 (see the same-named field of [`Metrics`]).
    pub data_refused_unknown_context: u64,
    /// TASK-695 (see the same-named field of [`Metrics`]).
    pub link_data_unknown_context: u64,
    /// See [`Self::data_dropped_not_our_dest`].
    pub preauth_fragment_dropped_guard: u64,
    /// `LP-FORGED-DROPS-PENDING-HANDSHAKE` (see the same-named field of [`Metrics`]).
    pub link_proof_verify_rejected: u64,
    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE` (see the same-named
    /// field of [`Metrics`]).
    pub pq_respond_budget_exhausted: u64,
    /// `RELAY-HOP-GATES-OBSERVED-THREE-WAYS` — six relayable types, six
    /// counters of one gate (see the same-named fields of [`Metrics`]).
    pub relay_hop_limit_announce: u64,
    /// See [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_data: u64,
    /// See [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_path_request: u64,
    /// See [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_link_request: u64,
    /// See [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_link_proof: u64,
    /// See [`Self::relay_hop_limit_announce`].
    pub relay_hop_limit_proof: u64,
    /// `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES` — a repeat within the dedup window, one
    /// counter per type (see the same-named fields of [`Metrics`]).
    pub relay_duplicate_announce: u64,
    /// See [`Self::relay_duplicate_announce`].
    pub relay_duplicate_data: u64,
    /// See [`Self::relay_duplicate_announce`].
    pub relay_duplicate_path_request: u64,
    /// See [`Self::relay_duplicate_announce`].
    pub relay_duplicate_link_request: u64,
    /// `LINK-PQ-UPGRADE` (see the fields of the same name in [`Metrics`]).
    pub link_pq_upgrade_started: u64,
    /// Link upgrades that switched the Link to the upgraded keys.
    pub link_pq_upgrade_ok: u64,
    /// Upgrade announces the responder did not admit.
    pub link_pq_announce_not_admitted: u64,
    /// Upgrade announces the initiator sent again, freshly sealed.
    pub link_pq_announce_resent: u64,
    /// Upgrades failed because the responder never acked the announce in time.
    pub link_pq_failed_announce_unacked: u64,
    /// Upgrades failed because the announce ack echoed another `m1_len`.
    pub link_pq_failed_ack_mismatch: u64,
    /// Upgrades failed because a later stage ran out of time or the Link proof never came.
    pub link_pq_failed_timeout: u64,
    /// Upgrades failed because receiving an expected upgrade message failed.
    pub link_pq_failed_resource_rx: u64,
    /// Upgrades failed because the sender of this side's upgrade message gave up unanswered.
    pub link_pq_failed_resource_tx: u64,
    /// Upgrades failed because a recognised upgrade message did not parse.
    pub link_pq_failed_codec: u64,
    /// Upgrades failed because the peers share no upgrade version.
    pub link_pq_failed_no_common_version: u64,
    /// Upgrades failed because the initiator's address is not the claimed peer address.
    pub link_pq_failed_claim_mismatch: u64,
    /// Upgrades failed because the responder's signature did not verify.
    pub link_pq_failed_bad_responder_sig: u64,
    /// Upgrades failed because the responder's identity does not recompute to its destination.
    pub link_pq_failed_responder_addr_mismatch: u64,
    /// Upgrades failed because the initiator's signature did not verify.
    pub link_pq_failed_bad_initiator_sig: u64,
    /// Upgrades failed because the final message did not open under the handshake key.
    pub link_pq_failed_aead: u64,
    /// Upgrades failed on a degenerate X25519 half.
    pub link_pq_failed_degenerate_x25519: u64,
    /// Upgrades refused because the previous hop's anonymous budget is spent.
    pub link_pq_failed_budget_anon: u64,
    /// Upgrades refused because the claimed peer's budget is spent.
    pub link_pq_failed_budget_peer: u64,
    /// Upgrades refused because the budget of the initiator named by a lane ticket is spent.
    pub link_pq_failed_budget_known: u64,
    /// Upgrades refused by the node-wide anonymous ceiling.
    pub link_pq_failed_budget_anon_global: u64,
    /// Upgrades refused by the node-wide ceiling of known lanes.
    pub link_pq_failed_budget_known_global: u64,
    /// Upgrades failed because the Link died under them.
    pub link_pq_failed_link_closed: u64,
    /// Upgrades where the initiator asked for the responder's part A because only its core identity was known.
    pub link_pq_responder_key_inline: u64,
    /// Upgrades not attempted because the initiator has no key of the responder.
    pub link_pq_peer_unknown: u64,
    /// Peer claims with no proved identity of the claimed address.
    pub link_pq_claim_unverifiable: u64,
    /// Lane tickets the responder did not issue or that expired; the request falls to the anonymous budget.
    pub link_pq_ticket_unknown: u64,
    /// Lane tickets the responder issued; the request spends the known budget.
    pub link_pq_ticket_known: u64,
    /// Peer claims the proved identity did not sign.
    pub link_pq_claim_bad: u64,
    /// Packets refused by the upgrade quarantine.
    pub link_pq_quarantine_drops: u64,
    /// Packets on an upgraded Link that the upgraded keys do not open.
    pub link_pq_unopened_after_switch: u64,
    /// Ratchet frames dropped because they arrived on a Link that is not upgraded.
    pub link_pq_classic_ratchet_drop: u64,
    /// Plain LXMF Resources not delivered because they arrived on a Link that is not upgraded.
    pub link_pq_classic_lxmf_drop: u64,
    /// Restores refused because the upgrade proved a different peer than the restore marker named.
    pub link_pq_restore_peer_mismatch: u64,
    /// Pair Links closed because the upgrade proved a peer the pair does not name, a spent card's included.
    pub link_pq_pair_peer_mismatch: u64,
    /// Times `allow_unstamped` was withheld from a classically bound peer core.
    pub link_identify_peer_core_classic: u64,
    /// Honest late copies of an upgrade stage already passed.
    pub link_pq_stale_duplicate: u64,
    /// Announces or acks carrying another `m1_len` where it decides nothing.
    pub link_pq_m1_len_conflict: u64,
    /// `LINK-PQ-UPGRADE` §10 (see [`Metrics`]).
    pub pq_link_responder_disabled: u64,
    /// TASK-274 (see [`Metrics`]).
    pub ble_inbound_dropped: u64,
    /// TASK-387: frames handed to the transport, by mechanism.
    pub tx_by_ctx: TxByCtxSnapshot,
}

/// `METRICS-MIRROR-HAS-NO-GATE`: the compiler holds ONE side of the mirror.
///
/// The literal `MetricsSnapshot { … }` in [`Metrics::snapshot`] goes without
/// `..Default`, so a field added only to `MetricsSnapshot` does not
/// compile. The reverse direction of the guard had no such check: a field added
/// only to [`Metrics`] compiled silently and did not get out — the instrument
/// is blind without a single red arm.
///
/// Both types consist exclusively of eight-byte fields of the same
/// alignment (`AtomicU64` and `u64`), so the size of each is exactly
/// `8 × number of fields`, and equality of sizes is equivalent to equality of counts.
/// Agreement of NAMES is not checked by this — it is the job of the
/// `metrics_mirror_gate` arm, which reads the text of this file.
const _: () = assert!(
    std::mem::size_of::<Metrics>() == std::mem::size_of::<MetricsSnapshot>(),
    "METRICS-MIRROR-HAS-NO-GATE: Metrics and MetricsSnapshot have a different number of fields"
);

/// TASK-387: per-mechanism send counters — frames, their bytes, and the copies
/// the transport reported sending (a broadcast over two arms to one peer each
/// is 2 copies of 1 frame; a unicast is 1).
#[derive(Debug, Default)]
pub struct TxByCtx([[AtomicU64; 3]; WireCtx::COUNT]);

impl TxByCtx {
    /// Account one frame of `bytes` that went out as `copies` copies.
    pub fn note(&self, ctx: WireCtx, bytes: usize, copies: usize) {
        let [frames, total, sent] = &self.0[ctx as usize];
        frames.fetch_add(1, Ordering::Relaxed);
        total.fetch_add(bytes as u64, Ordering::Relaxed);
        sent.fetch_add(copies as u64, Ordering::Relaxed);
    }

    /// Snapshot of the counters, named like an atomic's `load` so
    /// [`Metrics::snapshot`] reads it the way it reads every other field.
    pub fn load(&self, order: Ordering) -> TxByCtxSnapshot {
        TxByCtxSnapshot(std::array::from_fn(|i| {
            let [frames, bytes, copies] = &self.0[i];
            CtxTx {
                frames: frames.load(order),
                bytes: bytes.load(order),
                copies: copies.load(order),
            }
        }))
    }
}

/// One mechanism's send counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct CtxTx {
    /// Frames handed to the transport.
    pub frames: u64,
    /// Their bytes, each frame once.
    pub bytes: u64,
    /// Copies the transport reported sending.
    pub copies: u64,
}

/// Snapshot of [`TxByCtx`]. Serialized as a map from the mechanism's name to
/// its counters, mechanisms that sent nothing left out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TxByCtxSnapshot([CtxTx; WireCtx::COUNT]);

impl TxByCtxSnapshot {
    /// The counters of one mechanism.
    pub fn get(&self, ctx: WireCtx) -> CtxTx {
        self.0[ctx as usize]
    }

    /// Mechanisms that sent at least one frame, in declaration order.
    pub fn sent(&self) -> impl Iterator<Item = (WireCtx, CtxTx)> + '_ {
        WireCtx::ALL
            .into_iter()
            .map(|ctx| (ctx, self.get(ctx)))
            .filter(|(_, tx)| tx.frames > 0)
    }
}

impl serde::Serialize for TxByCtxSnapshot {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        for (ctx, tx) in self.sent() {
            map.serialize_entry(ctx.name(), &tx)?;
        }
        map.end()
    }
}
