// SPDX-License-Identifier: Apache-2.0
//! Node event lanes (`EventSink`) and sending into them.
//!
//! Moved out of `node.rs`. The only widening of visibility here is `emit`:
//! the parent and its test module call it from outside this module.

use super::*;

/// Sending side of the node's event lanes: the bounded `events` lane, the
/// optional unbounded `receipts` lane, and the shared [`Metrics`] counters.
///
/// Two lanes for `NodeEvent` (PROD-FFI-DROP-PATHS #2). `events` is bounded
/// (`EVENTS_BUFFER`) and drops on overflow (a slow consumer gets a warn and a
/// drop; the loop never blocks). `receipts` is the unbounded reliable lane
/// for the events whose loss changes behaviour or strands a status — the
/// list and the reason for each is `event_band`. Its `send` never blocks the
/// loop and never drops, so its size is bounded by what feeds it: our own
/// sends for receipts, and for the events a remote node triggers, the bound
/// of their own path (TASK-209: roster invites by
/// `crate::roster_prompts`). `receipts == None` (tests/CLI) sends reliable
/// events to the `events` lane best-effort (one observable channel).
#[derive(Clone)]
pub struct EventSink {
    events: mpsc::Sender<NodeEvent>,
    receipts: Option<mpsc::UnboundedSender<NodeEvent>>,
    /// PROD-OBS-CRASH Part 2: shared counters. By default a fresh Arc
    /// (tests/CLI ignore it); production injects the shared one from `NodeApi`
    /// via [`EventSink::with_metrics`] ⇒ the FFI snapshots the same values.
    metrics: Arc<Metrics>,
    /// TASK-209: the open roster-invite questions, which bound how many
    /// prompts remote owners put in the unbounded reliable lane.
    roster_prompts: Arc<std::sync::Mutex<crate::roster_prompts::RosterPrompts>>,
}

impl EventSink {
    /// Production constructor: both lanes (bounded events + unbounded receipts).
    pub fn new(
        events: mpsc::Sender<NodeEvent>,
        receipts: mpsc::UnboundedSender<NodeEvent>,
    ) -> Self {
        Self {
            events,
            receipts: Some(receipts),
            metrics: Arc::new(Metrics::default()),
            roster_prompts: Default::default(),
        }
    }

    /// Test/CLI constructor: one observed lane. Reliable events
    /// fall into it too ⇒ existing asserts on `SendReceipt` remain intact.
    pub fn test(events: mpsc::Sender<NodeEvent>) -> Self {
        Self {
            events,
            receipts: None,
            metrics: Arc::new(Metrics::default()),
            roster_prompts: Default::default(),
        }
    }

    /// Injection of shared counters (production: one Arc per process from `NodeApi`).
    /// A builder, so that the `new`/`test` signatures stay unchanged (test constructions intact).
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<Metrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// TASK-209: may `owner`'s invite to `roster_id` raise a prompt at
    /// `now_ms`? A repeat and a refusal are counted.
    pub(crate) fn admit_roster_prompt(
        &self,
        owner: [u8; ADDRESS_LEN],
        roster_id: [u8; 16],
        now_ms: i64,
        held: impl Fn(&[u8; 16]) -> bool,
    ) -> crate::roster_prompts::RosterPrompt {
        use crate::roster_prompts::RosterPrompt;
        let verdict = self
            .roster_prompts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admit(owner, roster_id, now_ms, held);
        match verdict {
            RosterPrompt::Ask => {}
            RosterPrompt::Repeat => {
                self.metrics
                    .roster_invite_repeat
                    .fetch_add(1, Ordering::Relaxed);
            }
            RosterPrompt::Refused => {
                self.metrics
                    .roster_invite_refused
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        verdict
    }

    /// SIM-1 S1b: accounting of Resource re-sends (re-REQ/re-send from the watchdog
    /// tick). A separate method, not an event variant: retries are not a UI event.
    pub fn note_resource_retransmits(&self, n: u64) {
        if n > 0 {
            self.metrics
                .resource_retransmits
                .fetch_add(n, Ordering::Relaxed);
        }
    }

    /// `PKT-F1`: accounting of knocks on a silent proof (the sender side).
    pub fn note_resource_proof_knocks(&self, n: u64) {
        if n > 0 {
            self.metrics
                .resource_proof_knocks
                .fetch_add(n, Ordering::Relaxed);
        }
    }

    /// `PKT-F20`: the split of Resource REQs into "by timeout" and "by receive progress"
    /// plus refusals on both sides. One method for the whole set: the counters
    /// are taken at the same points (the driver tick and routing), and
    /// separate calls would only multiply noise at the call sites.
    pub fn note_resource_arq(&self, timeout_requests: u64, window_requests: u64, gave_up: u64) {
        if timeout_requests > 0 {
            self.metrics
                .resource_rx_timeout_requests
                .fetch_add(timeout_requests, Ordering::Relaxed);
        }
        if window_requests > 0 {
            self.metrics
                .resource_rx_window_requests
                .fetch_add(window_requests, Ordering::Relaxed);
        }
        if gave_up > 0 {
            self.metrics
                .resource_rx_gave_up
                .fetch_add(gave_up, Ordering::Relaxed);
        }
    }

    /// `RES-INCOMING-UNCAPPED`: refusals to accept an incoming Resource, by cause.
    /// Three numbers in one call precisely because they come from the same
    /// `RouterOut`, and apart they would drift across the sites.
    pub fn note_resource_rx_refused(&self, oversize: u64, sessions: u64, bytes: u64, global: u64) {
        if oversize == 0 && sessions == 0 && bytes == 0 && global == 0 {
            return;
        }
        self.metrics
            .resource_rx_refused_oversize
            .fetch_add(oversize, Ordering::Relaxed);
        self.metrics
            .resource_rx_refused_sessions
            .fetch_add(sessions, Ordering::Relaxed);
        self.metrics
            .resource_rx_refused_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        self.metrics
            .resource_rx_refused_global
            .fetch_add(global, Ordering::Relaxed);
    }

    /// `LINK-BUDGET-PRODUCT`: the last value of `GlobalRxBudget::drift`.
    /// `store`, not `fetch_add`: what matters is the current number of divergences of the field
    /// from the map, not their sum over the node's lifetime.
    pub fn note_resource_budget_drift(&self, drift: u64) {
        self.metrics
            .resource_rx_budget_drift
            .store(drift, Ordering::Relaxed);
    }

    /// `LINK-BUDGET-PRODUCT`: incoming Resources that REACHED `accept`.
    ///
    /// A pair to [`Self::note_resource_rx_refused`]: without it zero refusals cannot be
    /// told apart from "nobody got as far as the cap".
    pub fn note_resource_rx_accepted(&self, accepted: u64) {
        if accepted == 0 {
            return;
        }
        self.metrics
            .resource_rx_accepted
            .fetch_add(accepted, Ordering::Relaxed);
    }

    /// `LINK-BUDGET-PRODUCT`: record the current sums over ALL Links as
    /// candidates for peaks.
    ///
    /// `fetch_max`, not `store`, for the same reason as
    /// [`Self::note_prop_delivery_inflight`]: a snapshot at the end of a run would show
    /// the last value — usually zero, the sessions had diverged.
    ///
    /// Both numbers at once and in one call: apart they would drift across the sites, and the
    /// point of the backlog row is precisely that they must be read side by side.
    pub fn note_resource_rx_footprint(&self, markup_bytes: usize, declared_bytes: usize) {
        self.metrics
            .resource_rx_markup_bytes_max
            .fetch_max(markup_bytes as u64, Ordering::Relaxed);
        self.metrics
            .resource_rx_declared_bytes_max
            .fetch_max(declared_bytes as u64, Ordering::Relaxed);
    }

    /// `PKT-F20`: our outgoing Resource was killed by an incoming `RESOURCE_RCL` ⇒
    /// the body will be sent again in full (there is no resume).
    pub fn note_resource_tx_rejected(&self) {
        self.metrics
            .resource_tx_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `PKT-F20`: an outgoing Resource was started under a queue row.
    pub fn note_resource_tx_started(&self) {
        self.metrics
            .resource_tx_started
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `PKT-F20`: an advertisement was repeated (`TxTick::Readvertise`).
    pub fn note_resource_tx_readvertised(&self, n: u64) {
        if n > 0 {
            self.metrics
                .resource_tx_readvertised
                .fetch_add(n, Ordering::Relaxed);
        }
    }

    /// `PKT-F1`: accounting of repeated proofs from TIME_WAIT (the receiver side).
    pub fn note_resource_proof_echo(&self) {
        self.metrics
            .resource_proof_echoes
            .fetch_add(1, Ordering::Relaxed);
    }

    /// P0: an announce accepted from the wire (before the rate limiter and before verify).
    pub fn note_announce_rx(&self) {
        self.metrics.announce_rx.fetch_add(1, Ordering::Relaxed);
    }

    /// P0: a FOREIGN announce was dropped before verify — by the SEC-10 per-source limiter
    /// or (with `ANNOUNCE-LIMITER-DROPS-INSTEAD-OF-HOLDING` the verify budget)
    /// by the node-level `AnnounceVerifyBudget`. Both causes lead to the same
    /// hold, so the counter is one too: the breakdown by cause is in the trace log.
    pub fn note_announce_rx_rate_limited(&self) {
        self.metrics
            .announce_rx_rate_limited
            .fetch_add(1, Ordering::Relaxed);
    }

    /// P0: OUR announce did not go out on the air — the lane cap
    /// (`ANNOUNCE-CAP-HIT-NOT-COUNTED`).
    pub fn note_announce_tx_capped(&self) {
        self.metrics
            .announce_tx_capped
            .fetch_add(1, Ordering::Relaxed);
    }

    /// P0: an announce was relayed; `recipients` is how many neighbours
    /// received it (the cost of flooding in transfers).
    pub fn note_announce_relayed(&self, recipients: u64) {
        self.metrics
            .announce_relayed
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .announce_relay_fanout
            .fetch_add(recipients, Ordering::Relaxed);
    }

    /// P0: the current total number of evictions from `PathTable` (the value
    /// is monotonic, so we write it rather than increment it).
    pub fn note_path_evictions(&self, total: u64) {
        self.metrics.path_evictions.store(total, Ordering::Relaxed);
    }

    /// `SIM-FIND-13-S3`: a bundle pull has started.
    pub fn note_pq_bundle_pull_started(&self) {
        self.metrics
            .pq_bundle_pull_started
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `SIM-FIND-13-S3`: the Link for the pull came up, the bundle request went out.
    pub fn note_pq_bundle_pull_requested(&self) {
        self.metrics
            .pq_bundle_pull_requested
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `SIM-FIND-13-S3`: a foreign bundle request reached us (before all checks).
    pub fn note_pq_bundle_request_rx(&self) {
        self.metrics
            .pq_bundle_request_rx
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `SIM-FIND-13-S3`: we answered a foreign bundle request (the ADV went out on the air).
    pub fn note_pq_bundle_request_served(&self) {
        self.metrics
            .pq_bundle_request_served
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`: the offline leg did not assemble —
    /// record the CAUSE.
    ///
    /// One method for all five, deliberately rather than five methods: there are two callers of
    /// `offline_target` (the expiry of the establish TTL and the delivery tick), and
    /// a breakdown assembled at each of them separately would drift apart at the
    /// first new cause — just as two copies of `offline_target` would drift, as its doc says.
    ///
    ///
    /// `pub(crate)`, not `pub`: [`OfflineDecline`] is an internal node type, and
    /// from outside the refusal cause is read from the snapshot as numbers, not as a variant.
    pub(crate) fn note_offline_decline(&self, why: OfflineDecline) {
        let field = match why {
            OfflineDecline::NoNode => &self.metrics.offline_seal_no_node,
            OfflineDecline::NodeUnreachable => &self.metrics.offline_seal_node_unreachable,
            OfflineDecline::NodeDeclines => &self.metrics.offline_seal_node_declines,
            OfflineDecline::RecipientUnknown => &self.metrics.offline_seal_recipient_unknown,
            OfflineDecline::NoPrekey => &self.metrics.offline_seal_no_prekey,
        };
        field.fetch_add(1, Ordering::Relaxed);
    }

    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: record the current number of delivery Links
    /// waiting for `LinkProof` as a candidate for the peak.
    ///
    /// `fetch_max`, not `store`: a snapshot at the end of a run would otherwise show
    /// the last value (usually zero — the queue had drained), that is, it would answer
    /// not the question asked. The peak survives the drain.
    pub(crate) fn note_prop_delivery_inflight(&self, links: usize, total: usize) {
        self.metrics
            .prop_delivery_links_inflight_max
            .fetch_max(links as u64, Ordering::Relaxed);
        self.metrics
            .prop_delivery_inflight_max
            .fetch_max(total as u64, Ordering::Relaxed);
    }

    /// `PROP-FANOUT-CAP-FLAKE`: a delivery pass found `n` envelopes queued
    /// and not in flight.
    pub(crate) fn note_prop_delivery_eligible(&self, n: usize) {
        self.metrics
            .prop_delivery_pass_eligible_max
            .fetch_max(n as u64, Ordering::Relaxed);
    }

    /// `PROP-DELIVERY-FANOUT-UNCAPPED`: this many envelopes the pass did not start —
    /// it ran into the cap.
    pub(crate) fn note_prop_delivery_deferred(&self, n: u64) {
        self.metrics
            .prop_delivery_deferred_max
            .fetch_max(n, Ordering::Relaxed);
    }

    /// `PROP-PEER-SYNC-INSTRUMENT`: the outcome of one envelope receive on the node.
    ///
    /// One method for all three receive entries (Resource, single packet,
    /// link packet) for the same reason as [`Self::note_offline_decline`]:
    /// a breakdown assembled at each entry separately would drift apart at the
    /// first new cause. Outcomes without their own field are not counted — see
    /// [`Metrics::prop_ingest_stored`].
    pub(crate) fn note_propagation_ingest(&self, outcome: crate::propagation::IngestOutcome) {
        use crate::propagation::{IngestOutcome, UploadReject};
        let field = match outcome {
            IngestOutcome::Stored => &self.metrics.prop_ingest_stored,
            IngestOutcome::Duplicate => &self.metrics.prop_ingest_duplicate,
            IngestOutcome::Rejected(UploadReject::InvalidStamp) => {
                &self.metrics.prop_ingest_refused_stamp
            }
            IngestOutcome::Rejected(UploadReject::NotAdmitted) => {
                &self.metrics.prop_ingest_refused_admission
            }
            // Listed by name, not `_`: a new refusal cause must
            // get a decision on whether to count it, and the compiler will ask about it.
            IngestOutcome::Rejected(
                UploadReject::InvalidData | UploadReject::QueueFull | UploadReject::Throttled,
            )
            | IngestOutcome::NodeFault => return,
        };
        field.fetch_add(1, Ordering::Relaxed);
    }

    /// `PROP-PEER-SYNC-DRIVER`: one decision of the sync driver with a peer.
    ///
    /// One method for all names (the same trick as
    /// [`Self::note_propagation_ingest`]): a new branch of the driver must
    /// get a decision on "by which counter it is visible", and the compiler will ask about it,
    /// not the reviewer.
    pub(crate) fn note_peer_sync(&self, counter: crate::peer_sync::PeerSyncCounter) {
        use crate::peer_sync::PeerSyncCounter as C;
        let m = &self.metrics;
        let field = match counter {
            C::Started => &m.prop_peer_sync_started,
            C::NoPath => &m.prop_peer_no_path,
            C::LinkFailed => &m.prop_peer_link_failed,
            C::BodySent => &m.prop_peer_bodies_sent,
            C::BodyAccepted => &m.prop_peer_bodies_accepted,
            C::BodyRefused => &m.prop_peer_bodies_refused,
            C::Throttled => &m.prop_peer_throttled,
        };
        field.fetch_add(1, Ordering::Relaxed);
    }

    /// `PROP-OFFER-WIRE`: one decision of the offer phase.
    ///
    /// One method over all the names, for the reason [`Self::note_peer_sync`]
    /// gives: a new branch of the phase has to be told which counter it is
    /// visible under, and the compiler asks it, not a reviewer.
    ///
    /// Two of the names carry a number rather than an event — how many ids
    /// were offered, how many came back wanted — because the question the
    /// phase has to answer is "what did it cost against what it saved", and
    /// that is an amount, not a count of rounds.
    pub(crate) fn note_peer_offer(&self, counter: crate::prop_offer::OfferCounter) {
        use crate::prop_offer::OfferCounter as C;
        let m = &self.metrics;
        let (field, by) = match counter {
            C::Sent => (&m.prop_peer_offers_sent, 1),
            C::Offered(n) => (&m.prop_peer_offer_ids, u64::from(n)),
            C::Wanted(n) => (&m.prop_peer_offer_wanted, u64::from(n)),
            C::Empty => (&m.prop_peer_offer_empty, 1),
            C::Refused => (&m.prop_peer_offer_refused, 1),
            C::Timeout => (&m.prop_peer_offer_timeout, 1),
            C::Served => (&m.prop_peer_offers_served, 1),
            C::Denied => (&m.prop_peer_offers_denied, 1),
        };
        field.fetch_add(by, Ordering::Relaxed);
    }

    /// TASK-170 §3.0: one counter of the bundle relay.
    pub fn note_bundle_relay(&self, counter: crate::bundle_relay::RelayCounter) {
        use crate::bundle_relay::RelayCounter as C;
        let m = &self.metrics;
        let field = match counter {
            C::CachedAsked => &m.bundle_cached_asked,
            C::CachedBound => &m.bundle_cached_bound,
            C::PartBFuture => &m.bundle_part_b_future,
            C::PartBRollback => &m.bundle_part_b_rollback,
            C::CacheRefusedFull => &m.bundle_cache_refused_full,
            C::BusySent => &m.bundle_busy_sent,
            C::BusyHeard => &m.bundle_busy_heard,
            C::MemberAsked => &m.bundle_member_asked,
        };
        field.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a bundle pull that reached the verified key binding.
    pub fn note_pq_bundle_pull_bound(&self) {
        self.metrics
            .pq_bundle_pull_bound
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `SIM-FIND-13-S3`: the pull died by TTL. `parts` = `Some((accepted,
    /// total))` if it died ALREADY during the bundle transfer, and `None` if the Link did not even
    /// come up. One method for both outcomes, deliberately: outwardly this is one
    /// death, and splitting it across two calls would allow them to
    /// drift apart.
    pub fn note_pq_bundle_pull_timeout(&self, parts: Option<(usize, usize)>) {
        match parts {
            Some((received, total)) => {
                self.metrics
                    .pq_bundle_pull_timeout_transfer
                    .fetch_add(1, Ordering::Relaxed);
                self.metrics
                    .pq_bundle_parts_discarded
                    .fetch_add(received as u64, Ordering::Relaxed);
                self.metrics
                    .pq_bundle_parts_expected
                    .fetch_add(total as u64, Ordering::Relaxed);
            }
            None => {
                self.metrics
                    .pq_bundle_pull_timeout_handshake
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// `PKT-F16`: the window waiting for a `LinkProof` expired in vain.
    pub fn note_link_proof_timeout(&self) {
        self.metrics
            .link_proof_timeout
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `QUEUE-1`: a send was discarded by the queue depth TO ONE peer
    /// (`MAX_BLOCKED_SENDS_PER_PEER`) — "this correspondent is noisy".
    pub fn note_opportunistic_dropped_queue_full(&self) {
        self.metrics
            .opportunistic_dropped_queue_full
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .opportunistic_dropped_overflow
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `GROUP-SIZE-CEILING-IS-SILENT`: one group control message
    /// was not written out, because the artifact outgrew the carrier field.
    pub fn note_group_meta_refused_over_cap(&self) {
        self.metrics
            .group_meta_refused_over_cap
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §5: a live group message did not open; counted by kind.
    pub fn note_group_decrypt_failed(&self, err: &min_ratchet::RatchetError) {
        use min_ratchet::{DecryptFailure, RatchetError};
        let counter = match err {
            RatchetError::Decrypt(DecryptFailure::TooFarPast) => {
                &self.metrics.group_decrypt_failed_past
            }
            RatchetError::Decrypt(DecryptFailure::TooFarFuture) => {
                &self.metrics.group_decrypt_failed_future
            }
            RatchetError::Decrypt(DecryptFailure::WrongEpoch) => {
                &self.metrics.group_decrypt_failed_epoch
            }
            _ => &self.metrics.group_decrypt_failed_other,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §5: one MLS generation spent on a group message.
    pub fn note_group_mls_encrypted(&self) {
        self.metrics
            .group_mls_encrypted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §9: a live group message for a group not held, dropped.
    pub fn note_group_msg_unknown_group(&self) {
        self.metrics
            .group_msg_unknown_group
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-245: `n` group copies parked on a storage node, or lost on
    /// the way there.
    pub(crate) fn note_group_parked(&self, parked: bool, n: usize) {
        let counter = if parked {
            &self.metrics.group_parked_on_node
        } else {
            &self.metrics.group_park_lost
        };
        counter.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// TASK-245: a member's copy dropped at the sender for want of a path.
    pub fn note_group_fanout_no_path(&self) {
        self.metrics
            .group_fanout_no_path
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-256: a new cut refused, the reassembly buffers all taken.
    pub fn note_group_frag_refused_full(&self, refused: u64) {
        self.metrics
            .group_frag_refused_full
            .fetch_add(refused, Ordering::Relaxed);
    }

    /// TASK-170 §5: the dedup set pushed out an entry younger than
    /// `GROUP_CATCHUP_MAX_AGE_MS`.
    pub fn note_group_dedup_mem_evicted_young(&self) {
        self.metrics
            .group_dedup_mem_evicted_young
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §5 step 1: a catch-up for another dest, dropped.
    pub fn note_group_catchup_wrong_dest(&self) {
        self.metrics
            .group_catchup_wrong_dest
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §5 step 2: a catch-up message too old, dropped.
    pub fn note_group_catchup_stale(&self) {
        self.metrics
            .group_catchup_stale
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-245 step 4: `n` catch-up messages a node kept, taken past the
    /// dedup set's age.
    pub(crate) fn note_group_catchup_past_dedup(&self, n: usize) {
        self.metrics
            .group_catchup_past_dedup
            .fetch_add(n as u64, Ordering::Relaxed);
    }

    /// TASK-170 §5 step 3: a catch-up for a group not held, dropped.
    pub fn note_group_catchup_unheld(&self) {
        self.metrics
            .group_catchup_unheld
            .fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §5: held catch-ups pushed out, by what decided the victim.
    pub(crate) fn note_group_catchup_held_evicted(
        &self,
        evictions: crate::catchup_hold::HoldEvictions,
    ) {
        let m = &self.metrics;
        m.group_catchup_held_evicted_stranger
            .fetch_add(evictions.stranger, Ordering::Relaxed);
        m.group_catchup_held_evicted_share
            .fetch_add(evictions.share, Ordering::Relaxed);
        m.group_catchup_held_evicted_age
            .fetch_add(evictions.age, Ordering::Relaxed);
    }

    /// TASK-170 §5: held catch-ups expired unreleased.
    pub fn note_group_catchup_held_expired_ttl(&self, count: usize) {
        self.metrics
            .group_catchup_held_expired_ttl
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// TASK-170 §5: held catch-ups dropped with a group this node left.
    pub fn note_group_catchup_held_expired_left(&self, count: usize) {
        self.metrics
            .group_catchup_held_expired_left
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// TASK-170 §3.2–§3.3, §6: one pair transfer or ack event.
    pub(crate) fn note_pair(&self, counter: crate::pair_intake::PairCounter) {
        use crate::pair_intake::{PairCounter as C, PairRefusal as R};
        use min_ratchet::pair_registry::SenderTrust as T;
        let m = &self.metrics;
        let field = match counter {
            C::Refused(R::BindRejected) => &m.pair_bind_rejected,
            C::Refused(R::TooOld) => &m.pair_refused_too_old,
            C::Refused(R::InFuture) => &m.pair_refused_in_future,
            C::Refused(R::Blocked) => &m.pair_refused_blocked,
            C::Refused(R::Collision) => &m.pair_id_collision,
            C::Refused(R::Older) => &m.pair_refused_older,
            C::Refused(R::Full) => &m.inbound_pair_refused_full,
            C::Evicted(T::Stranger) => &m.inbound_pair_evicted_stranger,
            C::Evicted(T::CoMember) => &m.inbound_pair_evicted_co_member,
            C::Evicted(T::Contact) => &m.inbound_pair_evicted_contact,
            C::LegacyEpoch => &m.pair_refused_legacy_epoch,
            C::Unverified => &m.pair_refused_unverified,
            C::Held => &m.pair_held,
            C::AckSentLink => &m.pair_ack_sent_link,
            C::AckSentSingle => &m.pair_ack_sent_single,
            C::AckThrottled => &m.pair_ack_throttled,
            C::AliveSent => &m.pair_alive_sent,
            C::AliveThrottled => &m.pair_alive_throttled,
            C::AliveTaken => &m.pair_alive_taken,
            C::ReackSentLink => &m.pair_reack_sent_link,
            C::CarryLinkRaised => &m.pair_carry_link_raised,
            C::CarrySentDirect => &m.pair_carry_sent_direct,
            C::CarrySentNode => &m.pair_carry_sent_node,
            C::CarryLost => &m.pair_carry_lost,
            C::CarryWaiting => &m.pair_carry_waiting,
            C::AckConfirmed => &m.pair_ack_confirmed,
            C::AckUnmatched => &m.pair_ack_unmatched,
            C::EnvelopeOpened => &m.pair_envelope_opened,
            C::EnvelopeUnknownPair => &m.pair_envelope_unknown_pair,
            C::EnvelopeSourceMismatch => &m.pair_envelope_source_mismatch,
        };
        field.fetch_add(1, Ordering::Relaxed);
    }

    /// TASK-170 §7.3: what a record in the proof registry gave way, and the
    /// bytes it holds after.
    pub(crate) fn note_unproven(&self, recorded: &crate::pair_proof::Recorded, bytes: usize) {
        let m = &self.metrics;
        m.pair_unproven_evicted
            .fetch_add(recorded.evicted as u64, Ordering::Relaxed);
        m.pair_unproven_evicted_bytes
            .fetch_add(recorded.evicted_bytes as u64, Ordering::Relaxed);
        if recorded.overflow {
            m.pair_unproven_overflow.fetch_add(1, Ordering::Relaxed);
        }
        self.set_unproven_bytes(bytes);
    }

    /// TASK-170 §7.3: `count` of one outcome of the dead-pair verdict.
    pub(crate) fn note_resend(&self, counter: crate::pair_proof::ResendCounter, count: usize) {
        use crate::pair_proof::ResendCounter as R;
        let m = &self.metrics;
        let field = match counter {
            R::Dead => &m.pair_dead,
            R::Resent => &m.pair_resent,
            R::SpkStale => &m.pair_spk_stale,
            R::DroppedGroup => &m.pair_resend_dropped_group,
            R::DroppedMember => &m.pair_resend_dropped_member,
        };
        field.fetch_add(count as u64, Ordering::Relaxed);
    }

    /// TASK-220: `count` of one outcome of a lost group message.
    pub(crate) fn note_group_nack(&self, counter: crate::group_nack::NackCounter, count: usize) {
        use crate::group_nack::NackCounter as N;
        let m = &self.metrics;
        let field = match counter {
            N::Named => &m.group_nack_named,
            N::Unnamed => &m.group_nack_unnamed,
            N::Resent => &m.group_nack_resent,
            N::Refused => &m.group_nack_refused,
        };
        field.fetch_add(count as u64, Ordering::Relaxed);
    }

    /// TASK-170 §7.3: the unique resend bytes the proof registry holds.
    pub(crate) fn set_unproven_bytes(&self, bytes: usize) {
        self.metrics
            .pair_unproven_bytes
            .store(bytes as u64, Ordering::Relaxed);
    }

    /// TASK-170 §3.0: the epoch of the own prekey slot part B carries now.
    pub(crate) fn set_own_prekey_epoch(&self, epoch: u64) {
        self.metrics
            .own_prekey_epoch
            .store(epoch, Ordering::Relaxed);
    }

    /// TASK-170 §7.1: `count` sends of one kind in the bundle wait.
    pub(crate) fn note_bundle_wait(&self, counter: crate::pair_wait::WaitCounter, count: usize) {
        use crate::pair_wait::WaitCounter as W;
        let m = &self.metrics;
        let field = match counter {
            W::Queued => &m.needs_bundle_queued,
            W::Released => &m.needs_bundle_released,
            W::DroppedTtl => &m.needs_bundle_dropped_ttl,
            W::DroppedCap => &m.needs_bundle_dropped_cap,
            W::DroppedGroup => &m.needs_bundle_dropped_group,
            W::DroppedMember => &m.needs_bundle_dropped_member,
            W::CatchupTooLarge => &m.group_catchup_too_large,
        };
        field.fetch_add(count as u64, Ordering::Relaxed);
    }

    /// `QUEUE-3`: `count` messages were evicted from the fast 1-1 queue onto
    /// the durable path.
    pub fn note_pending_secure_send_evicted(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .pending_secure_send_evicted
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// TASK-177: a 1-1 session dropped for a rolled-back peer.
    pub(crate) fn note_ratchet_stale_sender(&self) {
        self.metrics
            .ratchet_stale_sender
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `COLD-START-STALL-UNDER-LOSS`: publish the number of handshakes accumulated by the registry
    /// that were removed on exhaustion of the retransmits. The counter is cumulative,
    /// so `store`, not `fetch_add`: the registry is its only owner.
    pub fn set_ratchet_hs_exhausted(&self, total: u64) {
        self.metrics
            .ratchet_hs_exhausted
            .store(total, Ordering::Relaxed);
    }

    /// `LINK-COUNT-UNCAPPED`: an unsolicited Link session was evicted by the cap.
    pub fn note_responder_link_evicted(&self) {
        self.metrics
            .responder_links_evicted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `DELIVERY-REDRIVE-POLICY`: a peer's announce lifted the backoff from its rows —
    /// a breakdown by whether the row's ACK window was still open.
    pub fn note_delivery_redrive(&self, backoff: usize, ack_window: usize) {
        if backoff > 0 {
            self.metrics
                .delivery_redrive_backoff
                .fetch_add(backoff as u64, Ordering::Relaxed);
        }
        if ack_window > 0 {
            self.metrics
                .delivery_redrive_ack_window
                .fetch_add(ack_window as u64, Ordering::Relaxed);
        }
    }

    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: the receiver's address gate extinguished a
    /// data packet (addressed not to us).
    pub fn note_data_dropped_not_our_dest(&self) {
        self.metrics
            .data_dropped_not_our_dest
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: Link data was extinguished — there is no live
    /// session with such a `link_id`.
    pub fn note_link_data_dropped_no_session(&self) {
        self.metrics
            .link_data_dropped_no_session
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: a pre-Link PQ fragment was rejected by the
    /// DoS guard.
    pub fn note_preauth_fragment_dropped_guard(&self) {
        self.metrics
            .preauth_fragment_dropped_guard
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `LP-FORGED-DROPS-PENDING-HANDSHAKE`: a `LinkProof` did not match the signature of a
    /// pending record — the record is kept, nothing is said outwards.
    pub fn note_link_proof_verify_rejected(&self) {
        self.metrics
            .link_proof_verify_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `PQLINK-RESPOND-AMPLIFIES-TO-UNAUTHENTICATED-SOURCE`: an assembled pre-auth
    /// PQ-LR was left without an answer — the window budget is exhausted.
    pub fn note_pq_respond_budget_exhausted(&self) {
        self.metrics
            .pq_respond_budget_exhausted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `LINK-PQ-UPGRADE` §9: one counter, one reason. The reason arrives as a
    /// parameter, so a new one is a new variant rather than a new method.
    pub fn note_link_pq(&self, counter: crate::link_pq::LinkPqCounter) {
        self.note_link_pq_n(counter, 1);
    }

    /// [`Self::note_link_pq`] for `n` occurrences at once (the quarantine of a
    /// Resource context reports its drops per routed packet).
    pub fn note_link_pq_n(&self, counter: crate::link_pq::LinkPqCounter, n: u64) {
        use crate::link_pq::{LinkPqCounter as C, LinkPqFailure as F};
        if n == 0 {
            return;
        }
        let m = &self.metrics;
        let field = match counter {
            C::UpgradeStarted => &m.link_pq_upgrade_started,
            C::UpgradeOk => &m.link_pq_upgrade_ok,
            C::AnnounceNotAdmitted => &m.link_pq_announce_not_admitted,
            C::AnnounceResent => &m.link_pq_announce_resent,
            C::Failed(F::AnnounceUnacked) => &m.link_pq_failed_announce_unacked,
            C::Failed(F::AckMismatch) => &m.link_pq_failed_ack_mismatch,
            C::Failed(F::Timeout) => &m.link_pq_failed_timeout,
            C::Failed(F::ResourceRx) => &m.link_pq_failed_resource_rx,
            C::Failed(F::Codec) => &m.link_pq_failed_codec,
            C::Failed(F::NoCommonVersion) => &m.link_pq_failed_no_common_version,
            C::Failed(F::ClaimMismatch) => &m.link_pq_failed_claim_mismatch,
            C::Failed(F::BadResponderSig) => &m.link_pq_failed_bad_responder_sig,
            C::Failed(F::ResponderAddrMismatch) => &m.link_pq_failed_responder_addr_mismatch,
            C::Failed(F::BadInitiatorSig) => &m.link_pq_failed_bad_initiator_sig,
            C::Failed(F::Aead) => &m.link_pq_failed_aead,
            C::Failed(F::DegenerateX25519) => &m.link_pq_failed_degenerate_x25519,
            C::Failed(F::BudgetAnon) => &m.link_pq_failed_budget_anon,
            C::Failed(F::BudgetPeer) => &m.link_pq_failed_budget_peer,
            C::Failed(F::BudgetKnown) => &m.link_pq_failed_budget_known,
            C::Failed(F::BudgetAnonGlobal) => &m.link_pq_failed_budget_anon_global,
            C::Failed(F::BudgetKnownGlobal) => &m.link_pq_failed_budget_known_global,
            C::Failed(F::LinkClosed) => &m.link_pq_failed_link_closed,
            C::Failed(F::PeerUnknown) => &m.link_pq_peer_unknown,
            C::ResponderKeyInline => &m.link_pq_responder_key_inline,
            C::ClaimUnverifiable => &m.link_pq_claim_unverifiable,
            C::TicketUnknown => &m.link_pq_ticket_unknown,
            C::TicketKnown => &m.link_pq_ticket_known,
            C::ClaimBad => &m.link_pq_claim_bad,
            C::QuarantineDrop => &m.link_pq_quarantine_drops,
            C::UnopenedAfterSwitch => &m.link_pq_unopened_after_switch,
            C::ClassicRatchetDrop => &m.link_pq_classic_ratchet_drop,
            C::ClassicLxmfDrop => &m.link_pq_classic_lxmf_drop,
            C::RestorePeerMismatch => &m.link_pq_restore_peer_mismatch,
            C::IdentifyPeerCoreClassic => &m.link_identify_peer_core_classic,
            C::StaleDuplicate => &m.link_pq_stale_duplicate,
            C::M1LenConflict => &m.link_pq_m1_len_conflict,
        };
        field.fetch_add(n, Ordering::Relaxed);
    }

    /// `LINK-PQ-UPGRADE` §10: a pre-auth PQ `LinkRequest` to us went
    /// unanswered because that responder is disabled.
    pub fn note_pq_link_responder_disabled(&self) {
        self.metrics
            .pq_link_responder_disabled
            .fetch_add(1, Ordering::Relaxed);
    }

    /// `RELAY-HOP-GATES-OBSERVED-THREE-WAYS`: a frame was not relayed, the
    /// hop counter was exhausted. **One method for all six types** — the type comes in as a
    /// parameter, not as a method name: otherwise a seventh type would need a seventh
    /// name, and there would again be more than one way to observe.
    pub(crate) fn note_relay_hop_limit(&self, kind: RelayHopKind) {
        let counter = match kind {
            RelayHopKind::Announce => &self.metrics.relay_hop_limit_announce,
            RelayHopKind::Data => &self.metrics.relay_hop_limit_data,
            RelayHopKind::PathRequest => &self.metrics.relay_hop_limit_path_request,
            RelayHopKind::LinkRequest => &self.metrics.relay_hop_limit_link_request,
            RelayHopKind::LinkProof => &self.metrics.relay_hop_limit_link_proof,
            RelayHopKind::Proof => &self.metrics.relay_hop_limit_proof,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// `RELAY-DEDUP-LOG-CONFLATES-TWO-CAUSES`: a frame was not relayed as a
    /// repeat. One method for all types — for the same reason as [`Self::note_relay_hop_limit`]:
    /// otherwise a fourth type would need a fourth name.
    /// fourth name.
    pub(crate) fn note_relay_duplicate(&self, kind: RelayDupKind) {
        let counter = match kind {
            RelayDupKind::Announce => &self.metrics.relay_duplicate_announce,
            RelayDupKind::Data => &self.metrics.relay_duplicate_data,
            RelayDupKind::PathRequest => &self.metrics.relay_duplicate_path_request,
            RelayDupKind::LinkRequest => &self.metrics.relay_duplicate_link_request,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// `QUEUE-2`: take the current transport readings. The value is monotonic,
    /// so we mirror it in full (`store`) rather than accumulate — so the metric
    /// does not drift from the source, even if the tick skips several firings.
    pub fn note_transport_dropped_frames(&self, total: u64) {
        self.metrics
            .transport_dropped_frames
            .store(total, Ordering::Relaxed);
    }

    /// `QUEUE-1`: the queue of held sends was thrown out entirely on the loss of the path.
    /// `count` — how many sends lay in it; zero is not counted, otherwise
    /// "the path vanished, and there was nothing to hold" would land in the loss counter.
    pub fn note_opportunistic_dropped_no_path(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .opportunistic_dropped_no_path
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: the queue of held sends was thrown out
    /// by its expiry. `count` — how many sends lay in it.
    pub fn note_opportunistic_dropped_expired(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .opportunistic_dropped_expired
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: held sends were released
    /// after the peer's binding. `count` — how many sends went out.
    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: the cap refused the held
    /// sends on the rise. `count` — how many sends were not raised.
    pub fn note_opportunistic_restore_refused(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .opportunistic_restore_refused
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// The same for the incoming queue.
    pub fn note_held_inbound_restore_refused(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .held_inbound_restore_refused
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// `A5-HOLD-NOT-DURABLE-ACROSS-RESTART`: the release was deferred — the bound identity
    /// did not assemble, the queue stayed in place. `count` — how many sends
    /// wait further.
    pub fn note_opportunistic_release_deferred(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .opportunistic_release_deferred
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// TASK-234: this node forwarded a newcomer's Welcome.
    pub(crate) fn note_welcome_relay_forwarded(&self) {
        self.metrics
            .welcome_relay_forwarded
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts `count` held sends released after their peer was bound.
    pub fn note_opportunistic_released(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .opportunistic_released
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: an incoming message could not be held.
    pub fn note_held_inbound_refused(&self, outcome: crate::held_inbound::HoldOutcome) {
        use crate::held_inbound::HoldOutcome as H;
        let counter = match outcome {
            H::Held => return,
            H::RefusedDepth => &self.metrics.held_inbound_refused_depth,
            H::RefusedSenders => &self.metrics.held_inbound_refused_senders,
            // Both causes are size-related and are cured by one thing — "someone is sending
            // too much"; which one, `?held` in the log says.
            H::RefusedTooBig | H::RefusedBytes => &self.metrics.held_inbound_refused_size,
            H::RefusedForged => &self.metrics.held_inbound_refused_forged,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: held incoming messages were thrown out by the expiry
    /// (of their validity). `count` — MESSAGES, not senders.
    pub fn note_held_inbound_expired(&self, count: usize) {
        if count == 0 {
            return;
        }
        self.metrics
            .held_inbound_expired
            .fetch_add(count as u64, Ordering::Relaxed);
    }
}

/// The lane into which the event goes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Band {
    /// Unbounded `EventSink.receipts` — never dropped.
    Reliable,
    /// Bounded `EventSink.events` — on overflow `try_send` drops it.
    Droppable,
}

/// The event's lane and its name for logs — with **one** exhaustive `match`.
///
/// The reliable lane has two different grounds, and they must not be confused: an event either
/// changes the PROTECTION or status BEHAVIOUR, or is the only carrier of a
/// delta that the consumer cannot ask again about
/// (`GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`).
///
/// `EVENT-BAND-OVERFLOW-DROPS-SECURITY-EVENTS`: the enumeration without `_` is
/// deliberate. The former revision was a `matches!` with two names, and any new
/// variant silently landed in the droppable lane — that is how security
/// events got there, among them `ScreenPolicyReceived`, the **only** path by which a
/// peer switches on the screenshot ban: a dropped event means the ban is not
/// applied and not saved, that is, the protective control fails open.
/// A third party can fill the lane (announces go there too), so "the lane does not
/// overflow in practice" is not a premise. Now a new variant
/// **does not compile** until its author names its lane.
///
/// The name sits next to the lane, not in a separate table: two tables of 47 rows
/// would drift apart, and `Debug` must not be sent to the log — its fields include message bodies
/// and addresses.
fn event_band(ev: &NodeEvent) -> (Band, &'static str) {
    match ev {
        // Reliable — a loss changes the behaviour of protection or status, not the kind of UI.
        NodeEvent::SendReceipt { .. } => (Band::Reliable, "SendReceipt"),
        NodeEvent::BackgroundMessageSpooled { .. } => (Band::Reliable, "BackgroundMessageSpooled"),
        NodeEvent::SessionDesyncDetected { .. } => (Band::Reliable, "SessionDesyncDetected"),
        NodeEvent::ScreenPolicyReceived { .. } => (Band::Reliable, "ScreenPolicyReceived"),
        NodeEvent::RosterRemovedSelf { .. } => (Band::Reliable, "RosterRemovedSelf"),
        // Reliable: the event is the only carrier of the invite. The store is
        // not mutated before an explicit accept, so a dropped event could only
        // be recovered by the owner sending the invite again by hand.
        NodeEvent::RosterInviteReceived { .. } => (Band::Reliable, "RosterInviteReceived"),
        NodeEvent::GroupMemberRemoved { .. } => (Band::Reliable, "GroupMemberRemoved"),
        NodeEvent::GroupKicked { .. } => (Band::Reliable, "GroupKicked"),
        // Reliable: the only carrier of the refusal, and the app holds a wait
        // on it (a queued group name that would otherwise label the next group).
        NodeEvent::CommandRefused { .. } => (Band::Reliable, "CommandRefused"),
        // Reliable: sent once, and the banner it drops would otherwise stay
        // until the chat asks for a fresh roles snapshot.
        NodeEvent::GroupLivenessConfirmed { .. } => (Band::Reliable, "GroupLivenessConfirmed"),
        NodeEvent::GroupMemberBlockedReject { .. } => (Band::Reliable, "GroupMemberBlockedReject"),
        // Reliable — the delta changes the MIRROR of the group's roster at the consumer,
        // and there is nowhere for it to ask about the roster again: the roster has no snapshot
        // outwards (`refreshGroups` re-reads the local store, not the node). The blocklist
        // has a snapshot (`RequestGroupBlocklist`), but it only adds:
        // a skipped `GroupMemberUnblocked` cannot be fixed by it.
        // The enumerated list and its check — `every_group_mirror_delta_is_reliable`.
        NodeEvent::GroupCreated { .. } => (Band::Reliable, "GroupCreated"),
        // Reliable, same reasoning as `RosterInviteReceived`: this event is
        // the only carrier of the question, the node joins nothing until it
        // is answered, and the Welcome it refers to will not be sent again.
        // A dropped one leaves an invitation nobody can accept.
        NodeEvent::GroupInviteOffered { .. } => (Band::Reliable, "GroupInviteOffered"),
        NodeEvent::GroupMemberAdded { .. } => (Band::Reliable, "GroupMemberAdded"),
        // Reliable, same reasoning as `RosterInviteReceived`: this event is
        // the only carrier of the "Invited" → "In group" transition
        // (`GROUP-CONTROL-NO-APPLY-ACK` decision 2026-09-14) — a dropped
        // one strands the member on "Invited" until they manually retry.
        // Not in `group_mirror_deltas()`: it is a per-member status flag,
        // not a membership-set delta (that's already `GroupMemberAdded`).
        NodeEvent::GroupMemberJoinConfirmed { .. } => (Band::Reliable, "GroupMemberJoinConfirmed"),
        NodeEvent::GroupLeft { .. } => (Band::Reliable, "GroupLeft"),
        NodeEvent::GroupRoleChanged { .. } => (Band::Reliable, "GroupRoleChanged"),
        NodeEvent::GroupMemberBlocked { .. } => (Band::Reliable, "GroupMemberBlocked"),
        NodeEvent::GroupMemberUnblocked { .. } => (Band::Reliable, "GroupMemberUnblocked"),
        // Reliable (`LINK-PQ-UPGRADE` §9): the security outcome of I's own
        // attempt; its number is bounded by I's own schedule, so no third
        // party can fill the lane with it.
        NodeEvent::LinkPqUpgradeFailed { .. } => (Band::Reliable, "LinkPqUpgradeFailed"),
        // Droppable — on overflow of the lane they are lost; the UI will ask again
        // for the state itself or survive the skipped frame.
        NodeEvent::AnnounceReceived { .. } => (Band::Droppable, "AnnounceReceived"),
        NodeEvent::LxmfReceived { .. } => (Band::Droppable, "LxmfReceived"),
        NodeEvent::ChannelPostReceived { .. } => (Band::Droppable, "ChannelPostReceived"),
        NodeEvent::EditApplied { .. } => (Band::Droppable, "EditApplied"),
        NodeEvent::DeleteApplied { .. } => (Band::Droppable, "DeleteApplied"),
        NodeEvent::PeerConnected { .. } => (Band::Droppable, "PeerConnected"),
        NodeEvent::PeerDisconnected { .. } => (Band::Droppable, "PeerDisconnected"),
        NodeEvent::LinkEstablished { .. } => (Band::Droppable, "LinkEstablished"),
        NodeEvent::LinkIdentified { .. } => (Band::Droppable, "LinkIdentified"),
        // Droppable (`LINK-PQ-UPGRADE` §9): success repeats the counter
        // `link_pq_upgrade_ok`.
        NodeEvent::LinkPqUpgraded { .. } => (Band::Droppable, "LinkPqUpgraded"),
        // Droppable (§9): on R a foreign node chooses how many of these there
        // are, and the reliable lane is unbounded. R's numbers are counters.
        NodeEvent::LinkPqInboundUpgradeFailed { .. } => {
            (Band::Droppable, "LinkPqInboundUpgradeFailed")
        }
        NodeEvent::SecureSessionEstablished { .. } => (Band::Droppable, "SecureSessionEstablished"),
        NodeEvent::SecureSessionFailed { .. } => (Band::Droppable, "SecureSessionFailed"),
        NodeEvent::PqBundleBound { .. } => (Band::Droppable, "PqBundleBound"),
        NodeEvent::PqPrekeyBound { .. } => (Band::Droppable, "PqPrekeyBound"),
        NodeEvent::PqBundleFailed { .. } => (Band::Droppable, "PqBundleFailed"),
        NodeEvent::ResourceSendProgress { .. } => (Band::Droppable, "ResourceSendProgress"),
        NodeEvent::ResourceReceiveProgress { .. } => (Band::Droppable, "ResourceReceiveProgress"),
        NodeEvent::ReadReceiptApplied { .. } => (Band::Droppable, "ReadReceiptApplied"),
        NodeEvent::OutboxLxmfTimestampSet { .. } => (Band::Droppable, "OutboxLxmfTimestampSet"),
        NodeEvent::ReactionApplied { .. } => (Band::Droppable, "ReactionApplied"),
        NodeEvent::TypingReceived { .. } => (Band::Droppable, "TypingReceived"),
        NodeEvent::ScreenshotTaken { .. } => (Band::Droppable, "ScreenshotTaken"),
        NodeEvent::AvatarReceived { .. } => (Band::Droppable, "AvatarReceived"),
        NodeEvent::RosterMemberLeft { .. } => (Band::Droppable, "RosterMemberLeft"),
        NodeEvent::RosterMemberJoined { .. } => (Band::Droppable, "RosterMemberJoined"),
        NodeEvent::RosterMemberRemoved { .. } => (Band::Droppable, "RosterMemberRemoved"),
        NodeEvent::GroupMemberInviteFailed { .. } => (Band::Droppable, "GroupMemberInviteFailed"),
        // Droppable, and that is the point: it is an aggregate counter under
        // the list, re-sent with the next refusal. Putting a flood's own
        // by-product in the reliable lane would let the flood fill it.
        NodeEvent::GroupInvitesRefused { .. } => (Band::Droppable, "GroupInvitesRefused"),
        NodeEvent::GroupMessageReceived { .. } => (Band::Droppable, "GroupMessageReceived"),
        NodeEvent::GroupCommitApplied { .. } => (Band::Droppable, "GroupCommitApplied"),
        NodeEvent::GroupMemberRemoveFailed { .. } => (Band::Droppable, "GroupMemberRemoveFailed"),
        NodeEvent::GroupMemberLeft { .. } => (Band::Droppable, "GroupMemberLeft"),
        // Droppable: one per member per message, and a later status of the
        // same copy supersedes it; the counters keep the totals.
        NodeEvent::GroupCopyStatus { .. } => (Band::Droppable, "GroupCopyStatus"),
        NodeEvent::GroupRolesSnapshot { .. } => (Band::Droppable, "GroupRolesSnapshot"),
        NodeEvent::InviteTokenGenerated { .. } => (Band::Droppable, "InviteTokenGenerated"),
        NodeEvent::QrInviteAccepted { .. } => (Band::Droppable, "QrInviteAccepted"),
        NodeEvent::PropagationSyncState { .. } => (Band::Droppable, "PropagationSyncState"),
        // Droppable, same reasoning as `AnnounceReceived` right above it: this
        // is the same announce, emitted alongside it, and the node re-announces
        // periodically — a dropped one is refreshed by the node's next announce,
        // not lost for good.
        NodeEvent::PropagationNodeAnnounced { .. } => (Band::Droppable, "PropagationNodeAnnounced"),
        // Droppable for the same reason: the channel announces again.
        NodeEvent::ChannelAnnounced { .. } => (Band::Droppable, "ChannelAnnounced"),
        // Reliable: each answers a command of our own (at most
        // `MAX_CARD_FETCHES` fetches in flight), and nothing asks again.
        NodeEvent::ChannelCardFetched { .. } => (Band::Reliable, "ChannelCardFetched"),
        NodeEvent::ChannelCardFailed { .. } => (Band::Reliable, "ChannelCardFailed"),
        NodeEvent::ChannelHosted { .. } => (Band::Reliable, "ChannelHosted"),
        NodeEvent::ChannelHostRefused { .. } => (Band::Reliable, "ChannelHostRefused"),
        NodeEvent::ChannelPostPublished { .. } => (Band::Reliable, "ChannelPostPublished"),
        NodeEvent::ChannelPostRefused { .. } => (Band::Reliable, "ChannelPostRefused"),
        NodeEvent::ChannelPostsPulled { .. } => (Band::Reliable, "ChannelPostsPulled"),
        NodeEvent::ChannelPullFailed { .. } => (Band::Reliable, "ChannelPullFailed"),
        NodeEvent::ChannelPostArchived { .. } => (Band::Reliable, "ChannelPostArchived"),
        NodeEvent::ChannelArchiveFailed { .. } => (Band::Reliable, "ChannelArchiveFailed"),
        NodeEvent::ChannelCatalogFetched { .. } => (Band::Reliable, "ChannelCatalogFetched"),
        NodeEvent::ChannelCatalogFailed { .. } => (Band::Reliable, "ChannelCatalogFailed"),
        NodeEvent::ChannelJoined { .. } => (Band::Reliable, "ChannelJoined"),
        NodeEvent::ChannelJoinFailed { .. } => (Band::Reliable, "ChannelJoinFailed"),
        NodeEvent::ChannelKeyRotated { .. } => (Band::Reliable, "ChannelKeyRotated"),
        NodeEvent::ChannelReadersCounted { .. } => (Band::Reliable, "ChannelReadersCounted"),
        NodeEvent::ChannelReadersFailed { .. } => (Band::Reliable, "ChannelReadersFailed"),
        NodeEvent::ChannelMemberRemoveFailed { .. } => {
            (Band::Reliable, "ChannelMemberRemoveFailed")
        }
    }
}

/// Push an event into the sink, if there is one. Reliable events → the unbounded receipts
/// lane (never dropped); the rest → the bounded events lane with
/// `try_send` (overflow = warn + drop, the loop never blocks).
pub(super) fn emit(tx: &Option<EventSink>, ev: NodeEvent) {
    let Some(sink) = tx.as_ref() else { return };
    // PROD-OBS-CRASH Part 2: count by variant at a single choke point.
    // rx is counted before try_send ⇒ "received & processed", regardless of whether
    // the UI lane is full (an overflow then also yields dropped++).
    match &ev {
        NodeEvent::LxmfReceived { .. } => {
            sink.metrics.rx.fetch_add(1, Ordering::Relaxed);
        }
        NodeEvent::SendReceipt {
            status: SendStatus::Sending,
            ..
        } => {
            sink.metrics.tx.fetch_add(1, Ordering::Relaxed);
        }
        NodeEvent::SendReceipt {
            status: SendStatus::WaitingForPeer,
            ..
        } => {
            sink.metrics
                .offline_wait_surfaced
                .fetch_add(1, Ordering::Relaxed);
        }
        NodeEvent::BackgroundMessageSpooled { .. } => {
            sink.metrics.spooled.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
    let (band, kind) = event_band(&ev);
    if band == Band::Reliable {
        if let Some(receipts) = sink.receipts.as_ref() {
            // Unbounded: an error only if the receiver is closed (the consumer went away).
            if receipts.send(ev).is_err() {
                tracing::trace!("receipts_tx closed (consumer dropped receiver)");
            }
            return;
        }
        // no receipts lane (test/CLI) → best-effort into the events lane.
    }
    if let Err(e) = sink.events.try_send(ev) {
        match e {
            mpsc::error::TrySendError::Full(_) => {
                sink.metrics.dropped.fetch_add(1, Ordering::Relaxed);
                warn!(
                    event = kind,
                    "events_tx overflow — dropping NodeEvent (consumer is slow)"
                );
            }
            mpsc::error::TrySendError::Closed(_) => {
                tracing::trace!("events_tx closed (consumer dropped receiver)");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{emit, event_band, Band, EventSink};
    use crate::events::NodeEvent;
    use crate::node::Metrics;
    use min_identity::ADDRESS_LEN;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    /// TASK-271: the counters added since the ratchet was cut, each fed
    /// through its own `note_*` a distinct number of times, so a field wired
    /// to its neighbour's event reads the neighbour's number. The mechanisms
    /// behind the events are tested in their modules; this arm holds the last
    /// step, from the event to the field the snapshot shows.
    #[test]
    fn newer_counters_are_wired_to_their_own_fields() {
        use crate::bundle_relay::RelayCounter;
        use crate::catchup_hold::HoldEvictions;
        use crate::held_inbound::HoldOutcome;
        use crate::pair_intake::{PairCounter as C, PairRefusal as R};
        use crate::pair_proof::{Recorded, ResendCounter};
        use crate::pair_wait::WaitCounter;
        use min_ratchet::pair_registry::SenderTrust as T;

        let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(1);
        let metrics = Arc::new(Metrics::default());
        let sink = EventSink::test(events_tx).with_metrics(Arc::clone(&metrics));

        let pair = [
            C::Refused(R::TooOld),
            C::Refused(R::InFuture),
            C::Refused(R::Blocked),
            C::Refused(R::Collision),
            C::Refused(R::Older),
            C::Refused(R::Full),
            C::Evicted(T::Stranger),
            C::Evicted(T::CoMember),
            C::Evicted(T::Contact),
        ];
        for (i, counter) in pair.into_iter().enumerate() {
            for _ in 0..=i {
                sink.note_pair(counter);
            }
        }
        sink.note_bundle_relay(RelayCounter::CacheRefusedFull);
        sink.note_group_catchup_held_evicted(HoldEvictions {
            stranger: 1,
            share: 2,
            age: 3,
        });
        sink.note_group_catchup_held_expired_ttl(4);
        sink.note_group_catchup_held_expired_left(5);
        sink.note_bundle_wait(WaitCounter::CatchupTooLarge, 6);
        sink.note_group_frag_refused_full(7);
        sink.note_group_parked(true, 8);
        sink.note_group_parked(false, 9);
        sink.note_held_inbound_refused(HoldOutcome::RefusedForged);
        sink.note_resend(ResendCounter::DroppedMember, 10);
        sink.note_unproven(
            &Recorded {
                evicted: 11,
                evicted_bytes: 12,
                overflow: true,
            },
            0,
        );
        sink.note_ratchet_stale_sender();

        let s = metrics.snapshot();
        assert_eq!(
            [
                s.pair_refused_too_old,
                s.pair_refused_in_future,
                s.pair_refused_blocked,
                s.pair_id_collision,
                s.pair_refused_older,
                s.inbound_pair_refused_full,
                s.inbound_pair_evicted_stranger,
                s.inbound_pair_evicted_co_member,
                s.inbound_pair_evicted_contact,
            ],
            [1, 2, 3, 4, 5, 6, 7, 8, 9],
            "pair counters, in the order fed"
        );
        assert_eq!(s.bundle_cache_refused_full, 1);
        assert_eq!(
            (
                s.group_catchup_held_evicted_share,
                s.group_catchup_held_evicted_age,
                s.group_catchup_held_expired_ttl,
                s.group_catchup_held_expired_left,
                s.group_catchup_too_large,
                s.group_frag_refused_full,
                s.group_parked_on_node,
                s.group_park_lost,
            ),
            (2, 3, 4, 5, 6, 7, 8, 9)
        );
        assert_eq!(s.held_inbound_refused_forged, 1);
        assert_eq!(s.pair_resend_dropped_member, 10);
        assert_eq!(
            (
                s.pair_unproven_evicted,
                s.pair_unproven_evicted_bytes,
                s.pair_unproven_overflow,
            ),
            (11, 12, 1)
        );
        assert_eq!(s.ratchet_stale_sender, 1);
    }

    /// Protective variants, whose drop changes the BEHAVIOUR, not the kind of UI.
    /// Listed by name: "there are six of them" cannot be checked without names.
    fn protective_events() -> Vec<NodeEvent> {
        vec![
            NodeEvent::ScreenPolicyReceived {
                peer_hash: [0x11; ADDRESS_LEN],
                no_screenshot: true,
                no_forward: true,
            },
            NodeEvent::SessionDesyncDetected {
                peer_credential_pk: vec![0x22],
                own_epoch: 1,
                peer_epoch: 2,
            },
            NodeEvent::GroupKicked {
                group_id: b"g".to_vec(),
            },
            NodeEvent::GroupMemberRemoved {
                group_id: b"g".to_vec(),
                member_dest_hash: [0x33; ADDRESS_LEN],
                new_epoch: 2,
            },
            NodeEvent::RosterRemovedSelf {
                roster_id_hex: "ab".into(),
            },
            NodeEvent::GroupMemberBlockedReject {
                group_id: b"g".to_vec(),
                member_dest_hash: [0x44; ADDRESS_LEN],
            },
        ]
    }

    /// `EVENT-BAND-OVERFLOW-DROPS-SECURITY-EVENTS`: the bounded lane is stuffed to the
    /// brim (anyone can fill it — announces go there too), and a protective
    /// event must still get through rather than increment `metrics.dropped`.
    #[test]
    fn protective_events_survive_a_full_droppable_band() {
        for ev in protective_events() {
            let (_, kind) = event_band(&ev);
            // the events lane has capacity=1 and is already taken ⇒ any droppable is dropped.
            let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(1);
            let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
            let metrics = Arc::new(Metrics::default());
            let sink =
                Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

            // We fill the lane with foreign traffic and make sure it is
            // ACTUALLY full: the next droppable is already dropped.
            emit(
                &sink,
                NodeEvent::TypingReceived {
                    peer_hash: [0x55; ADDRESS_LEN],
                },
            );
            emit(
                &sink,
                NodeEvent::TypingReceived {
                    peer_hash: [0x55; ADDRESS_LEN],
                },
            );
            assert_eq!(
                metrics.snapshot().dropped,
                1,
                "execution proof: the band overflowed BEFORE the guard event"
            );

            emit(&sink, ev);
            let got = receipts_rx
                .try_recv()
                .unwrap_or_else(|e| panic!("{kind} did not arrive on the reliable band: {e:?}"));
            assert_eq!(event_band(&got).1, kind);
            assert_eq!(
                metrics.snapshot().dropped,
                1,
                "{kind} must not have incremented the drop counter"
            );
        }
    }

    /// A positive control: an ordinary event in the same scene IS ACTUALLY
    /// dropped. Without it the "green" above cannot be told from "the lane is not full".
    #[test]
    fn ordinary_event_is_still_dropped_when_band_is_full() {
        let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(1);
        let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let metrics = Arc::new(Metrics::default());
        let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

        for _ in 0..3 {
            emit(
                &sink,
                NodeEvent::TypingReceived {
                    peer_hash: [0x55; ADDRESS_LEN],
                },
            );
        }
        assert_eq!(metrics.snapshot().dropped, 2);
        assert!(
            receipts_rx.try_recv().is_err(),
            "a droppable event does not land in the reliable band"
        );
    }

    /// A barrier against the defect returning by another route: the lane of each variant
    /// is named explicitly, and the number of variants in the table matches the number of variants
    /// of the enumeration. The compiler holds the first (match without `_`); this arm holds
    /// the second: a name without a lane would not compile, but a lane without a name would.
    #[test]
    fn every_protective_event_is_reliable() {
        for ev in protective_events() {
            let (band, kind) = event_band(&ev);
            assert_eq!(band, Band::Reliable, "{kind} must be reliable");
        }
    }

    /// The capacity of the droppable lane in production — a mirror of `min-ffi::EVENTS_BUFFER`
    /// (`crates/min-ffi/src/lib.rs:86`). A literal, not an import: the dependency goes
    /// the other way (`min-ffi` → `min-node`). A divergence from that
    /// constant shows in the execution proof below — the lane will not fill
    /// at exactly this number, and the arm will go red on the proof, not on the subject.
    const PROD_EVENTS_BUFFER: usize = 256;

    /// Deltas that change the MIRROR of the group roster at the consumer, and for which
    /// there is nowhere to ask again. Listed by name — "there are eight of them" without names
    /// cannot be checked.
    ///
    /// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: the group roster in the UI is assembled
    /// ONLY from this stream. `refreshGroups`
    /// (`android/.../NodeViewModel.kt:601-616`) re-reads the local Kotlin
    /// `GroupStore`, not the node, and no FFI method "give me the group roster"
    /// exists at all. Roster objects do have one (`min-ffi/src/lib.rs:2782`
    /// `roster_members`), so `RosterMemberLeft`/`RosterMemberRemoved`
    /// are NOT included here: they are merely a tick "re-read", and the authority is in
    /// the re-reading. The blocklist has a snapshot, but it only adds, and a skipped
    /// unblock is not fixed by it — the reason sits next to the lane in `event_band`.
    ///     `GroupMemberLeft` and
    ///     `GroupCommitApplied` are not included either —
    ///     on the consumer side they are only a log line
    ///     (`NodeViewModel.kt:1671`, `:1611`), they do not touch the mirrors.
    fn group_mirror_deltas() -> Vec<NodeEvent> {
        let gid = b"g".to_vec();
        vec![
            NodeEvent::GroupCreated {
                group_id: gid.clone(),
                members: vec![[0x01; ADDRESS_LEN]],
                previous_membership: false,
            },
            NodeEvent::GroupMemberAdded {
                group_id: gid.clone(),
                member_dest_hash: [0x02; ADDRESS_LEN],
                new_epoch: 1,
            },
            NodeEvent::GroupMemberRemoved {
                group_id: gid.clone(),
                member_dest_hash: [0x02; ADDRESS_LEN],
                new_epoch: 2,
            },
            NodeEvent::GroupLeft {
                group_id: gid.clone(),
            },
            NodeEvent::GroupKicked {
                group_id: gid.clone(),
            },
            NodeEvent::GroupRoleChanged {
                group_id: gid.clone(),
                target_dest_hash: [0x03; ADDRESS_LEN],
                new_role: 1,
            },
            NodeEvent::GroupMemberBlocked {
                group_id: gid.clone(),
                member_dest_hash: [0x04; ADDRESS_LEN],
                inserted: true,
            },
            NodeEvent::GroupMemberUnblocked {
                group_id: gid,
                member_dest_hash: [0x04; ADDRESS_LEN],
                removed: true,
            },
        ]
    }

    /// The roster mirror, assembled exactly as the consumer assembles it
    /// (`android/.../GroupReducer.kt`): from deltas and from nowhere else.
    #[derive(Default, PartialEq, Eq, Debug)]
    struct GroupMirror {
        groups: BTreeSet<Vec<u8>>,
        members: BTreeSet<[u8; ADDRESS_LEN]>,
    }

    impl GroupMirror {
        fn apply(&mut self, ev: &NodeEvent) {
            match ev {
                NodeEvent::GroupCreated {
                    group_id, members, ..
                } => {
                    self.groups.insert(group_id.clone());
                    self.members.extend(members.iter().copied());
                }
                NodeEvent::GroupMemberAdded {
                    member_dest_hash, ..
                } => {
                    self.members.insert(*member_dest_hash);
                }
                NodeEvent::GroupMemberRemoved {
                    member_dest_hash, ..
                } => {
                    self.members.remove(member_dest_hash);
                }
                NodeEvent::GroupLeft { group_id } | NodeEvent::GroupKicked { group_id } => {
                    self.groups.remove(group_id);
                }
                _ => {}
            }
        }
    }

    fn is_mirror_delta(ev: &NodeEvent) -> bool {
        matches!(
            ev,
            NodeEvent::GroupCreated { .. }
                | NodeEvent::GroupMemberAdded { .. }
                | NodeEvent::GroupMemberRemoved { .. }
                | NodeEvent::GroupLeft { .. }
                | NodeEvent::GroupKicked { .. }
        )
    }

    fn announce(tag: u8) -> NodeEvent {
        NodeEvent::AnnounceReceived {
            destination_hash: [tag; ADDRESS_LEN],
            identity_hash: None,
            app_data: Vec::new(),
        }
    }

    /// A background episode: the owner created a group and invited two, then removed one.
    /// The truth after the episode — the group is known, with one member in it.
    fn background_episode() -> Vec<NodeEvent> {
        let gid = b"gid".to_vec();
        vec![
            NodeEvent::GroupCreated {
                group_id: gid.clone(),
                members: Vec::new(),
                previous_membership: false,
            },
            NodeEvent::GroupMemberAdded {
                group_id: gid.clone(),
                member_dest_hash: [0xa1; ADDRESS_LEN],
                new_epoch: 1,
            },
            NodeEvent::GroupMemberAdded {
                group_id: gid.clone(),
                member_dest_hash: [0xb2; ADDRESS_LEN],
                new_epoch: 2,
            },
            NodeEvent::GroupMemberRemoved {
                group_id: gid,
                member_dest_hash: [0xa1; ADDRESS_LEN],
                new_epoch: 3,
            },
        ]
    }

    /// `GROUP-ROSTER-MIRROR-DRIFTS-ON-BACKGROUND`: the lane is filled with foreign
    /// traffic (announces go there too, and the network sets the pace), after which
    /// a background episode of roster changes passes. The consumer's mirror must
    /// converge with the truth.
    ///
    /// What is measured is the DIVERGENCE of the mirror, not "is there a check in the code": before
    /// the cure, 1 delta of 4 arrived (the only reliable one — the removal), and
    /// the mirror showed emptiness where the truth was "group + one member", that
    /// is, the consumer saw a correct removal of a member about whom
    /// it never learned.
    #[test]
    #[allow(clippy::print_stdout)] // measuring-hands convention: config.rs:1425, stamp.rs:189
    fn group_mirror_deltas_survive_a_full_droppable_band() {
        let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(PROD_EVENTS_BUFFER);
        let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let metrics = Arc::new(Metrics::default());
        let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

        for i in 0..PROD_EVENTS_BUFFER {
            emit(&sink, announce(i as u8));
        }
        assert_eq!(
            metrics.snapshot().dropped,
            0,
            "execution proof: the band overflowed BEFORE {PROD_EVENTS_BUFFER} — the capacity in \
                min-ffi diverged from this arm's constant"
        );
        emit(&sink, announce(0xff));
        assert_eq!(
            metrics.snapshot().dropped,
            1,
            "execution proof: the band was not full BEFORE the episode; zeros below must not be \
                read"
        );
        let dropped_before = metrics.snapshot().dropped;

        let episode = background_episode();
        let episode_len = episode.len();
        let mut truth = GroupMirror::default();
        for ev in &episode {
            truth.apply(ev);
        }
        for ev in episode {
            emit(&sink, ev);
        }

        // We drain BOTH lanes, as the FFI does (`min-ffi/src/lib.rs:3857`,
        // biased in favour of reliable): the mirror is assembled from what arrived.
        let mut mirror = GroupMirror::default();
        let mut delivered = 0usize;
        while let Ok(ev) = receipts_rx.try_recv() {
            if is_mirror_delta(&ev) {
                delivered += 1;
            }
            mirror.apply(&ev);
        }
        while let Ok(ev) = events_rx.try_recv() {
            if is_mirror_delta(&ev) {
                delivered += 1;
            }
            mirror.apply(&ev);
        }

        let dropped_after = metrics.snapshot().dropped;
        println!(
            "deltas in episode={episode_len} delivered={delivered}; dropped \
                before={dropped_before} after={dropped_after}; mirror={mirror:?}; \
                truth={truth:?}"
        );

        assert_eq!(
            delivered, episode_len,
            "roster deltas lost on a clogged band"
        );
        assert_eq!(
            dropped_after, dropped_before,
            "the episode incremented the drop counter — some deltas went to the droppable band"
        );
        assert_eq!(mirror, truth, "roster mirror diverged from the truth");
    }

    /// The second way to diverge — the **order**, not the loss, and the lane at
    /// that point is not even full.
    ///
    /// Before the cure, `GroupMemberAdded` lived in the droppable lane, and
    /// `GroupMemberRemoved` in the reliable one, and the FFI drains the lanes with bias
    /// in favour of reliable (`min-ffi/src/lib.rs:3872`). The pair "added, then
    /// removed" arrived at the consumer REVERSED: the removal was applied to the
    /// mirror, which did not yet know the member (no-op), and right after came
    /// the addition — and the member stayed in the mirror forever. A measurement: the mirror
    /// `{a1}` against the truth `{}`. The cure puts both deltas into one lane, which
    /// restores the order between them.
    #[test]
    #[allow(clippy::print_stdout)] // measuring-hands convention: config.rs:1425, stamp.rs:189
    fn add_and_remove_of_one_member_keep_their_order() {
        let (events_tx, mut events_rx) = mpsc::channel::<NodeEvent>(PROD_EVENTS_BUFFER);
        let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let metrics = Arc::new(Metrics::default());
        let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

        let gid = b"gid".to_vec();
        let member = [0xa1; ADDRESS_LEN];
        emit(
            &sink,
            NodeEvent::GroupMemberAdded {
                group_id: gid.clone(),
                member_dest_hash: member,
                new_epoch: 1,
            },
        );
        emit(
            &sink,
            NodeEvent::GroupMemberRemoved {
                group_id: gid,
                member_dest_hash: member,
                new_epoch: 2,
            },
        );

        let mut mirror = GroupMirror::default();
        let mut seen = 0usize;
        while let Ok(ev) = receipts_rx.try_recv() {
            seen += 1;
            mirror.apply(&ev);
        }
        while let Ok(ev) = events_rx.try_recv() {
            seen += 1;
            mirror.apply(&ev);
        }
        println!("order: seen={seen} mirror={mirror:?}");

        assert_eq!(
            metrics.snapshot().dropped,
            0,
            "execution proof: the band is NOT full — the arm's subject is order, not loss"
        );
        assert_eq!(
            seen, 2,
            "execution proof: both deltas arrived, not just one"
        );
        assert!(
            mirror.members.is_empty(),
            "removal applied before addition: mirror={mirror:?}"
        );
    }

    /// A barrier against the defect returning by another route — the mirror
    /// `every_protective_event_is_reliable`: the lane of each mirror delta is
    /// named explicitly. The compiler holds "the variant must be in the table"
    /// (`match` without `_`); this arm holds "the delta must be reliable".
    /// `LINK-PQ-UPGRADE` §9: I's own failure is reliable, R's failure and the
    /// success are droppable. Counterfactual 16 swaps the two failure lanes.
    #[test]
    fn link_pq_events_ride_their_lanes() {
        use crate::link_pq::LinkPqFailure;
        let lanes = [
            (
                NodeEvent::LinkPqUpgradeFailed {
                    dest_hash: [0x66; ADDRESS_LEN],
                    link_id: Some([0x67; 16]),
                    reason: LinkPqFailure::BadResponderSig,
                },
                Band::Reliable,
            ),
            (
                NodeEvent::LinkPqInboundUpgradeFailed {
                    link_id: [0x68; 16],
                    reason: LinkPqFailure::BudgetAnon,
                },
                Band::Droppable,
            ),
            (
                NodeEvent::LinkPqUpgraded {
                    link_id: [0x69; 16],
                    peer: [0x6A; ADDRESS_LEN],
                },
                Band::Droppable,
            ),
        ];
        for (ev, want) in lanes {
            let (band, kind) = event_band(&ev);
            assert_eq!(band, want, "{kind}");
        }
    }

    #[test]
    fn every_group_mirror_delta_is_reliable() {
        for ev in group_mirror_deltas() {
            let (band, kind) = event_band(&ev);
            assert_eq!(
                band,
                Band::Reliable,
                "{kind} changes the roster mirror, and the consumer has nowhere to re-ask the \
                    roster"
            );
        }
    }
}
