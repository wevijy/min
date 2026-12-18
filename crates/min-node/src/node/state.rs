// SPDX-License-Identifier: Apache-2.0
//! The state `node_loop` owns: `NodeLoopState` and its per-concern parts,
//! the loop environment it passes to the arms, and the loop timers.
//! Moved out of `node.rs` verbatim (TASK-322).

use super::*;
use rand::rngs::StdRng;
use rand::SeedableRng;

/// NODE-LOOP-IS-THE-ONLY-HUB, phase 1: mutable state that lives across every
/// `node_loop` iteration and is threaded into the helper functions below it.
/// Pure field-access consolidation (Stage 1) — no behavior change, no helper
/// signature changed yet (that is Stage 2). Excludes the ~13 `tokio::time::
/// Interval` timers and `commands` (each touched by exactly one `select!`
/// arm, no benefit to moving them).
pub(super) struct NodeLoopState {
    pub(super) paths: PathState,
    pub(super) group_registry: crate::group::session::GroupRegistry,
    pub(super) store: min_store::Store,
    pub(super) link_registry: LinkRegistry,
    pub(super) ratchet_registry: RatchetRegistry,
    pub(super) resources: ResourceState,
    pub(super) propagation: PropagationState,
    pub(super) pending_ratchet_links: HashMap<[u8; min_packet::LINK_ID_LEN], PendingRatchetLink>,
    pub(super) pq_link_state: crate::pq_link::PqLinkState,
    pub(super) relay: RelayState<TransportAddr>,
    pub(super) announce: AnnounceState,
    pub(super) nonce_tracker: crate::nonce_cache::NonceTracker,
    pub(super) bundles: BundleState,
    pub(super) holds: HoldState,
    pub(super) delivery: DeliveryState,
    pub(super) device: DeviceState,
    /// `LINK-PQ-UPGRADE`: pending requests, stage crypto and R's budgets.
    pub(super) link_pq: crate::link::pq::LinkPqEngine,
    /// `LINK-PQ-ALL-LEGS`: the client legs waiting for their Links to become
    /// post-quantum — what each one will do, and nothing it may do before.
    pub(super) client_legs: crate::client_channel::ClientLegs,
    /// TASK-333: the files this node pulls, by the Link that carries each.
    pub(super) file_pulls: crate::file_pull::FilePulls,
    /// TASK-336: the files this node uploads to a propagation node, by the
    /// Link that carries each.
    pub(super) file_uploads: crate::file_put::FileUploads,
    /// TASK-336: as a propagation node, the segment each upload Link was
    /// told to send.
    pub(super) pn_uploads: crate::file_put::PnUploads,
    /// `CHANNEL-S1`: hosted channels and card fetches.
    pub(super) channels: channel::Channels,
    /// TASK-170: pair secrets both ways and their deferred sidecar write.
    pub(super) pairs: crate::pair::store::NodePairs,
    /// TASK-598: the rendezvous addresses listened on and sought.
    pub(super) rendezvous: crate::rendezvous::Rendezvous,
    /// TASK-619: the own profile to contacts over the pair.
    pub(super) profile_push: super::profile_push::ProfilePush,
    /// TASK-402: this node's full profile photo and its contacts'.
    pub(super) photos: super::photo::Photos,
    /// TASK-593: the "is a contact next to me" exchanges with neighbours.
    pub(super) nearby: super::nearby::Nearby,
    /// TASK-657: this node's visible window, if one is open.
    pub(super) visible: super::visible::Visible,
    /// TASK-812: how the data packet being handled reached the node — its
    /// interface and header hops. Set by the dispatch of one inbound data
    /// packet and cleared after it, so only a message that packet delivers
    /// is stamped with it; `None` between packets.
    pub(super) arrival: Option<min_store::inbox::Arrival>,
}

/// TASK-812: the arrival of a packet heard from `from` with `hops` in its header.
pub(super) fn arrival_of(from: &TransportAddr, hops: u8) -> min_store::inbox::Arrival {
    use min_store::inbox::ArrivalLink;
    let link = match from {
        TransportAddr::Ble(_) => ArrivalLink::Ble,
        TransportAddr::Udp { .. } => ArrivalLink::Wifi,
        TransportAddr::Tcp(_) => ArrivalLink::Tcp,
    };
    min_store::inbox::Arrival {
        link,
        hops,
        mail_node: false,
    }
}

/// Paths: the table, the resolves in flight, the answers we owe.
pub(super) struct PathState {
    pub(super) path_table: PathTable,
    pub(super) pending_path: HashMap<[u8; ADDRESS_LEN], PendingResolve>,
    pub(super) pending_path_answers: HashMap<[u8; ADDRESS_LEN], OwedPathAnswer>,
    /// TASK-767: the generator of the path-request retry jitter, see
    /// [`path_retry_rng`].
    pub(super) retry_rng: StdRng,
}

/// PKT-F15 / TASK-609: an answer we owe from our table — when it is due and
/// the neighbours who asked. It goes to each of them (`send_to`), not to
/// every neighbour: a bystander must not hear which addresses this node
/// knows a path to, a rendezvous address above all (plan §0.1 П10).
pub(super) struct OwedPathAnswer {
    pub(super) due: std::time::Instant,
    pub(super) askers: Vec<TransportAddr>,
}

/// Resource transfers: per-Link contexts, the receive budget, tracked uploads.
pub(super) struct ResourceState {
    pub(super) resource_links: HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
    pub(super) resource_budget: crate::resource_budget::GlobalRxBudget,
    pub(super) tracked_uploads: HashMap<[u8; min_packet::LINK_ID_LEN], TrackedUpload>,
}

impl ResourceState {
    /// TASK-437: whether some Link receives a Resource now — the receivers'
    /// fine watchdog runs only then.
    pub(super) fn is_receiving(&self) -> bool {
        self.resource_links.values().any(|r| r.is_receiving())
    }
}

/// Propagation: mailbox sync with our node, and peer sync between nodes.
pub(super) struct PropagationState {
    pub(super) sync_links: HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState>,
    /// `BOOT-SYNC-FAILURE-NEVER-RETRIED`: whether a mailbox sync is still owed.
    pub(super) sync_debt: crate::sync_debt::SyncDebt,
    pub(super) propagation_throttle: crate::propagation::PropagationThrottle,
    /// The start-of-session path request to our propagation node was sent
    /// (`recv_announce::request_node_path_at_start`).
    pub(super) node_path_requested: bool,
    /// `PROP-PEER-PQ-CHANNEL`: the boundary to the peers — which peer has a
    /// session, and what is held for one that has not.
    pub(super) peer_channels: crate::peer_channel::PeerChannels,
    /// `PROP-PEER-SYNC-ABSENT` layer 2: the neighbours the operator allowed
    /// this node to sync with. Built once at start from the config, and from
    /// `PROP-PEER-SYNC-DRIVER` on it lives here rather than in a local — the
    /// tick, the card arm and side B's admission all read it.
    pub(super) peer_table: crate::propagation::peer::PeerTable,
    /// `PROP-PEER-SYNC-DRIVER`: side A's rounds — a page per peer and where
    /// it stands.
    pub(super) peer_rounds: crate::peer_sync::PeerRounds,
    /// `PROP-PEER-SYNC-DRIVER` (decision F4(b)): which peer an envelope came
    /// from, in memory only, so it is not offered back to it.
    pub(super) peer_origins: crate::peer_sync::PeerOrigins,
    /// TASK-279: the proof-of-work stamps being worked off the loop.
    pub(super) stamps: stamp_work::StampWork,
}

/// Announces: rate limits, verify budget, held announces, our app data.
pub(super) struct AnnounceState {
    pub(super) announce_limiter: AnnounceRateLimiter,
    pub(super) announce_per_source_rl: IncomingPerSourceLimiter,
    pub(super) announce_verify_budget: AnnounceVerifyBudget,
    pub(super) held_announces: crate::announce_hold::HeldAnnounces,
    pub(super) path_answer_rl: IncomingPerSourceLimiter,
    pub(super) announce_app_data: Vec<u8>,
    /// TASK-395: when each neighbour last got our card on meeting.
    pub(super) neighbour_announces: super::neighbour_announce::NeighbourAnnounces,
    /// TASK-464: the announce lines the bug-report journal takes.
    pub(super) diag: super::announce_diag::AnnounceDiag,
}

/// PQ bundles: pulls in flight, what was served, the relay and serve budgets.
pub(super) struct BundleState {
    pub(super) bundle_pulls: HashMap<[u8; min_packet::LINK_ID_LEN], BundlePull>,
    /// `ANNOUNCE-A3b`: "this bundle on this Link has already been handed out".
    ///
    /// The key is the triple `(Link, REQUESTED ADDRESS, part)`, and the address in
    /// it appeared as the tail of `PROP-PEER-KEY-FROM-BUNDLE`: one identity has two
    /// addresses (delivery and storage), one and the same node answers for both,
    /// and the pair `(Link, part)` silently swallowed the second request for part
    /// A under the other address. The asker got nothing and waited for a timeout.
    pub(super) bundle_served:
        std::collections::HashSet<([u8; min_packet::LINK_ID_LEN], [u8; ADDRESS_LEN], u8)>,
    /// TASK-170 §3.0 step 4c: this node's own bundle for the push onto its
    /// storage node, and what each node was pushed.
    pub(super) bundle_relay: crate::bundle_relay::RelayState,
    /// TASK-170 §3.0 step 4c-3: what this node answered about bundles in
    /// the current serve window.
    pub(super) bundle_serve: crate::bundle_serve::ServeBudget,
}

/// `ANNOUNCE-A5` holds: sends and inbound waiting for a sender's bundle.
pub(super) struct HoldState {
    pub(super) awaiting_sender_bundle: crate::held_inbound::HeldInbound,
    pub(super) held_driven_at: tokio::time::Instant,
    pub(super) blocked_sends: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
    pub(super) blocked_since: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
}

/// Delivery: the backlog, retries, the kick, secure sessions being set up.
pub(super) struct DeliveryState {
    pub(super) delivery_backlog: std::collections::HashSet<[u8; ADDRESS_LEN]>,
    /// §16.4 D4: recipients whose delivery upgrade failed, and the pause the
    /// backlog tick keeps before trying them again. The recipient's announce
    /// and its next successful upgrade clear the entry.
    pub(super) delivery_retry: HashMap<[u8; ADDRESS_LEN], crate::client_channel::DeliveryRetry>,
    pub(super) pending_secure_establish: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
    pub(super) pending_secure_send: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>>,
    pub(super) delivery_kick: bool,
    /// TASK-352: delivery ACKs held for [`super::delivery::ACK_BATCH_WINDOW`],
    /// so a burst of texts is ACKed with one frame per peer.
    pub(super) ack_batch: Vec<([u8; ADDRESS_LEN], [u8; min_lxmf::DELIVERY_ACK_LEN])>,
    /// When [`Self::ack_batch`] goes out; `None` while it is empty.
    pub(super) ack_flush_at: Option<tokio::time::Instant>,
    /// TASK-766: the generator of the delivery backoff's jitter, see
    /// [`delivery_backoff_rng`].
    pub(super) backoff_rng: StdRng,
    /// TASK-379: the wire timestamps of the messages a user composes.
    pub(super) wire_clock: WireClock,
    /// TASK-418: the last read cursor sent to each peer, until the peer's
    /// next announce. A read receipt has no ACK and no retry; one sent with
    /// no path, or to a peer out of reach, goes again when the peer is back.
    pub(super) read_receipts_owed: HashMap<[u8; ADDRESS_LEN], f64>,
    /// TASK-426: the stamps of the peer's voice notes this node said it
    /// heard, until the peer's next announce — as [`Self::read_receipts_owed`],
    /// but a list: each voice is named, none covers another.
    pub(super) heard_receipts_owed: HashMap<[u8; ADDRESS_LEN], Vec<f64>>,
    /// TASK-835: a pair bug-report request asked with no path to the peer,
    /// by peer, its code: it waits as a message does and goes when a path
    /// is there ([`super::command::send_owed_diag_pairs`]). The latest ask
    /// of a peer replaces an earlier one still waiting.
    pub(super) diag_pairs_owed: HashMap<[u8; ADDRESS_LEN], [u8; min_lxmf::DIAG_PAIR_CODE_LEN]>,
    /// TASK-610: when a new neighbour last pulled the waiting rows forward
    /// ([`super::delivery::redrive_for_new_neighbour`]).
    pub(super) neighbour_redrive_at: Option<tokio::time::Instant>,
    /// TASK-592: the neighbour arrival ([`Self::neighbour_redrive_at`]) the
    /// contacts owed a receipt were last asked after
    /// ([`super::ticks::seek_owed_receipts`]).
    pub(super) owed_receipts_asked_at: Option<tokio::time::Instant>,
    /// TASK-592: when a receipt last went live to each peer on a path this
    /// node held. A rendezvous answer of the peer inside
    /// [`OWED_RECEIPT_REACH_WINDOW`] of it says the peer was in reach for
    /// that packet, and what is owed is not sent again.
    pub(super) receipt_sent_live_at: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
    /// TASK-712: peers whose secure session this node took off a Link it
    /// gave up for dead (`ratchet_link::relink_through`), with that Link,
    /// until the restore-Link resumes the session
    /// ([`super::delivery::redrive_sent_on_replaced_link`]) or a new one is
    /// established.
    pub(super) relinked_from: HashMap<[u8; ADDRESS_LEN], [u8; min_packet::LINK_ID_LEN]>,
}

/// TASK-592: how soon after a live receipt a rendezvous answer of its peer
/// counts as "in reach when it went" rather than "back from away". The
/// receipt's own path request is answered inside it; a peer that returns
/// inside it after missing the packet loses that receipt until the next.
pub(super) const OWED_RECEIPT_REACH_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);

/// TASK-379: one step of [`WireClock`], the clock's own resolution.
const WIRE_TS_STEP_SECS: f64 = 0.001;

/// TASK-379: the source of the LXMF timestamp of a message a user composes.
///
/// The timestamp is in the message's hash. One content to one peer composed
/// twice within a millisecond was one message twice: the receiver kept the
/// first and dropped the rest as duplicates, and every proof closed only the
/// newest outbox row, so the older ones were resent until the queue's TTL.
/// Each stamp is past the previous one, so two messages of this node never
/// share one. A resend keeps the stamp its message was built with.
#[derive(Default)]
pub(super) struct WireClock {
    last: f64,
}

impl WireClock {
    /// The clock, or a step past the previous stamp if the clock has not
    /// moved past it.
    pub(super) fn next(&mut self, clock: Clock) -> f64 {
        let stamp = clock.unix_secs_f64().max(self.last + WIRE_TS_STEP_SECS);
        self.last = stamp;
        stamp
    }

    /// [`Self::next`] in milliseconds: the stamp of a group message
    /// (`msg_ts_ms`), which a member's dedup keys with the body.
    pub(super) fn next_ms(&mut self, clock: Clock) -> i64 {
        (self.next(clock) * 1000.0).round() as i64
    }
}

/// Device settings set by commands: background modes, power, profile status.
pub(super) struct DeviceState {
    pub(super) background_delivery: bool,
    pub(super) background_resend: bool,
    /// `TRANSPORT-BATTERY-AWARE`: gentle-relay power state. Mutated only by
    /// `NodeCommand::SetPowerState` (mirror `background_delivery`), read
    /// only by the relay gate (`power::relay_egress`).
    pub(super) power_state: crate::power::PowerState,
    pub(super) profile_status: String,
    /// TASK-332: the device's file limits, set by
    /// `NodeCommand::SetFileLimits`; defaults until Android pushes its own.
    pub(super) file_limits: crate::file_policy::FileLimits,
}

/// What `node_loop` hands its arm handlers besides `NodeLoopState`: fixed
/// for the life of the loop. The transport is not here — its `recv` holds
/// `&mut` in the loop's `select!`, so handlers take it as `&T` beside this.
#[derive(Clone, Copy)]
pub(super) struct LoopEnv<'a> {
    pub(super) clock: Clock,
    pub(super) config: &'a Config,
    pub(super) delivery_policy: DeliveryPolicy,
    pub(super) identity_name: &'a str,
    pub(super) me: &'a Arc<PrivateIdentity>,
    pub(super) my_lxmf_dest: &'a Destination,
    pub(super) my_propagation_dest: &'a Option<Destination>,
    pub(super) pathfinder_cfg: &'a PathfinderConfig,
    pub(super) legacy_offline_dk: &'a min_ratchet::pqxdh::OfflineDecapKey,
    pub(super) propagation_gate: &'a crate::propagation::PropagationGate,
    pub(super) events_tx: &'a Option<EventSink>,
}

/// How often the nonce tracker is flushed to `nonce_journal` and GC-ed.
const NONCE_PERSIST_TICK: Duration = Duration::from_millis(500);
/// How often the store is swept: proofs, propagation queue, prekey intents, retention.
const PROOF_GC_TICK: Duration = Duration::from_secs(60);
/// How often pending invites and group fan-outs are retried or expired.
const GROUP_PENDING_TICK: Duration = Duration::from_secs(60);
/// How far each self-announce may slide either way, as a percentage of the
/// configured interval (`BLE-CROWD-COLLISIONS`). A plain `Interval` kept every
/// node that started together on the same instant for good, and a crowd on one
/// medium collided on every tick: at 20 nodes `announce_storm` lost 25 % of
/// receptions on BLE and 70 % at 50 kbit/s with the air ~0 % busy.
pub(super) const SELF_ANNOUNCE_JITTER_PERCENT: u64 = 10;

/// The window the node's first self-announce is drawn from (`ANNOUNCE-START-WINDOW`).
/// Nodes that start together (a crowd switched on, a shared Doze wake-up) sent
/// the first announce in the same instant, and with the per-tick shift in place
/// that first round was the whole remaining collision rate: `announce_storm`, 20
/// nodes, 240 s, 3 seeds — 8.2 % → 0.0 % on BLE, 23.4 % → 0.0 % at 50 kbit/s
/// (TASK-369). Two seconds stays well under the first contact a user waits for.
pub(super) const SELF_ANNOUNCE_START_WINDOW: Duration = Duration::from_secs(2);

/// The configured interval of the node's own announce.
pub(super) fn self_announce_interval(config: &Config) -> Duration {
    Duration::from_secs(config.announce.self_interval_secs)
}

/// The widest a self-announce may slide either way, in milliseconds.
fn self_announce_jitter_ms(interval: Duration) -> u64 {
    interval.as_millis() as u64 * SELF_ANNOUNCE_JITTER_PERCENT / 100
}

/// One interval of the self-announce, shifted by `roll_ms`.
///
/// `roll_ms` is drawn over `0..=2×jitter`, so the interval lands in
/// `base ± jitter`; a draw outside the span is clamped, as in
/// `peer_sync::tick_interval_ms`.
pub(super) fn self_announce_next_ms(interval: Duration, roll_ms: u64) -> u64 {
    let jitter = self_announce_jitter_ms(interval);
    interval.as_millis() as u64 - jitter + roll_ms.min(2 * jitter)
}

/// The generator of the self-announce shift. A seed from the config makes the
/// shift reproducible (the simulator derives one per node from the scene seed:
/// its time is virtual, and an unseeded draw would make every scene's timing
/// differ from run to run); without one the node draws from the OS.
pub(super) fn self_announce_rng(config: &Config) -> StdRng {
    match config.announce.jitter_seed {
        Some(seed) => StdRng::seed_from_u64(seed),
        None => StdRng::from_rng(&mut rand::rng()),
    }
}

/// TASK-766: the generator of the delivery backoff's jitter. A seed from the
/// config makes the retries of a simulated scene reproducible (an unseeded
/// draw was the main source of the spread between runs of one seed); without
/// one the node draws from the OS.
pub(super) fn delivery_backoff_rng(config: &Config) -> StdRng {
    match config.outbox.backoff_seed {
        Some(seed) => StdRng::seed_from_u64(seed),
        None => StdRng::from_rng(&mut rand::rng()),
    }
}

/// TASK-767: the generator of the path-request retry jitter. A seed from the
/// config makes a simulated scene's retries reproducible; without one the
/// node draws from the OS, as before.
pub(super) fn path_retry_rng(config: &Config) -> StdRng {
    match config.pathfinder.retry_jitter_seed {
        Some(seed) => StdRng::seed_from_u64(seed),
        None => StdRng::from_rng(&mut rand::rng()),
    }
}

/// TASK-767: the generator of the peer-sync tick shift. A seed from the
/// config makes a simulated scene's rounds reproducible; without one the
/// node draws from the OS, as decision F3(c) asks.
pub(super) fn peer_sync_rng(config: &Config) -> StdRng {
    match config.propagation.peer_sync_seed {
        Some(seed) => StdRng::seed_from_u64(seed),
        None => StdRng::from_rng(&mut rand::rng()),
    }
}

/// The deadline of the next self-announce.
pub(super) fn next_self_announce_at(interval: Duration, rng: &mut StdRng) -> tokio::time::Instant {
    let roll = self_announce_roll(rng, 2 * self_announce_jitter_ms(interval));
    tokio::time::Instant::now() + Duration::from_millis(self_announce_next_ms(interval, roll))
}

/// The delay of the first self-announce, `roll_ms` clamped to the start window.
pub(super) fn self_announce_first_ms(roll_ms: u64) -> u64 {
    roll_ms.min(SELF_ANNOUNCE_START_WINDOW.as_millis() as u64)
}

/// A draw of the first self-announce delay over `0..=window`, in milliseconds.
pub(super) fn self_announce_first_roll(rng: &mut StdRng) -> u64 {
    self_announce_first_ms(self_announce_roll(
        rng,
        SELF_ANNOUNCE_START_WINDOW.as_millis() as u64,
    ))
}

fn self_announce_roll(rng: &mut StdRng, span_ms: u64) -> u64 {
    use rand::RngExt;
    rng.random_range(0..=span_ms)
}

/// The timers of `node_loop`'s `select!`. Where an arm must not fire at
/// once, its first tick is consumed here.
pub(super) struct LoopTimers {
    pub(super) announce_at: tokio::time::Instant,
    pub(super) announce_rng: StdRng,
    pub(super) watchdog_tick: tokio::time::Interval,
    pub(super) resource_watchdog_tick: tokio::time::Interval,
    pub(super) resource_rx_check_tick: tokio::time::Interval,
    pub(super) path_gc_tick: tokio::time::Interval,
    pub(super) outbox_tick: tokio::time::Interval,
    pub(super) proof_gc_tick: tokio::time::Interval,
    pub(super) held_announce_tick: tokio::time::Interval,
    pub(super) peer_sync_at: tokio::time::Instant,
    /// TASK-767: the generator of the peer-sync tick shift, see
    /// [`peer_sync_rng`].
    pub(super) peer_sync_rng: StdRng,
    pub(super) ephemeral_tick: tokio::time::Interval,
    pub(super) prekey_rotation_tick: tokio::time::Interval,
    pub(super) nonce_persist_tick: tokio::time::Interval,
    pub(super) group_pending_tick: tokio::time::Interval,
    pub(super) kp_req_retry_tick: tokio::time::Interval,
    pub(super) blocked_pull_tick: tokio::time::Interval,
    pub(super) path_retry_tick: tokio::time::Interval,
    pub(super) secure_flush_tick: tokio::time::Interval,
}

impl LoopTimers {
    pub(super) async fn start(config: &Config) -> Self {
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
        //
        // `BLE-CROWD-COLLISIONS`: a moving deadline with a random shift instead of
        // an `Interval`, see [`SELF_ANNOUNCE_JITTER_PERCENT`]. The first announce
        // goes at a random moment of [`SELF_ANNOUNCE_START_WINDOW`]. A delayed one
        // used to refuse a first contact whose PQ upgrade came before the
        // sender's announce; TASK-365 fixed that.
        let mut announce_rng = self_announce_rng(config);
        let announce_at = tokio::time::Instant::now()
            + Duration::from_millis(self_announce_first_roll(&mut announce_rng));
        let watchdog_tick = tokio::time::interval(WATCHDOG_MAX_SLEEP);

        // PKT-F7: the Resource watchdog is a SEPARATE timer (see the docs at
        // [`RESOURCE_WATCHDOG_PERIOD`]). Both RNS constants were transcribed, but only one
        // loop was set up, at the Link's 5 s.
        let resource_watchdog_tick = tokio::time::interval(RESOURCE_WATCHDOG_PERIOD);
        // TASK-437: polled only while a Resource is received; a tick missed
        // meanwhile is skipped, not burst.
        let mut resource_rx_check_tick = tokio::time::interval(RESOURCE_RX_CHECK_PERIOD);
        resource_rx_check_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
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
        // shift, so it is a moving deadline rather than an `Interval`. A shipped
        // node draws it from the OS: a predictable tick is what an observer
        // correlates against the uploads it sees. TASK-767: the simulator seeds
        // it from the scene ([`peer_sync_rng`]), so one seed gives one timing.
        let mut peer_sync_rng = peer_sync_rng(config);
        let peer_sync_at = tokio::time::Instant::now()
            + Duration::from_millis(crate::peer_sync::tick_interval_ms(peer_sync_roll(
                &mut peer_sync_rng,
            )));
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
            announce_at,
            announce_rng,
            watchdog_tick,
            resource_watchdog_tick,
            resource_rx_check_tick,
            path_gc_tick,
            outbox_tick,
            proof_gc_tick,
            held_announce_tick,
            peer_sync_at,
            peer_sync_rng,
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

#[cfg(test)]
mod tests;
