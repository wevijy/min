// SPDX-License-Identifier: Apache-2.0
//! Unit tests of `node.rs`.
//!
//! Moved out of `node.rs` unchanged: the file was 19567 lines, of which 3373 —
//! tests. `use super::*` below is needed so that the 11 `use super::…` declarations
//! inside the moved modules keep meaning `node`, and not `node::tests`.

use super::*;

/// TASK-170 §8: the seed of a scene's pair from `from` to `to`. Since step 6
/// a send reaches a peer only under a pair; a scene about something else
/// pairs its nodes up front, as after a transfer and its ack, with a seed
/// both sides derive from the two addresses. Not secret: a test fixture.
fn scene_pair_seed(
    from: &[u8; ADDRESS_LEN],
    to: &[u8; ADDRESS_LEN],
) -> Zeroizing<[u8; min_crypto::pair_envelope::PAIR_SEED_LEN]> {
    let mut seed = Zeroizing::new([0u8; min_crypto::pair_envelope::PAIR_SEED_LEN]);
    seed[..16].copy_from_slice(&from[..16]);
    seed[16..].copy_from_slice(&to[..16]);
    seed
}

/// Record in `pairs` the scene's confirmed pair from `from` to `to`,
/// established at `now` (unix seconds).
fn hold_confirmed_pair(
    pairs: &mut min_ratchet::pair_registry::PairRegistry,
    from: &[u8; ADDRESS_LEN],
    to: &[u8; ADDRESS_LEN],
    now: u64,
) {
    let seed = scene_pair_seed(from, to);
    pairs.start_outbound(
        *to,
        min_ratchet::pair_registry::OutboundPair {
            seed: seed.clone(),
            established_at: now,
            expires_at: u64::MAX,
            confirmed: false,
        },
    );
    assert!(
        pairs.confirm_outbound(to, &min_crypto::pair_envelope::pair_ack(&seed)),
        "the ack names the pair just started"
    );
}

/// TASK-170 §5, §8: `wire` from `from` to `to` as a single packet travels
/// only under a pair. Records the scene's inbound pair from `from` in the
/// recipient's `pairs` and returns the one-packet envelope under it.
fn seal_under_scene_pair(
    pairs: &mut min_ratchet::pair_registry::PairRegistry,
    recipient: &PublicIdentity,
    from: &[u8; ADDRESS_LEN],
    to: &[u8; ADDRESS_LEN],
    wire: &[u8],
    now: u64,
) -> Vec<u8> {
    let seed = scene_pair_seed(from, to);
    pairs.accept_inbound(
        min_ratchet::pair_registry::InboundPair {
            sender: *from,
            seed: seed.clone(),
            established_at: now,
            expires_at: u64::MAX,
            trust: min_ratchet::pair_registry::SenderTrust::Contact,
            last_used: now,
        },
        now,
    );
    min_crypto::pair_envelope::seal(recipient, &seed, min_lxmf::opportunistic_body(wire))
}

/// `QUEUE-1`: the queue of held sends lost messages silently in TWO
/// places, and not one of them was exercised by any test — by grep over
/// `crates/min-node/tests/` there was no coverage of `blocked_sends` at all. That is,
/// zero losses in the reports meant "nothing to tell it apart with", not "no losses".
#[cfg(test)]
mod queue1_blocked_send_drops {
    use super::{
        drive_blocked_sends, mirror_held_inbound, mirror_held_send, open_held_row,
        restore_held_queues, seal_held_mirror_to_self, seal_held_mirror_under_dek,
        send_opportunistic, take_up_held_mirror, EventSink, MetaResourcePush, Metrics,
        OpportunisticSend, MAX_BLOCKED_SENDS_PER_PEER, MAX_BLOCKED_SEND_PEERS,
    };
    use min_identity::{PrivateIdentity, PublicIdentity, ADDRESS_LEN};
    use min_path::PathTable;
    use min_transport::{Transport, TransportAddr, TransportEvent};
    use std::collections::HashMap;
    use std::sync::Arc;

    /// An in-memory Store: these tests need not durability but only an addressee
    /// for the mirror — they measure the queue ceilings, not the survival of a restart.
    /// That one lives in `tests/blocked_sends_restart.rs`, on a real file.
    fn mem_store() -> min_store::Store {
        min_store::Store::open(":memory:", None).unwrap()
    }

    struct NullTransport;
    impl Transport for NullTransport {
        async fn broadcast(&self, _b: Vec<u8>) -> usize {
            1
        }
        async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
            1
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: an identity of its own, which
    /// `send_opportunistic` uses to sign the fragments of the slicing. The scenes of this module
    /// measure the held queue, not the slicing, so the identity is one per
    /// module and is generated once.
    fn test_me() -> &'static PrivateIdentity {
        static ME: std::sync::OnceLock<PrivateIdentity> = std::sync::OnceLock::new();
        ME.get_or_init(PrivateIdentity::generate)
    }

    /// An addressee known ONLY by core keys: exactly the state for which
    /// the held queue exists at all (`ANNOUNCE-A5`).
    fn core_only_peer() -> ([u8; ADDRESS_LEN], PublicIdentity) {
        let id = PrivateIdentity::generate();
        let core = id.public().to_bytes();
        let core_only = PublicIdentity::from_bytes(&core[..]).unwrap();
        assert!(
            !core_only.is_pq_bound(),
            "scene precondition: the recipient must NOT be bound, otherwise the hold branch \
                never runs"
        );
        (id.public().hash(), core_only)
    }

    fn sink_with_metrics() -> (Option<EventSink>, Arc<Metrics>) {
        let (tx, _rx) = tokio::sync::mpsc::channel(64);
        let metrics = Arc::new(Metrics::default());
        (
            Some(EventSink::test(tx).with_metrics(Arc::clone(&metrics))),
            metrics,
        )
    }

    /// `drive_blocked_sends` takes `state: &mut NodeLoopState` whole —
    /// a fresh minimum modeled on `promote_bob_to_admin` (`command.rs`), with the
    /// five fields of this module parameterised, the rest defaulted.
    pub(super) fn scene_state(
        blocked_sends: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
        bundle_pulls: HashMap<[u8; min_packet::LINK_ID_LEN], super::BundlePull>,
        path_table: PathTable,
        store: min_store::Store,
        blocked_since: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant>,
    ) -> super::NodeLoopState {
        let my_dest = test_me().public().hash();
        super::NodeLoopState {
            arrival: None,
            paths: crate::node::PathState {
                path_table,
                pending_path: HashMap::new(),
                pending_path_answers: HashMap::new(),
                retry_rng: rand::SeedableRng::seed_from_u64(0),
            },
            group_registry: crate::group::session::GroupRegistry::new(),
            store,
            link_registry: crate::link::state::LinkRegistry::new(),
            ratchet_registry: super::RatchetRegistry::new(my_dest),
            resources: crate::node::ResourceState {
                resource_links: HashMap::new(),
                resource_budget: crate::resource_budget::GlobalRxBudget::with_refill(
                    usize::MAX,
                    u64::MAX,
                ),
                tracked_uploads: HashMap::new(),
            },
            propagation: crate::node::PropagationState {
                sync_links: HashMap::new(),
                sync_debt: Default::default(),
                propagation_throttle: crate::propagation::PropagationThrottle::new(0, 1.0),
                node_path_requested: false,
                peer_channels: Default::default(),
                peer_table: Default::default(),
                peer_rounds: Default::default(),
                peer_origins: Default::default(),
                stamps: Default::default(),
            },
            pending_ratchet_links: HashMap::new(),
            pq_link_state: crate::pq_link::PqLinkState::new([0xC0; 32]),
            relay: super::RelayState::<TransportAddr>::new(),
            nearby: Default::default(),
            visible: Default::default(),
            announce: crate::node::AnnounceState {
                announce_limiter: super::AnnounceRateLimiter::new(
                    9_600,
                    2.0,
                    std::time::Duration::from_secs(60),
                ),
                announce_per_source_rl: super::IncomingPerSourceLimiter::new(),
                announce_verify_budget: crate::announce_rate::AnnounceVerifyBudget::new(
                    crate::announce_rate::ANNOUNCE_VERIFY_BUDGET_CAPACITY,
                    crate::announce_rate::PER_SOURCE_ANNOUNCE_WINDOW,
                ),
                held_announces: Default::default(),
                path_answer_rl: super::PathAnswerLimiter::new(),
                announce_app_data: Vec::new(),
                neighbour_announces: Default::default(),
                diag: Default::default(),
            },
            nonce_tracker: crate::nonce_cache::NonceTracker::new(),
            bundles: crate::node::BundleState {
                bundle_pulls,
                bundle_served: std::collections::HashSet::new(),
                bundle_relay: Default::default(),
                bundle_serve: Default::default(),
            },
            holds: crate::node::HoldState {
                awaiting_sender_bundle: crate::held_inbound::HeldInbound::default(),
                held_driven_at: tokio::time::Instant::now(),
                blocked_sends,
                blocked_since,
            },
            delivery: crate::node::DeliveryState {
                delivery_backlog: std::collections::HashSet::new(),
                delivery_retry: std::collections::HashMap::new(),
                pending_secure_establish: HashMap::new(),
                pending_secure_send: HashMap::new(),
                delivery_kick: false,
                ack_waits: Default::default(),
                ack_batch: Vec::new(),
                ack_flush_at: None,
                backoff_rng: rand::SeedableRng::seed_from_u64(0),
                wire_clock: Default::default(),
                owed: Default::default(),
                neighbour_redrive_at: None,
                owed_receipts_asked_at: None,
                relinked_from: Default::default(),
                node_letters: Default::default(),
            },
            device: crate::node::DeviceState {
                background_delivery: false,
                background_resend: false,
                power_state: crate::power::PowerState::new(
                    crate::power::Platform::NoBattery,
                    std::time::Instant::now(),
                ),
                profile_status: String::new(),
                file_limits: Default::default(),
            },
            link_pq: Default::default(),
            client_legs: Default::default(),
            file_pulls: Default::default(),
            file_uploads: Default::default(),
            pn_uploads: Default::default(),
            channels: Default::default(),
            pairs: Default::default(),
            profile_push: Default::default(),
            photos: Default::default(),
            rendezvous: crate::rendezvous::Rendezvous::new(
                [0; ADDRESS_LEN],
                crate::clock::Clock::real(),
            ),
        }
    }

    /// TASK-535: a locked store refuses the durable mirror (`Locked`), and the
    /// send stays held in memory all the same, so a "downloaded" sent after a
    /// pull that ended under the lock waits for the peer's bundle rather than
    /// being lost. A restart before the release keeps it too since TASK-542
    /// (`a_locked_mirror_row_is_sealed_to_self`).
    #[tokio::test]
    async fn a_locked_mirror_still_holds_the_send() {
        let mut store = min_store::Store::open(":memory:", Some([0x35; 32])).unwrap();
        store.lock();
        let (dest, peer) = core_only_peer();
        let (events_tx, _metrics) = sink_with_metrics();
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        let outcome = send_opportunistic(
            &NullTransport,
            test_me(),
            dest,
            &peer,
            b"file got",
            &mut blocked,
            &events_tx,
            &mut store,
            0,
            &mut MetaResourcePush::new(
                &Default::default(),
                &Default::default(),
                &mut HashMap::new(),
                &mut Default::default(),
                &mut crate::rendezvous::Rendezvous::none(),
            ),
        )
        .await;
        assert!(
            store.blocked_send_push(&dest, b"probe", 0).is_err(),
            "scene precondition: the locked store refuses the mirror"
        );
        assert_eq!(outcome, OpportunisticSend::Held);
        assert_eq!(blocked.get(&dest), Some(&vec![b"file got".to_vec()]));
    }

    /// TASK-542: under the lock the send's mirror row is sealed to our own
    /// identity: no DEK opens it, our identity does, the store still locked.
    /// The unlock reseals it under the DEK, and the next lock back to the
    /// identity, so it opens wherever a restart finds it.
    #[tokio::test]
    async fn a_locked_mirror_row_is_sealed_to_self() {
        const DEK: [u8; 32] = [0x42; 32];
        let mut store = min_store::Store::open(":memory:", Some(DEK)).unwrap();
        store.lock();
        let (dest, peer) = core_only_peer();
        let (events_tx, _metrics) = sink_with_metrics();
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        let outcome = send_opportunistic(
            &NullTransport,
            test_me(),
            dest,
            &peer,
            b"file got",
            &mut blocked,
            &events_tx,
            &mut store,
            0,
            &mut MetaResourcePush::new(
                &Default::default(),
                &Default::default(),
                &mut HashMap::new(),
                &mut Default::default(),
                &mut crate::rendezvous::Rendezvous::none(),
            ),
        )
        .await;
        assert_eq!(outcome, OpportunisticSend::Held);
        let by_self = |store: &min_store::Store| {
            store
                .blocked_send_load_all_with(|d, s| open_held_row(test_me(), d, s))
                .unwrap()
                .into_iter()
                .map(|q| (q.peer, q.wires))
                .collect::<Vec<_>>()
        };
        let held = vec![(dest, vec![b"file got".to_vec()])];
        assert_eq!(by_self(&store), held, "locked: our identity opens the row");
        assert!(
            store.blocked_send_load_all().is_err(),
            "locked: without the identity the row does not open"
        );

        store.unlock(DEK);
        seal_held_mirror_under_dek(test_me(), &store, "test");
        let under_dek: Vec<_> = store
            .blocked_send_load_all()
            .unwrap()
            .into_iter()
            .map(|q| (q.peer, q.wires))
            .collect();
        assert_eq!(under_dek, held, "unlocked: the row is under the DEK");

        seal_held_mirror_to_self(test_me(), &store);
        store.lock();
        assert_eq!(by_self(&store), held, "relocked: sealed to self again");
    }

    /// A process restart: the queues in memory are gone, the store is not;
    /// what `restore_held_queues` raises from it. Sends, then inbound.
    fn restart(
        store: &min_store::Store,
    ) -> (
        HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>>,
        crate::held_inbound::HeldInbound,
    ) {
        let mut blocked = HashMap::new();
        let mut since = HashMap::new();
        let mut inbound = crate::held_inbound::HeldInbound::default();
        restore_held_queues(
            crate::clock::Clock::real(),
            test_me(),
            store,
            &None,
            &mut blocked,
            &mut since,
            &mut inbound,
        );
        (blocked, inbound)
    }

    /// TASK-552 AC#1: an inbound item held for its sender's card while the
    /// store is locked is mirrored sealed to our identity, so a restart
    /// still under the lock raises it.
    #[tokio::test]
    async fn a_held_inbound_survives_a_restart_under_lock() {
        let mut store = min_store::Store::open(":memory:", Some([0x52; 32])).unwrap();
        store.lock();
        let sender = [0x5e; ADDRESS_LEN];
        mirror_held_inbound(test_me(), &store, &sender, b"held letter", 0);
        let (_, mut inbound) = restart(&store);
        assert_eq!(inbound.take(&sender), vec![b"held letter".to_vec()]);
    }

    /// TASK-552 AC#2: a send held in a past life sits under the DEK; a start
    /// under the lock cannot open it and leaves its peer out. A new send to
    /// the same peer is held and then released under the lock: the release
    /// clears what it sent, not the row no one loaded.
    #[tokio::test]
    async fn a_release_under_lock_keeps_the_unloaded_rows() {
        const DEK: [u8; 32] = [0x53; 32];
        let mut store = min_store::Store::open(":memory:", Some(DEK)).unwrap();
        let dest = [0xd5; ADDRESS_LEN];
        store.blocked_send_push(&dest, b"old", 0).unwrap();
        store.lock();
        let (mut blocked, _) = restart(&store);
        assert!(
            !blocked.contains_key(&dest),
            "scene precondition: a locked start leaves the DEK row's peer out"
        );
        mirror_held_send(test_me(), &store, &dest, b"new", 1).unwrap();
        blocked.entry(dest).or_default().push(b"new".to_vec());
        // The release: the queue leaves memory, its mirror is cleared.
        assert_eq!(blocked.remove(&dest), Some(vec![b"new".to_vec()]));
        store.blocked_send_clear_peer(&dest).unwrap();
        store.unlock(DEK);
        let left: Vec<_> = store
            .blocked_send_load_all()
            .unwrap()
            .into_iter()
            .map(|q| (q.peer, q.wires))
            .collect();
        assert_eq!(left, vec![(dest, vec![b"old".to_vec()])]);
    }

    /// TASK-552: what a locked start left on the disk comes up at the
    /// unlock, before what was held since, so the next release — the store
    /// unlocked, its clear takes every row — sends it rather than erases it.
    /// Sends and inbound alike.
    #[tokio::test]
    async fn an_unlock_takes_up_what_a_locked_start_left() {
        const DEK: [u8; 32] = [0x54; 32];
        let mut store = min_store::Store::open(":memory:", Some(DEK)).unwrap();
        let dest = [0xd6; ADDRESS_LEN];
        let sender = [0x5f; ADDRESS_LEN];
        store.blocked_send_push(&dest, b"old", 0).unwrap();
        store.held_inbound_push(&sender, b"old letter", 0).unwrap();
        store.lock();
        let (mut blocked_sends, mut awaiting_sender_bundle) = restart(&store);
        assert!(blocked_sends.is_empty() && awaiting_sender_bundle.is_empty());
        mirror_held_send(test_me(), &store, &dest, b"new", 1).unwrap();
        blocked_sends.insert(dest, vec![b"new".to_vec()]);
        mirror_held_inbound(test_me(), &store, &sender, b"new letter", 1);
        let now = tokio::time::Instant::now();
        awaiting_sender_bundle.restore(sender, vec![b"new letter".to_vec()], now);

        store.unlock(DEK);
        seal_held_mirror_under_dek(test_me(), &store, "test");
        let mut holds = super::super::state::HoldState {
            awaiting_sender_bundle,
            held_driven_at: now,
            blocked_sends,
            blocked_since: HashMap::from([(dest, now)]),
        };
        take_up_held_mirror(crate::clock::Clock::real(), test_me(), &store, &mut holds);
        assert_eq!(
            holds.blocked_sends.get(&dest),
            Some(&vec![b"old".to_vec(), b"new".to_vec()])
        );
        assert_eq!(
            holds.awaiting_sender_bundle.take(&sender),
            vec![b"old letter".to_vec(), b"new letter".to_vec()]
        );
    }

    /// The ninth send vanished indistinguishably from the eighth: the same `debug!`, the
    /// same `held`, the same `false`. A control arm is mandatory here — without
    /// a check that the EIGHTH is still `Held`, a counter counting everything would be
    /// indistinguishable from the overflow counter.
    #[tokio::test]
    async fn overflow_is_counted_and_the_last_fitting_send_is_still_held() {
        let mut store = mem_store();
        let (dest, peer) = core_only_peer();
        let (events_tx, metrics) = sink_with_metrics();
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        let t = NullTransport;

        let mut held = 0usize;
        let mut dropped = 0usize;
        for i in 0..=MAX_BLOCKED_SENDS_PER_PEER {
            let outcome = send_opportunistic(
                &t,
                test_me(),
                dest,
                &peer,
                &[i as u8; 32],
                &mut blocked,
                &events_tx,
                &mut store,
                0,
                &mut MetaResourcePush::new(
                    &Default::default(),
                    &Default::default(),
                    &mut HashMap::new(),
                    &mut Default::default(),
                    &mut crate::rendezvous::Rendezvous::none(),
                ),
            )
            .await;
            // Control arm: until the cap is chosen, the outcome must be `Held`.
            if i < MAX_BLOCKED_SENDS_PER_PEER {
                assert_eq!(
                    outcome,
                    OpportunisticSend::Held,
                    "send #{i} fit under the cap {MAX_BLOCKED_SENDS_PER_PEER}, but the outcome \
                        is not `Held`"
                );
            }
            match outcome {
                OpportunisticSend::Held => held += 1,
                OpportunisticSend::Dropped => dropped += 1,
                OpportunisticSend::Sent => panic!("a core-only recipient cannot go out on the air"),
            }
        }

        assert_eq!((held, dropped), (MAX_BLOCKED_SENDS_PER_PEER, 1));
        let m = metrics.snapshot();
        assert_eq!(m.opportunistic_dropped_overflow, 1);
        assert_eq!(
            m.opportunistic_dropped_no_path, 0,
            "overflow must not land in the path-loss counter — otherwise two causes, cured \
                differently, merge again"
        );
        assert_eq!(
            blocked.get(&dest).map(Vec::len),
            Some(MAX_BLOCKED_SENDS_PER_PEER),
            "a dropped send must not end up in the queue"
        );
    }

    /// `OPPORTUNISTIC-OVERFLOW-COUNTER-CONFLATES-TWO-CAPS`: there are two caps, and by
    /// the value of one counter they were indistinguishable — "this correspondent is noisy"
    /// and "we choked on addressees" are cured differently, but read the same.
    /// Since TASK-256 only the depth cap drops; past the peer cap a send waits
    /// for its bundle.
    ///
    /// Both arms in ONE test deliberately: only a comparison tells them apart —
    /// "here this one grew, and that one stayed at zero".
    #[tokio::test]
    async fn the_depth_cap_drops_and_the_peer_cap_waits() {
        let mut store = mem_store();
        let t = NullTransport;

        // Arm 1: queue depth TO ONE peer (`QUEUE-1`).
        let (dest, peer) = core_only_peer();
        let (events_tx, metrics) = sink_with_metrics();
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        for i in 0..=MAX_BLOCKED_SENDS_PER_PEER {
            send_opportunistic(
                &t,
                test_me(),
                dest,
                &peer,
                &[i as u8; 32],
                &mut blocked,
                &events_tx,
                &mut store,
                0,
                &mut MetaResourcePush::new(
                    &Default::default(),
                    &Default::default(),
                    &mut HashMap::new(),
                    &mut Default::default(),
                    &mut crate::rendezvous::Rendezvous::none(),
                ),
            )
            .await;
        }
        let m = metrics.snapshot();
        assert_eq!(
            (m.opportunistic_dropped_queue_full, m.needs_bundle_queued),
            (1, 0),
            "overflow by DEPTH must not look like overflow              by number of recipients"
        );
        assert_eq!(
            m.opportunistic_dropped_overflow, 1,
            "the sum must stay comparable with the earlier campaign runs"
        );

        // Arm 2: the number of DIFFERENT addressees (`QUEUE-3`).
        let (events_tx2, metrics2) = sink_with_metrics();
        let mut blocked2: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        let mut peers = Vec::new();
        for _ in 0..MAX_BLOCKED_SEND_PEERS {
            peers.push(core_only_peer());
        }
        for (d, p) in &peers {
            send_opportunistic(
                &t,
                test_me(),
                *d,
                p,
                &[0u8; 32],
                &mut blocked2,
                &events_tx2,
                &mut store,
                0,
                &mut MetaResourcePush::new(
                    &Default::default(),
                    &Default::default(),
                    &mut HashMap::new(),
                    &mut Default::default(),
                    &mut crate::rendezvous::Rendezvous::none(),
                ),
            )
            .await;
        }
        assert_eq!(
            blocked2.len(),
            MAX_BLOCKED_SEND_PEERS,
            "scaffold: the per-recipient cap must be selected exactly"
        );
        let (extra_dest, extra_peer) = core_only_peer();
        let outcome = send_opportunistic(
            &t,
            test_me(),
            extra_dest,
            &extra_peer,
            &[0u8; 32],
            &mut blocked2,
            &events_tx2,
            &mut store,
            0,
            &mut MetaResourcePush::new(
                &Default::default(),
                &Default::default(),
                &mut HashMap::new(),
                &mut Default::default(),
                &mut crate::rendezvous::Rendezvous::none(),
            ),
        )
        .await;
        assert_eq!(outcome, OpportunisticSend::Held);

        let m2 = metrics2.snapshot();
        assert_eq!(
            (m2.needs_bundle_queued, m2.opportunistic_dropped_queue_full),
            (1, 0),
            "overflow by the NUMBER OF RECIPIENTS must not look like              queue depth to one peer"
        );
        assert_eq!(m2.opportunistic_dropped_overflow, 0);
    }

    /// The second site of the same class, one floor up: the path to a peer vanished ⇒
    /// `drive_blocked_sends` destroyed the queue with `remove` silently.
    #[tokio::test]
    async fn queue_death_by_lost_path_counts_sends_not_peers() {
        let mut store = mem_store();
        let (dest, peer) = core_only_peer();
        let (events_tx, metrics) = sink_with_metrics();
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        let t = NullTransport;

        for i in 0..3u8 {
            send_opportunistic(
                &t,
                test_me(),
                dest,
                &peer,
                &[i; 32],
                &mut blocked,
                &events_tx,
                &mut store,
                0,
                &mut MetaResourcePush::new(
                    &Default::default(),
                    &Default::default(),
                    &mut HashMap::new(),
                    &mut Default::default(),
                    &mut crate::rendezvous::Rendezvous::none(),
                ),
            )
            .await;
        }
        assert_eq!(blocked.get(&dest).map(Vec::len), Some(3));

        // Empty path table and store ⇒ `PqReadiness::Unknown`: nothing is
        // known about the peer, there is nothing to hold.
        let path_table = PathTable::new();
        let store = min_store::Store::open_in_memory().unwrap();
        let bundle_pulls = HashMap::new();
        let mut state = scene_state(blocked, bundle_pulls, path_table, store, HashMap::new());
        drive_blocked_sends(
            test_me(),
            &t,
            &events_tx,
            0,
            tokio::time::Instant::now(),
            &mut state,
        )
        .await;

        assert!(
            state.holds.blocked_sends.is_empty(),
            "the queue must be removed"
        );
        let m = metrics.snapshot();
        assert_eq!(
            m.opportunistic_dropped_no_path, 3,
            "count SENDS, not peers: otherwise 'lost one' and 'lost three' are indistinguishable"
        );
        assert_eq!(m.opportunistic_dropped_overflow, 0);
    }

    /// `QUEUE-3`: the depth of the queue per peer was capped, but the NUMBER OF PEERS was not,
    /// that is, the real bound of the map was `8 × |addressees| × frame`.
    #[tokio::test]
    async fn blocked_sends_is_capped_by_peer_count_too() {
        let mut store = mem_store();
        let (events_tx, metrics) = sink_with_metrics();
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        let t = NullTransport;

        // Exactly the cap of different addressees — all must pass.
        for _ in 0..super::MAX_BLOCKED_SEND_PEERS {
            let (dest, peer) = core_only_peer();
            assert_eq!(
                send_opportunistic(
                    &t,
                    test_me(),
                    dest,
                    &peer,
                    b"x",
                    &mut blocked,
                    &events_tx,
                    &mut store,
                    0,
                    &mut MetaResourcePush::new(
                        &Default::default(),
                        &Default::default(),
                        &mut HashMap::new(),
                        &mut Default::default(),
                        &mut crate::rendezvous::Rendezvous::none(),
                    ),
                )
                .await,
                OpportunisticSend::Held
            );
        }
        assert_eq!(blocked.len(), super::MAX_BLOCKED_SEND_PEERS);
        assert_eq!(metrics.snapshot().opportunistic_dropped_overflow, 0);

        // The next NEW addressee does not fit. Not an eviction: it would destroy
        // an already accepted queue for the sake of one not yet accepted. Since TASK-256 it
        // waits for its bundle instead of being dropped.
        let (extra, extra_pub) = core_only_peer();
        assert_eq!(
            send_opportunistic(
                &t,
                test_me(),
                extra,
                &extra_pub,
                b"x",
                &mut blocked,
                &events_tx,
                &mut store,
                0,
                &mut MetaResourcePush::new(
                    &Default::default(),
                    &Default::default(),
                    &mut HashMap::new(),
                    &mut Default::default(),
                    &mut crate::rendezvous::Rendezvous::none(),
                ),
            )
            .await,
            OpportunisticSend::Held
        );
        assert_eq!(blocked.len(), super::MAX_BLOCKED_SEND_PEERS);
        assert_eq!(metrics.snapshot().opportunistic_dropped_overflow, 0);

        // Control arm: an addressee that ALREADY has a queue, capped by the number
        // of peers, is not affected — otherwise the cap would also break the regular first contact.
        let existing = *blocked.keys().next().unwrap();
        let (_, some_pub) = core_only_peer();
        assert_eq!(
            send_opportunistic(
                &t,
                test_me(),
                existing,
                &some_pub,
                b"y",
                &mut blocked,
                &events_tx,
                &mut store,
                0,
                &mut MetaResourcePush::new(
                    &Default::default(),
                    &Default::default(),
                    &mut HashMap::new(),
                    &mut Default::default(),
                    &mut crate::rendezvous::Rendezvous::none(),
                ),
            )
            .await,
            OpportunisticSend::Held
        );
    }

    /// TASK-256: a peer past `MAX_BLOCKED_SEND_PEERS` waits for its bundle in
    /// the `NeedsBundle` queue instead of losing the send; its later sends
    /// follow it there, so a slot freed in `blocked_sends` does not reorder.
    #[tokio::test]
    async fn past_the_blocked_peer_cap_a_send_waits_for_the_bundle() {
        let mut store = mem_store();
        let (events_tx, metrics) = sink_with_metrics();
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        let mut pairs = crate::pair::store::NodePairs::default();
        let t = NullTransport;
        let ratchet = Default::default();
        let links = Default::default();
        let mut resource_links = HashMap::new();
        let mut no_rendezvous = crate::rendezvous::Rendezvous::none();

        for _ in 0..super::MAX_BLOCKED_SEND_PEERS {
            let (dest, peer) = core_only_peer();
            let mut push = MetaResourcePush::new(
                &ratchet,
                &links,
                &mut resource_links,
                &mut pairs,
                &mut no_rendezvous,
            );
            send_opportunistic(
                &t,
                test_me(),
                dest,
                &peer,
                b"x",
                &mut blocked,
                &events_tx,
                &mut store,
                0,
                &mut push,
            )
            .await;
        }
        let (extra, extra_pub) = core_only_peer();
        let mut push = MetaResourcePush::new(
            &ratchet,
            &links,
            &mut resource_links,
            &mut pairs,
            &mut no_rendezvous,
        );
        let outcome = send_opportunistic(
            &t,
            test_me(),
            extra,
            &extra_pub,
            b"first",
            &mut blocked,
            &events_tx,
            &mut store,
            0,
            &mut push,
        )
        .await;
        assert_eq!(outcome, OpportunisticSend::Held);
        assert!(!blocked.contains_key(&extra));
        assert!(pairs.wait.holds(&extra), "the send waits for the bundle");

        // A slot frees; the peer's next send still joins its first one.
        let freed = *blocked.keys().next().unwrap();
        blocked.remove(&freed);
        let mut push = MetaResourcePush::new(
            &ratchet,
            &links,
            &mut resource_links,
            &mut pairs,
            &mut no_rendezvous,
        );
        let outcome = send_opportunistic(
            &t,
            test_me(),
            extra,
            &extra_pub,
            b"second",
            &mut blocked,
            &events_tx,
            &mut store,
            0,
            &mut push,
        )
        .await;
        assert_eq!(outcome, OpportunisticSend::Held);
        assert!(!blocked.contains_key(&extra), "order across two queues");
        let waiting: Vec<Vec<u8>> = pairs
            .wait
            .take(&extra)
            .iter()
            .map(|p| p.shared().to_vec())
            .collect();
        assert_eq!(waiting, vec![b"first".to_vec(), b"second".to_vec()]);

        let m = metrics.snapshot();
        assert_eq!(
            (m.opportunistic_dropped_overflow, m.needs_bundle_queued),
            (0, 2)
        );
    }

    /// Control arm to the previous one: the path vanished, but there was nothing to hold.
    /// Without it, a counter firing on every `Unknown` would pass the test.
    #[tokio::test]
    async fn lost_path_with_empty_queue_is_not_a_loss() {
        let (dest, _peer) = core_only_peer();
        let (events_tx, metrics) = sink_with_metrics();
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        blocked.insert(dest, Vec::new());

        let path_table = PathTable::new();
        let store = min_store::Store::open_in_memory().unwrap();
        let bundle_pulls = HashMap::new();
        let mut state = scene_state(blocked, bundle_pulls, path_table, store, HashMap::new());
        drive_blocked_sends(
            test_me(),
            &NullTransport,
            &events_tx,
            0,
            tokio::time::Instant::now(),
            &mut state,
        )
        .await;

        assert!(state.holds.blocked_sends.is_empty());
        assert_eq!(metrics.snapshot().opportunistic_dropped_no_path, 0);
    }

    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: the peer is known, but the bundle is absent and stays
    /// absent.
    /// Previously this queue never ended: the pull died by
    /// `PQ_BUNDLE_PULL_TTL` and was started again at once, until the end of the process.
    ///
    /// The arm before the expiry is a control: without it, "the queue was removed by TTL"
    /// would be indistinguishable from "removed by any pass of the engine at all".
    #[tokio::test(start_paused = true)]
    async fn a_queue_whose_peer_never_binds_expires_and_says_so() {
        let mut store = mem_store();
        let (dest, peer) = core_only_peer();
        let (events_tx, metrics) = sink_with_metrics();
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        let t = NullTransport;
        for i in 0..3u8 {
            send_opportunistic(
                &t,
                test_me(),
                dest,
                &peer,
                &[i; 32],
                &mut blocked,
                &events_tx,
                &mut store,
                0,
                &mut MetaResourcePush::new(
                    &Default::default(),
                    &Default::default(),
                    &mut HashMap::new(),
                    &mut Default::default(),
                    &mut crate::rendezvous::Rendezvous::none(),
                ),
            )
            .await;
        }

        // The peer is known by core keys — that is, NOT `Unknown`: the path is in place,
        // only the bundle does not arrive.
        let mut path_table = PathTable::new();
        path_table.record(
            &min_packet::AnnouncePacket {
                destination_hash: dest,
                public_key: [0u8; 64],
                name_hash: [0u8; 10],
                random_hash: [0u8; 10],
                signature: [0u8; 64],
                app_data: Vec::new(),
                hops: 0,
                relayed: false,
                is_path_response: false,
            },
            peer.clone(),
        );
        let store = min_store::Store::open_in_memory().unwrap();
        let bundle_pulls = HashMap::new();
        let since: HashMap<[u8; ADDRESS_LEN], tokio::time::Instant> = HashMap::new();
        let mut state = scene_state(blocked, bundle_pulls, path_table, store, since);
        let t0 = tokio::time::Instant::now();
        use super::BLOCKED_SEND_TTL;
        use std::time::Duration;

        // The first pass dates the queue; the last one before the deadline is a control
        // arm, without which "removed by the deadline" is indistinguishable from "removed by any
        // pass".
        for at in [t0, t0 + BLOCKED_SEND_TTL - Duration::from_secs(1)] {
            drive_blocked_sends(test_me(), &t, &events_tx, 0, at, &mut state).await;
            assert_eq!(
                state.holds.blocked_sends.get(&dest).map(Vec::len),
                Some(3),
                "before the expiry the queue must stay in place"
            );
            assert_eq!(metrics.snapshot().opportunistic_dropped_expired, 0);
        }

        drive_blocked_sends(
            test_me(),
            &t,
            &events_tx,
            0,
            t0 + BLOCKED_SEND_TTL,
            &mut state,
        )
        .await;
        assert!(
            state.holds.blocked_sends.is_empty(),
            "the queue was removed on expiry"
        );
        assert_eq!(
            metrics.snapshot().opportunistic_dropped_expired,
            3,
            "SENDS are counted, not peers"
        );
        assert_eq!(
            metrics.snapshot().opportunistic_dropped_no_path,
            0,
            "the reason must not leak into the path-loss counter: these are different illnesses"
        );
        assert!(
            state.holds.blocked_since.is_empty(),
            "the mark does not outlive the queue"
        );
    }

    // ---- `QUEUE-3`: ceilings of the fast 1-1 queue (the only node map
    // holding plaintext bodies) ----

    use super::{
        enforce_secure_send_caps, PendingSecureSend, MAX_PENDING_SECURE_SEND_PEERS,
        MAX_PENDING_SECURE_SEND_PER_PEER,
    };

    fn queued(at: tokio::time::Instant) -> PendingSecureSend {
        PendingSecureSend {
            send_id: String::new(),
            outbox_id: 1,
            title: Vec::new(),
            content: Vec::new(),
            ttl_secs: None,
            reply_quote: None,
            reply_to: None,
            attach: super::pending::OutAttach::none(),
            enqueued_at: at,
            wire_ts: 0.0,
        }
    }

    /// The victim is the OLDEST by enqueue, not the first one met in the walk of the
    /// `HashMap`: the walk is nondeterministic (`SIM-FIND-2`), and an eviction by it
    /// would not be reproducible from run to run.
    #[tokio::test(start_paused = true)]
    async fn secure_send_peer_cap_evicts_the_oldest_not_an_arbitrary_one() {
        let mut pending: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>> = HashMap::new();
        let mut oldest = None;
        for i in 0..MAX_PENDING_SECURE_SEND_PEERS {
            let d = [i as u8; ADDRESS_LEN];
            if i == 0 {
                oldest = Some(d);
            }
            pending.insert(d, vec![queued(tokio::time::Instant::now())]);
            tokio::time::advance(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(pending.len(), MAX_PENDING_SECURE_SEND_PEERS);

        let newcomer = [0xFE; ADDRESS_LEN];
        let evicted = enforce_secure_send_caps(&mut pending, newcomer);

        assert_eq!(evicted, 1);
        assert!(
            !pending.contains_key(&oldest.unwrap()),
            "the EARLIEST by enqueue time must be evicted"
        );
        assert_eq!(pending.len(), MAX_PENDING_SECURE_SEND_PEERS);
    }

    /// Control arm: under the cap nothing is evicted. Without it, a cap
    /// that always fires would be indistinguishable from a correct one.
    #[tokio::test(start_paused = true)]
    async fn secure_send_under_the_cap_evicts_nothing() {
        let mut pending: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>> = HashMap::new();
        for i in 0..MAX_PENDING_SECURE_SEND_PEERS - 1 {
            pending.insert(
                [i as u8; ADDRESS_LEN],
                vec![queued(tokio::time::Instant::now())],
            );
        }
        let evicted = enforce_secure_send_caps(&mut pending, [0xFE; ADDRESS_LEN]);
        assert_eq!(evicted, 0);
        assert_eq!(pending.len(), MAX_PENDING_SECURE_SEND_PEERS);
    }

    /// The second axis of the same cap — the depth per addressee.
    #[tokio::test(start_paused = true)]
    async fn secure_send_per_peer_cap_holds_the_newest() {
        let dest = [0x77; ADDRESS_LEN];
        let mut pending: HashMap<[u8; ADDRESS_LEN], Vec<PendingSecureSend>> = HashMap::new();
        let q = pending.entry(dest).or_default();
        for _ in 0..MAX_PENDING_SECURE_SEND_PER_PEER {
            q.push(queued(tokio::time::Instant::now()));
        }

        let evicted = enforce_secure_send_caps(&mut pending, dest);

        assert_eq!(evicted, 1);
        assert_eq!(
            pending[&dest].len(),
            MAX_PENDING_SECURE_SEND_PER_PEER - 1,
            "room for the incoming message must be freed"
        );
    }
}

#[cfg(test)]
mod node_helper_tests {
    use super::ttl_deadline;
    use crate::clock::Clock;
    use min_identity::ADDRESS_LEN;

    /// Wall clock of the offline-seal and top-up scenes, unix seconds.
    const OFFLINE_NOW: u64 = 1_800_000_000;

    /// A cached prekey valid until `valid_until`, of a well-formed shape.
    fn cached_prekey(valid_until: u64) -> min_store::known_dest::PeerPrekey {
        min_store::known_dest::PeerPrekey {
            x25519_pub: [0x5Au8; 32],
            mlkem_ek: vec![0x5Au8; min_ratchet::pqxdh::MLKEM1024_EK_LEN],
            valid_until,
        }
    }

    /// A prekey whose accept window has already closed at [`OFFLINE_NOW`]:
    /// the recipient no longer opens what is sealed to it.
    const STALE_VALID_UNTIL: u64 = OFFLINE_NOW - min_ratchet::prekey_rotation::PREKEY_GRACE_SECS;

    /// `serve_sync_request`/`advance_sync_response` take `state: &mut
    /// NodeLoopState` whole — a minimum modeled on
    /// `queue1_blocked_send_drops::scene_state`, the fields of this module
    /// are parameterised by `my_dest`, the rest defaulted; each test edits the needed
    /// fields after construction.
    fn sync_scene_state(my_dest: [u8; ADDRESS_LEN]) -> super::NodeLoopState {
        super::NodeLoopState {
            arrival: None,
            paths: crate::node::PathState {
                path_table: min_path::PathTable::new(),
                pending_path: std::collections::HashMap::new(),
                pending_path_answers: std::collections::HashMap::new(),
                retry_rng: rand::SeedableRng::seed_from_u64(0),
            },
            group_registry: crate::group::session::GroupRegistry::new(),
            store: min_store::Store::open_in_memory().unwrap(),
            link_registry: crate::link::state::LinkRegistry::new(),
            ratchet_registry: super::RatchetRegistry::new(my_dest),
            resources: crate::node::ResourceState {
                resource_links: std::collections::HashMap::new(),
                resource_budget: crate::resource_budget::GlobalRxBudget::with_refill(
                    usize::MAX,
                    u64::MAX,
                ),
                tracked_uploads: std::collections::HashMap::new(),
            },
            propagation: crate::node::PropagationState {
                sync_links: std::collections::HashMap::new(),
                sync_debt: Default::default(),
                propagation_throttle: crate::propagation::PropagationThrottle::new(0, 1.0),
                node_path_requested: false,
                peer_channels: Default::default(),
                peer_table: Default::default(),
                peer_rounds: Default::default(),
                peer_origins: Default::default(),
                stamps: Default::default(),
            },
            pending_ratchet_links: std::collections::HashMap::new(),
            pq_link_state: crate::pq_link::PqLinkState::new([0xC0; 32]),
            relay: super::RelayState::<min_transport::TransportAddr>::new(),
            nearby: Default::default(),
            visible: Default::default(),
            announce: crate::node::AnnounceState {
                announce_limiter: super::AnnounceRateLimiter::new(
                    9_600,
                    2.0,
                    std::time::Duration::from_secs(60),
                ),
                announce_per_source_rl: super::IncomingPerSourceLimiter::new(),
                announce_verify_budget: crate::announce_rate::AnnounceVerifyBudget::new(
                    crate::announce_rate::ANNOUNCE_VERIFY_BUDGET_CAPACITY,
                    crate::announce_rate::PER_SOURCE_ANNOUNCE_WINDOW,
                ),
                held_announces: Default::default(),
                path_answer_rl: super::PathAnswerLimiter::new(),
                announce_app_data: Vec::new(),
                neighbour_announces: Default::default(),
                diag: Default::default(),
            },
            nonce_tracker: crate::nonce_cache::NonceTracker::new(),
            bundles: crate::node::BundleState {
                bundle_pulls: std::collections::HashMap::new(),
                bundle_served: std::collections::HashSet::new(),
                bundle_relay: Default::default(),
                bundle_serve: Default::default(),
            },
            holds: crate::node::HoldState {
                awaiting_sender_bundle: crate::held_inbound::HeldInbound::default(),
                held_driven_at: tokio::time::Instant::now(),
                blocked_sends: std::collections::HashMap::new(),
                blocked_since: std::collections::HashMap::new(),
            },
            delivery: crate::node::DeliveryState {
                delivery_backlog: std::collections::HashSet::new(),
                delivery_retry: std::collections::HashMap::new(),
                pending_secure_establish: std::collections::HashMap::new(),
                pending_secure_send: std::collections::HashMap::new(),
                delivery_kick: false,
                ack_waits: Default::default(),
                ack_batch: Vec::new(),
                ack_flush_at: None,
                backoff_rng: rand::SeedableRng::seed_from_u64(0),
                wire_clock: Default::default(),
                owed: Default::default(),
                neighbour_redrive_at: None,
                owed_receipts_asked_at: None,
                relinked_from: Default::default(),
                node_letters: Default::default(),
            },
            device: crate::node::DeviceState {
                background_delivery: false,
                background_resend: false,
                power_state: crate::power::PowerState::new(
                    crate::power::Platform::NoBattery,
                    std::time::Instant::now(),
                ),
                profile_status: String::new(),
                file_limits: Default::default(),
            },
            link_pq: Default::default(),
            client_legs: Default::default(),
            file_pulls: Default::default(),
            file_uploads: Default::default(),
            pn_uploads: Default::default(),
            channels: Default::default(),
            pairs: Default::default(),
            profile_push: Default::default(),
            photos: Default::default(),
            rendezvous: crate::rendezvous::Rendezvous::new(
                [0; ADDRESS_LEN],
                crate::clock::Clock::real(),
            ),
        }
    }

    #[test]
    fn ttl_deadline_none_never_expires() {
        assert_eq!(ttl_deadline(1_000, None), None);
    }

    #[test]
    fn ttl_deadline_some_is_now_plus_secs_in_ms() {
        // 3600s → +3_600_000ms (from-send, its own copy).
        assert_eq!(ttl_deadline(1_000, Some(3600)), Some(3_601_000));
    }

    #[test]
    fn ttl_deadline_zero_is_immediate() {
        // Some(0) = "burn at once": the deadline == now → sweep (strict `<`)
        // removes it on the next tick after now. A boundary, but valid.
        assert_eq!(ttl_deadline(5_000, Some(0)), Some(5_000));
    }

    // PROD-OBS-CRASH Part 2 — emit() counts rx/tx/dropped/spooled by variant.
    #[test]
    fn emit_counts_metrics_by_variant() {
        use super::{emit, EventSink, Metrics};
        use crate::events::{NodeEvent, SendStatus};
        use std::sync::Arc;
        use tokio::sync::mpsc;

        // The events lane has capacity=1 ⇒ the second droppable event overflows it (dropped).
        let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(1);
        let (receipts_tx, _receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let metrics = Arc::new(Metrics::default());
        let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(Arc::clone(&metrics)));

        let rx_event = || NodeEvent::LxmfReceived {
            source_hash: [0x33; ADDRESS_LEN],
            timestamp: 1.0,
            title: Vec::new(),
            content: b"hi".to_vec(),
            verified: true,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            resource_rhash_hex: None,
            via_relay: false,
            file_id: None,
            file_name: None,
            voice: false,
            received_at_ms: 1_000,
            attachments_dropped: 0,
            arrival: None,
            disappears: false,
        };

        // tx + spooled go into the reliable lane (unbounded) — they are not dropped.
        emit(
            &sink,
            NodeEvent::SendReceipt {
                send_id: "s1".into(),
                status: SendStatus::Sending,
            },
        );
        emit(
            &sink,
            NodeEvent::BackgroundMessageSpooled {
                source_hash: [0x44; ADDRESS_LEN],
            },
        );
        // A non-Sending receipt must not increment tx.
        emit(
            &sink,
            NodeEvent::SendReceipt {
                send_id: "s1".into(),
                status: SendStatus::Queued,
            },
        );
        // TASK-508: rx rides the reliable lane too; a droppable event
        // overflows the events lane instead: the first fits, the second not.
        emit(&sink, rx_event());
        emit(&sink, rx_event());
        for _ in 0..2 {
            emit(
                &sink,
                NodeEvent::TypingReceived {
                    peer_hash: [0x33; ADDRESS_LEN],
                },
            );
        }

        let m = metrics.snapshot();
        assert_eq!(m.rx, 2, "both LxmfReceived count as rx (before try_send)");
        assert_eq!(m.tx, 1, "only SendStatus::Sending = tx");
        assert_eq!(m.spooled, 1, "BackgroundMessageSpooled = spooled");
        assert_eq!(
            m.dropped, 1,
            "the second droppable event overflowed the bounded events lane"
        );
    }

    // FT-net4 bug-2/7 — drain_inbound_spool (private, tests in the crate).
    #[test]
    fn drain_inbound_spool_moves_to_inbox_and_clears() {
        let me = min_identity::PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let rec = crate::spool::SpoolRecord {
            source_hash: [0x11; ADDRESS_LEN],
            title: Some(b"T".to_vec()),
            content: b"drained body".to_vec(),
            received_at: min_store::now_ms(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: Some(b"q".to_vec()),
            lxmf_timestamp: 1.5,
            // FT-net4 follow-up: a record with an inline picture is drained without error.
            image: Some(("image/png".to_string(), vec![1, 2, 3])),
            file: None,
            msg_hash: Some([0xD1; 16]),
            file_ref: None,
            voice: false,
            attachments_dropped: 0,
        };
        let sealed = crate::spool::seal_to_self(&me, &rec).unwrap();
        store.spool_append(&sealed, rec.received_at).unwrap();
        assert_eq!(store.spool_count().unwrap(), 1);

        let events = super::drain_inbound_spool_sync(&store, &me);
        assert_eq!(
            events.len(),
            1,
            "drain returned an event for the migrated row"
        );

        let inbox = store.inbox_list(10).unwrap();
        assert_eq!(inbox.len(), 1, "drain moved the record to the inbox");
        assert_eq!(inbox[0].content, b"drained body");
        assert_eq!(store.spool_count().unwrap(), 0, "spool emptied");
    }

    #[test]
    fn drain_skips_corrupt_row_keeps_others() {
        let me = min_identity::PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        // A broken row (not a valid sealed blob) — drain must delete it,
        // without blocking the delivery of a valid one.
        store.spool_append(b"garbage-not-sealed", 1_000).unwrap();
        let rec = crate::spool::SpoolRecord {
            source_hash: [0x22; ADDRESS_LEN],
            title: None,
            content: b"good".to_vec(),
            received_at: 2_000,
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp: 2.0,
            image: None,
            file: None,
            msg_hash: Some([0xD2; 16]),
            file_ref: None,
            voice: false,
            attachments_dropped: 0,
        };
        let sealed = crate::spool::seal_to_self(&me, &rec).unwrap();
        store.spool_append(&sealed, rec.received_at).unwrap();
        assert_eq!(store.spool_count().unwrap(), 2);

        let events = super::drain_inbound_spool_sync(&store, &me);
        assert_eq!(events.len(), 1, "only the valid row produced an event");

        assert_eq!(
            store.spool_count().unwrap(),
            0,
            "both rows removed from spool"
        );
        let inbox = store.inbox_list(10).unwrap();
        assert_eq!(inbox.len(), 1, "only the valid row delivered");
        assert_eq!(inbox[0].content, b"good");
    }

    // C1: draining a large spool does not panic and preserves order (FIFO by
    // spool-id). This is the sync part that goes into spawn_blocking — the test runs it
    // directly (the blocking wrapper is not checked: it is a thin spawn_blocking +
    // emit, it requires a tokio runtime and changes nothing in the semantics of the drain).
    #[test]
    fn drain_large_spool_preserves_order_no_panic() {
        let me = min_identity::PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let count = 64usize;
        for i in 0..count {
            let rec = crate::spool::SpoolRecord {
                source_hash: [0x33; ADDRESS_LEN],
                title: None,
                content: format!("msg-{i:03}").into_bytes(),
                received_at: 1_000 + i as i64,
                ttl_secs: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp: i as f64,
                image: None,
                file: None,
                // A different hash per row — otherwise dedup would collapse them into one.
                msg_hash: Some([i as u8; 16]),
                file_ref: None,
                voice: false,
                attachments_dropped: 0,
            };
            let sealed = crate::spool::seal_to_self(&me, &rec).unwrap();
            store.spool_append(&sealed, rec.received_at).unwrap();
        }
        assert_eq!(store.spool_count().unwrap(), count as i64);

        let events = super::drain_inbound_spool_sync(&store, &me);

        assert_eq!(events.len(), count, "each row produced exactly one event");
        for (i, ev) in events.iter().enumerate() {
            let super::NodeEvent::LxmfReceived { content, .. } = ev else {
                panic!("expected LxmfReceived, got {ev:?}");
            };
            assert_eq!(
                content,
                format!("msg-{i:03}").as_bytes(),
                "drain FIFO order preserved at position {i}"
            );
        }
        assert_eq!(store.spool_count().unwrap(), 0, "spool emptied");
        assert_eq!(store.inbox_list(128).unwrap().len(), count);
    }

    // MSGR-CHANNEL C-S2 — channel-post dispatcher unit tests.
    // emit_lxmf_or_apply_receipt — private, so the tests sit next to it
    // (the same crate). The test exercises only the sender-verify branch
    // (drain rx — ChannelPostReceived must arrive; forged sender →
    // nothing; unknown roster → nothing).

    use super::emit_lxmf_or_apply_receipt;
    use super::EventSink;
    use crate::events::LxmfOutcome;
    use crate::NodeEvent;
    use min_identity::PrivateIdentity;
    use min_store::roster::RosterPolicy;
    use tokio::sync::mpsc;

    /// MSGR-DELIVERY: a meta-LXMF "delivered" — empty content/title,
    /// verified (SEC-5 would zero the ack on an unverified one).
    fn fake_outcome_delivery_ack(
        source_hash: [u8; ADDRESS_LEN],
        msg_hash: [u8; min_lxmf::DELIVERY_ACK_LEN],
    ) -> LxmfOutcome {
        let mut o = fake_outcome_channel(source_hash, "", b"");
        o.channel_id = None;
        o.content = Vec::new();
        o.delivery_ack = Some(msg_hash);
        o
    }

    /// `source_hash` of the signer = its LXMF delivery dest (not the identity hash).
    /// Exactly what `min_lxmf::build` puts on the wire and what
    /// `min_lxmf::verify` checks — the scene must compute it with the same function as
    /// prod, otherwise the author check would turn green on a coincidence of two errors.
    fn author_delivery_hash(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        min_identity::Destination::single_input(&id.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    fn fake_outcome_channel(
        source_hash: [u8; ADDRESS_LEN],
        roster_id_hex: &str,
        content: &[u8],
    ) -> LxmfOutcome {
        LxmfOutcome {
            inbox_id: None,
            arrival: None,
            disappears: false,
            source_hash,
            destination_hash: [0; ADDRESS_LEN],
            timestamp: 1.0,
            title: Vec::new(),
            content: content.to_vec(),
            verified: true,
            needs_bundle: false,
            not_stored: false,
            reply_quote: None,
            reply_to: None,
            delivery_ack: None,
            file_got: None,
            heard: Vec::new(),
            image: None,
            files: Vec::new(),
            read_to: None,
            reaction: None,
            channel_id: Some(roster_id_hex.to_string()),
            edit_ref: None,
            delete_target_ts: None,
            delete_received_ts: None,
            relayed_from: None,
            typing: false,
            roster_leave: None,
            roster_remove: None,
            roster_join_sig: None,
            kp_request: false,
            kp_response: None,
            mls_welcome: None,
            mls_commit: None,
            group_msg: None,
            welcome_relay: None,
            mls_left: None,
            mls_kicked: None,
            qr_invite_token: None,
            diag_pair: None,
            noss: None,
            nofwd: None,
            avatar: None,
            profile: None,
            photo: None,
            ss_taken: false,
            member_block: None,
            group_meta_frag: None,
            roster_invite_blob: None,
            group_ack: None,
            group_catchup: None,
            group_nack: None,
            resource_rhash_hex: None,
            via_relay: false,
            spooled_sender: None,
            duplicate: false,
            deferred: false,
            received_at_ms: None,
            attachments_dropped: 0,
            not_understood_meta: false,
            file_id: None,
            voice: false,
        }
    }

    // A-S4-group-wire S2.5: channel-relay rel_from = 32B Ed25519 (64 hex).
    // A regression pin against a pre-existing defect: rel_from was sent as a
    // 2016B-hybrid hex (4032 chars) → parse dropped it → the relay was dead; while a 64-char
    // rel_from would call a slice-OOB panic in the (old) `for i in 0..64`.
    #[test]
    fn channel_relay_rel_from_32b_no_panic_and_attributes() {
        let owner = PrivateIdentity::generate();
        let author = PrivateIdentity::generate();
        let other1 = PrivateIdentity::generate();
        let other2 = PrivateIdentity::generate();

        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner.public_hybrid_bytes(), "ch", RosterPolicy::Group, 1)
            .unwrap();
        let rid_hex = hex::encode(rid);
        for (i, m) in [&author, &other1, &other2].iter().enumerate() {
            store
                .roster_add_member(
                    &rid,
                    &m.public_hybrid_bytes(),
                    min_store::roster::RosterRole::Member,
                    2 + i as i64,
                )
                .unwrap();
        }

        // rel_from = the 32B Ed25519 of the author (64 hex) — the canon after the S2.5 fix.
        let author_hex = hex::encode(author.public().sign_pub_bytes());
        // `CHANNEL-RELAY-TRUSTS-CLAIMED-AUTHOR`: the scene became honest. Here
        // there stood `source_hash = [7u8; ADDRESS_LEN]` — an address belonging to
        // NONE of the scene's participants — and the relay still ran: the test
        // exercised exactly the path through which the authorship forgery ran.
        // Now the sender and the claimed author are one person.
        let author_src = author_delivery_hash(&author);
        let mut lxmf = fake_outcome_channel(author_src, &rid_hex, b"relayed hello");
        lxmf.relayed_from = Some(author_hex.clone());

        // No panic + re-fanout to the other members (EXCEPT owner and author).
        let pkts = super::prepare_relay_copies(&lxmf, &store, &owner);
        assert_eq!(
            pkts.len(),
            2,
            "owner re-fans to other1+other2 (excluding self+author)",
        );

        // Attribution rides along: each copy goes to one of the other members
        // and carries rel_from=author, the content byte-exact and the owner's
        // signature. TASK-170 §7.1: the funnel seals it at send.
        let mut dests: Vec<_> = pkts.iter().map(|copy| copy.dest).collect();
        dests.sort_unstable();
        let mut want = [author_delivery_hash(&other1), author_delivery_hash(&other2)];
        want.sort_unstable();
        assert_eq!(dests, want, "one copy per other member");
        for copy in &pkts {
            assert_eq!(
                copy.wire[..ADDRESS_LEN],
                copy.dest,
                "addressed to its member"
            );
            let parsed = min_lxmf::parse(&copy.wire).expect("parse relayed");
            assert_eq!(parsed.relayed_from.as_deref(), Some(author_hex.as_str()));
            assert_eq!(parsed.channel_id.as_deref(), Some(rid_hex.as_str()));
            assert_eq!(parsed.content, b"relayed hello");
            min_lxmf::verify(&parsed, &owner.public(), &copy.wire).expect("owner-signed");
        }
    }

    #[test]
    fn channel_relay_forged_rel_from_not_member_dropped() {
        // forge protection intact after S2.5: rel_from not a member → an empty relay.
        let owner = PrivateIdentity::generate();
        let member = PrivateIdentity::generate();
        let outsider = PrivateIdentity::generate();

        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner.public_hybrid_bytes(), "ch", RosterPolicy::Group, 1)
            .unwrap();
        let rid_hex = hex::encode(rid);
        store
            .roster_add_member(
                &rid,
                &member.public_hybrid_bytes(),
                min_store::roster::RosterRole::Member,
                2,
            )
            .unwrap();

        let mut lxmf = fake_outcome_channel(author_delivery_hash(&outsider), &rid_hex, b"x");
        lxmf.relayed_from = Some(hex::encode(outsider.public().sign_pub_bytes()));
        assert!(
            super::prepare_relay_copies(&lxmf, &store, &owner).is_empty(),
            "rel_from ∉ members ⇒ no relay (forge-protection)",
        );
    }

    /// `CHANNEL-RELAY-TRUSTS-CLAIMED-AUTHOR`: an authorship forgery INSIDE
    /// a channel. Both participants are legitimate members, neither is blocked, both
    /// earlier checks are green; only the match "who signed" ↔
    /// "who is named as author" lies. The owner re-signed such a post with his signature and
    /// sent it to all: recipients saw "Bob: …", which Bob did not write, and moderation
    /// was evaded by changing the claimed author.
    #[test]
    fn channel_relay_author_must_be_the_signer() {
        let owner = PrivateIdentity::generate();
        let mallory = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let other = PrivateIdentity::generate();

        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner.public_hybrid_bytes(), "ch", RosterPolicy::Group, 1)
            .unwrap();
        let rid_hex = hex::encode(rid);
        for (i, m) in [&mallory, &bob, &other].iter().enumerate() {
            store
                .roster_add_member(
                    &rid,
                    &m.public_hybrid_bytes(),
                    min_store::roster::RosterRole::Member,
                    2 + i as i64,
                )
                .unwrap();
        }

        // Scene control: Mallory is relayed on her own behalf — so the red below
        // is about the attribution, not about a broken relay in general.
        let mut honest =
            fake_outcome_channel(author_delivery_hash(&mallory), &rid_hex, b"post by mallory");
        honest.relayed_from = Some(hex::encode(mallory.public().sign_pub_bytes()));
        assert_eq!(
            super::prepare_relay_copies(&honest, &store, &owner).len(),
            2,
            "scene precondition: Mallory's honest post is relayed to bob+other",
        );

        // The same sender, the same roster, but Bob is named as the author.
        let mut forged = honest.clone();
        forged.relayed_from = Some(hex::encode(bob.public().sign_pub_bytes()));
        assert!(
            super::prepare_relay_copies(&forged, &store, &owner).is_empty(),
            "a member claiming to be another member is not relayed",
        );

        // The reverse: Bob's signature under a post named as Mallory's
        // post is also a forgery, and is also dropped.
        let mut swapped =
            fake_outcome_channel(author_delivery_hash(&bob), &rid_hex, b"post by mallory");
        swapped.relayed_from = Some(hex::encode(mallory.public().sign_pub_bytes()));
        assert!(
            super::prepare_relay_copies(&swapped, &store, &owner).is_empty(),
            "swapping sender and author is the same forgery",
        );

        // An unverified outcome is not relayed at all: the attribution rests on
        // the signature, and it has none.
        let mut unverified = honest.clone();
        unverified.verified = false;
        assert!(
            super::prepare_relay_copies(&unverified, &store, &owner).is_empty(),
            "an unverified post is not relayed",
        );
    }

    #[test]
    fn channel_relay_blocked_author_not_refanned() {
        // A-S4-group-wire S3 (D4): the owner blocks the author → re-fanout is empty;
        // unblock restores the relay.
        let owner = PrivateIdentity::generate();
        let author = PrivateIdentity::generate();
        let other = PrivateIdentity::generate();

        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner.public_hybrid_bytes(), "ch", RosterPolicy::Group, 1)
            .unwrap();
        let rid_hex = hex::encode(rid);
        for (i, m) in [&author, &other].iter().enumerate() {
            store
                .roster_add_member(
                    &rid,
                    &m.public_hybrid_bytes(),
                    min_store::roster::RosterRole::Member,
                    2 + i as i64,
                )
                .unwrap();
        }

        let author_ed = author.public().sign_pub_bytes();
        let mut lxmf =
            fake_outcome_channel(author_delivery_hash(&author), &rid_hex, b"blocked post");
        lxmf.relayed_from = Some(hex::encode(author_ed));

        // Sanity: before the block, the post is relayed to `other`.
        assert_eq!(
            super::prepare_relay_copies(&lxmf, &store, &owner).len(),
            1,
            "before the block — re-fanout to other",
        );

        // The owner blocks the author → re-fanout is empty (block check BEFORE fan-out).
        store.roster_block_author(&rid, &author_ed, 100).unwrap();
        assert!(
            super::prepare_relay_copies(&lxmf, &store, &owner).is_empty(),
            "a blocked author is not relayed (S3 owner moderation)",
        );

        // Unblock → the relay is restored.
        store.roster_unblock_author(&rid, &author_ed).unwrap();
        assert_eq!(
            super::prepare_relay_copies(&lxmf, &store, &owner).len(),
            1,
            "after unblock — re-fanout to other again",
        );
    }

    /// TASK-383: a channel with an author and a reader, the owner's store
    /// and the reader's.
    struct RelayScene {
        owner: PrivateIdentity,
        reader: PrivateIdentity,
        owner_store: min_store::Store,
        reader_store: min_store::Store,
        rid: [u8; 16],
    }

    fn relay_scene(authors: &[&PrivateIdentity]) -> RelayScene {
        let owner = PrivateIdentity::generate();
        let reader = PrivateIdentity::generate();
        let owner_store = min_store::Store::open_in_memory().unwrap();
        let rid = owner_store
            .roster_create(&owner.public_hybrid_bytes(), "ch", RosterPolicy::Group, 1)
            .unwrap();
        for (i, m) in authors.iter().copied().chain([&reader]).enumerate() {
            owner_store
                .roster_add_member(
                    &rid,
                    &m.public_hybrid_bytes(),
                    min_store::roster::RosterRole::Member,
                    2 + i as i64,
                )
                .unwrap();
        }
        // The reader joined by invite: its store knows the owner, not the
        // other members.
        let reader_store = min_store::Store::open_in_memory().unwrap();
        reader_store
            .roster_join(
                rid,
                &owner.public_hybrid_bytes(),
                "ch",
                RosterPolicy::Group,
                1,
                1,
            )
            .unwrap();
        RelayScene {
            owner,
            reader,
            owner_store,
            reader_store,
            rid,
        }
    }

    /// A member's post as it reaches the owner: signed by the author, who
    /// names itself, stamped `timestamp`.
    fn member_post(author: &PrivateIdentity, rid: &[u8; 16], timestamp: f64) -> LxmfOutcome {
        let mut post =
            fake_outcome_channel(author_delivery_hash(author), &hex::encode(rid), b"one post");
        post.relayed_from = Some(hex::encode(author.public().sign_pub_bytes()));
        post.timestamp = timestamp;
        post
    }

    /// The owner relays `post` at the wall time `at_ms`, and the reader takes
    /// its copy the way the receive path does.
    fn relay_to_reader(
        scene: &RelayScene,
        post: &LxmfOutcome,
        at_ms: u64,
        sink: &Option<EventSink>,
    ) {
        let copies = super::prepare_relay_copies(post, &scene.owner_store, &scene.owner);
        let reader_dest = author_delivery_hash(&scene.reader);
        let copy = copies
            .iter()
            .find(|c| c.dest == reader_dest)
            .expect("the owner relays the post to the reader");
        let parsed = min_lxmf::parse(&copy.wire).expect("parse relayed");
        min_lxmf::verify(&parsed, &scene.owner.public(), &copy.wire).expect("owner-signed");
        emit_lxmf_or_apply_receipt(
            Clock::virtual_paused(at_ms),
            sink,
            &scene.reader_store,
            &scene.reader,
            LxmfOutcome::from_parsed(parsed, true),
        );
    }

    fn channel_posts_told(rx: &mut mpsc::Receiver<NodeEvent>) -> usize {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter(|ev| matches!(ev, NodeEvent::ChannelPostReceived { .. }))
            .count()
    }

    /// TASK-383: the author resent its post after a lost ack, and the owner
    /// relayed it a second time 30 s later. The reader keeps one post and
    /// is told about it once.
    #[tokio::test(start_paused = true)]
    async fn a_post_relayed_twice_reaches_the_reader_once() {
        let author = PrivateIdentity::generate();
        let scene = relay_scene(&[&author]);
        let post = member_post(&author, &scene.rid, 1_750_000_000.5);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let sink = Some(EventSink::test(tx));

        relay_to_reader(&scene, &post, 1_750_000_001_000, &sink);
        relay_to_reader(&scene, &post, 1_750_000_031_000, &sink);

        assert_eq!(
            (
                scene.reader_store.roster_posts_count(&scene.rid).unwrap(),
                channel_posts_told(&mut rx),
            ),
            (1, 1),
            "(rows, ChannelPostReceived) at the reader",
        );
    }

    /// TASK-383: two authors stamp their posts with one timestamp. The
    /// reader keeps both: the author is part of the dedup key.
    #[tokio::test(start_paused = true)]
    async fn two_authors_with_one_stamp_are_two_posts() {
        let first = PrivateIdentity::generate();
        let second = PrivateIdentity::generate();
        let scene = relay_scene(&[&first, &second]);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let sink = Some(EventSink::test(tx));

        for author in [&first, &second] {
            let post = member_post(author, &scene.rid, 1_750_000_000.5);
            relay_to_reader(&scene, &post, 1_750_000_001_000, &sink);
        }

        assert_eq!(
            (
                scene.reader_store.roster_posts_count(&scene.rid).unwrap(),
                channel_posts_told(&mut rx),
            ),
            (2, 2),
            "(rows, ChannelPostReceived) at the reader",
        );
    }

    /// GROUP-leave-wire S2: empty-meta outcome.
    fn fake_outcome_roster_leave(
        source_hash: [u8; ADDRESS_LEN],
        roster_id_hex: &str,
        verified: bool,
    ) -> LxmfOutcome {
        LxmfOutcome {
            inbox_id: None,
            arrival: None,
            disappears: false,
            source_hash,
            destination_hash: [0; ADDRESS_LEN],
            timestamp: 1.0,
            title: Vec::new(),
            content: Vec::new(),
            verified,
            needs_bundle: false,
            not_stored: false,
            reply_quote: None,
            reply_to: None,
            delivery_ack: None,
            file_got: None,
            heard: Vec::new(),
            image: None,
            files: Vec::new(),
            read_to: None,
            reaction: None,
            channel_id: None,
            edit_ref: None,
            delete_target_ts: None,
            delete_received_ts: None,
            relayed_from: None,
            typing: false,
            roster_leave: Some(roster_id_hex.to_string()),
            roster_remove: None,
            roster_join_sig: None,
            kp_request: false,
            kp_response: None,
            mls_welcome: None,
            mls_commit: None,
            group_msg: None,
            welcome_relay: None,
            mls_left: None,
            mls_kicked: None,
            qr_invite_token: None,
            diag_pair: None,
            noss: None,
            nofwd: None,
            avatar: None,
            profile: None,
            photo: None,
            ss_taken: false,
            member_block: None,
            group_meta_frag: None,
            roster_invite_blob: None,
            group_ack: None,
            group_catchup: None,
            group_nack: None,
            resource_rhash_hex: None,
            via_relay: false,
            spooled_sender: None,
            duplicate: false,
            deferred: false,
            received_at_ms: None,
            attachments_dropped: 0,
            not_understood_meta: false,
            file_id: None,
            voice: false,
        }
    }

    /// GROUP-remove-wire S2: empty-meta outcome.
    fn fake_outcome_roster_remove(
        source_hash: [u8; ADDRESS_LEN],
        roster_id_hex: &str,
        member_identity_hex: &str,
    ) -> LxmfOutcome {
        LxmfOutcome {
            inbox_id: None,
            arrival: None,
            disappears: false,
            source_hash,
            destination_hash: [0; ADDRESS_LEN],
            timestamp: 1.0,
            title: Vec::new(),
            content: Vec::new(),
            verified: true,
            needs_bundle: false,
            not_stored: false,
            reply_quote: None,
            reply_to: None,
            delivery_ack: None,
            file_got: None,
            heard: Vec::new(),
            image: None,
            files: Vec::new(),
            read_to: None,
            reaction: None,
            channel_id: None,
            edit_ref: None,
            delete_target_ts: None,
            delete_received_ts: None,
            relayed_from: None,
            typing: false,
            roster_leave: None,
            roster_remove: Some(min_lxmf::RosterRemoveRef {
                roster_id_hex: roster_id_hex.to_string(),
                member_identity_hex: member_identity_hex.to_string(),
            }),
            roster_join_sig: None,
            kp_request: false,
            kp_response: None,
            mls_welcome: None,
            mls_commit: None,
            group_msg: None,
            welcome_relay: None,
            mls_left: None,
            mls_kicked: None,
            qr_invite_token: None,
            diag_pair: None,
            noss: None,
            nofwd: None,
            avatar: None,
            profile: None,
            photo: None,
            ss_taken: false,
            member_block: None,
            group_meta_frag: None,
            roster_invite_blob: None,
            group_ack: None,
            group_catchup: None,
            group_nack: None,
            resource_rhash_hex: None,
            via_relay: false,
            spooled_sender: None,
            duplicate: false,
            deferred: false,
            received_at_ms: None,
            attachments_dropped: 0,
            not_understood_meta: false,
            file_id: None,
            voice: false,
        }
    }

    #[test]
    fn channel_post_with_valid_owner_sender_emits_event() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "test", RosterPolicy::Group, 1_000)
            .unwrap();
        let rid_hex = hex::encode(rid);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        // source_hash = the owner's LXMF delivery dest (python-LXMF compat),
        // not the identity hash — the owner-verify compares exactly the dest hash.
        let owner_dest =
            min_identity::Destination::single_input(&owner.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash;
        let outcome = fake_outcome_channel(owner_dest, &rid_hex, b"hello");
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        let ev = rx.try_recv().expect("an event must arrive");
        match ev {
            NodeEvent::ChannelPostReceived {
                roster_id_hex,
                source_hash,
                content,
                ..
            } => {
                assert_eq!(roster_id_hex, rid_hex);
                assert_eq!(source_hash, owner_dest);
                assert_eq!(content, b"hello");
            }
            other => panic!("expected ChannelPostReceived, got {other:?}"),
        }
        assert!(rx.try_recv().is_err(), "there must be exactly one event");
    }

    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: empty meta outcome carrying an
    /// invite blob, as `LxmfOutcome::from_parsed` builds it for a verified
    /// sender.
    fn fake_outcome_roster_invite(
        source_hash: [u8; ADDRESS_LEN],
        invite_blob: Vec<u8>,
    ) -> LxmfOutcome {
        let mut o = fake_outcome_channel(source_hash, "", b"");
        o.channel_id = None;
        o.content = Vec::new();
        o.roster_invite_blob = Some(invite_blob);
        o
    }

    fn signed_invite(owner: &PrivateIdentity) -> Vec<u8> {
        min_store::roster_invite::sign_invite(owner, "test-channel", RosterPolicy::Group, 1_000)
            .unwrap()
    }

    /// Drain every event the dispatcher emitted for one outcome.
    fn run_invite_outcome(
        store: &min_store::Store,
        me: &PrivateIdentity,
        outcome: LxmfOutcome,
    ) -> Vec<NodeEvent> {
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx)),
            store,
            me,
            outcome,
        );
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            out.push(ev);
        }
        out
    }

    /// A valid invite pushed by its owner raises exactly one
    /// `RosterInviteReceived` with the blob's fields, and the store is NOT
    /// mutated: the roster appears only on an explicit accept from the UI.
    #[test]
    fn roster_invite_blob_with_valid_signature_emits_received_event_without_mutating_store() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let invite_blob = signed_invite(&owner);
        let outcome = fake_outcome_roster_invite(author_delivery_hash(&owner), invite_blob.clone());
        let events = run_invite_outcome(&store, &me, outcome);
        assert_eq!(
            events.len(),
            1,
            "exactly one event expected, got {events:?}"
        );
        match &events[0] {
            NodeEvent::RosterInviteReceived {
                roster_id_hex,
                name,
                policy,
                invite_bytes,
            } => {
                let parsed = min_store::roster_invite::parse_invite(&invite_blob).unwrap();
                assert_eq!(roster_id_hex, &hex::encode(parsed.roster_id));
                assert_eq!(name, "test-channel");
                assert_eq!(*policy, RosterPolicy::Group);
                assert_eq!(invite_bytes, &invite_blob);
            }
            other => panic!("expected RosterInviteReceived, got {other:?}"),
        }
        assert_eq!(
            store.roster_list().unwrap().len(),
            0,
            "receiving an invite must not create the roster without an explicit accept",
        );
    }

    /// `RELIABLE-LANE-REMOTE-SITES-REST`, measured: every screen policy a
    /// verified peer sends is one event, the repeats and the flips alike. The
    /// node keeps no policy, and dropping a flip would drop a peer's
    /// "no screenshots"; the app keeps the last event per peer instead, so the
    /// stream holds one slot of its parking (`EventFanout`).
    #[test]
    fn each_screen_policy_from_a_peer_is_one_event_the_last_one_wins() {
        let peer = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(8);
        let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let sink = Some(EventSink::new(events_tx, receipts_tx));
        let sent: Vec<bool> = (0..100).map(|n| n % 3 == 0).collect();
        for no_screenshot in &sent {
            let mut outcome = fake_outcome_channel(author_delivery_hash(&peer), "", b"");
            outcome.channel_id = None;
            outcome.content = Vec::new();
            outcome.noss = Some(*no_screenshot);
            emit_lxmf_or_apply_receipt(Clock::real(), &sink, &store, &me, outcome);
        }
        let mut seen = Vec::new();
        while let Ok(event) = receipts_rx.try_recv() {
            if let NodeEvent::ScreenPolicyReceived { no_screenshot, .. } = event {
                seen.push(no_screenshot);
            }
        }
        assert_eq!(seen, sent, "one event per policy, in order");
    }

    /// TASK-338 AC #2: "downloaded" unpins a sent file only when it is
    /// signed by the peer the file went to. The same receipt whose signature
    /// did not verify, and a genuine one from anyone else, change nothing.
    #[test]
    fn only_the_recipients_signed_file_got_unpins_the_file() {
        let me = PrivateIdentity::generate();
        let recipient = PrivateIdentity::generate();
        let stranger = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let file_id = [0x6Bu8; 32];
        let sealed = min_store::files::SealedFile {
            file_id,
            file_key: zeroize::Zeroizing::new([0x01; 32]),
            size: 1000,
            chunk_len: 65_536,
            content_hash: [0x02; 32],
        };
        store
            .file_insert(&sealed, "a.bin", "application/octet-stream", 1_000)
            .unwrap();
        store
            .outbox_insert_full(min_store::outbox::OutboxInsertFull {
                send_id: "sid-file",
                dest_hash: author_delivery_hash(&recipient),
                payload: b"wire",
                payload_kind: min_store::outbox::PayloadKind::RawLxmf,
                title: None,
                content: b"",
                now_ms: min_store::now_ms(),
                expires_at_ms: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(1.0),
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                file_id: Some(&file_id),
                voice: false,
            })
            .unwrap();
        let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(8);
        let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let sink = Some(EventSink::new(events_tx, receipts_tx));
        let my_dest = author_delivery_hash(&me);
        let receipt = |from: &PrivateIdentity| {
            min_lxmf::parse(&min_lxmf::build_file_got(from, my_dest, 2.0, &file_id)).unwrap()
        };

        let unverified = LxmfOutcome::from_parsed(receipt(&recipient), false);
        assert!(unverified.file_got.is_none(), "SEC-5 strips it");
        emit_lxmf_or_apply_receipt(Clock::real(), &sink, &store, &me, unverified);
        let foreign = LxmfOutcome::from_parsed(receipt(&stranger), true);
        assert_eq!(foreign.file_got, Some(file_id));
        emit_lxmf_or_apply_receipt(Clock::real(), &sink, &store, &me, foreign);
        assert!(!store.file_acked(&file_id).unwrap(), "still pinned");
        // TASK-508: the stripped receipt goes on as an empty message, and
        // `LxmfReceived` rides the reliable lane now; it is not the subject.
        let told: Vec<NodeEvent> = std::iter::from_fn(|| receipts_rx.try_recv().ok())
            .filter(|ev| !matches!(ev, NodeEvent::LxmfReceived { .. }))
            .collect();
        assert!(told.is_empty(), "no event: {told:?}");

        let genuine = LxmfOutcome::from_parsed(receipt(&recipient), true);
        emit_lxmf_or_apply_receipt(Clock::real(), &sink, &store, &me, genuine);
        assert!(store.file_acked(&file_id).unwrap());
        match receipts_rx.try_recv() {
            Ok(NodeEvent::FileDownloadedByPeer { file_id: id, peer }) => {
                assert_eq!(id, file_id);
                assert_eq!(peer, author_delivery_hash(&recipient));
            }
            other => panic!("expected FileDownloadedByPeer, got {other:?}"),
        }
    }

    /// TASK-209: the reliable lane is unbounded, so how many invite prompts
    /// one owner raises is decided here, not by the consumer's draining. The
    /// same invite pushed again raises nothing while its question is open,
    /// and fresh rosters stop at the owner's share of open questions.
    #[test]
    fn one_owners_invite_flood_stays_within_its_open_questions() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(8);
        let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let metrics = std::sync::Arc::new(crate::node::Metrics::default());
        let sink = Some(EventSink::new(events_tx, receipts_tx).with_metrics(metrics.clone()));
        let same = signed_invite(&owner);
        for n in 0..100 {
            let fresh = min_store::roster_invite::sign_invite(
                &owner,
                "flood",
                RosterPolicy::Group,
                2_000 + n,
            )
            .unwrap();
            for blob in [same.clone(), fresh] {
                let outcome = fake_outcome_roster_invite(author_delivery_hash(&owner), blob);
                emit_lxmf_or_apply_receipt(Clock::real(), &sink, &store, &me, outcome);
            }
        }
        let mut prompts = 0;
        while receipts_rx.try_recv().is_ok() {
            prompts += 1;
        }
        assert_eq!(
            prompts,
            crate::roster_prompts::ROSTER_INVITE_PROMPTS_PER_OWNER,
            "one per roster, the owner's share of rosters"
        );
        let snap = metrics.snapshot();
        assert_eq!(
            (snap.roster_invite_repeat, snap.roster_invite_refused),
            (99, 97),
            "the first push of the repeated invite asked"
        );
    }

    /// A flipped signature bit makes `parse_invite` refuse, and no event is
    /// raised: nobody can pass off an unsigned blob as someone's invite.
    #[test]
    fn roster_invite_blob_with_tampered_signature_is_dropped_silently() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let mut invite_blob = signed_invite(&owner);
        let last = invite_blob.len() - 1;
        invite_blob[last] ^= 0x01;
        let outcome = fake_outcome_roster_invite(author_delivery_hash(&owner), invite_blob);
        let events = run_invite_outcome(&store, &me, outcome);
        assert!(
            events.is_empty(),
            "tampered signature must raise no event, got {events:?}"
        );
    }

    /// Owner-only v1: a genuine blob relayed by someone who is not its owner
    /// raises no prompt. The control arm is the valid-signature test above:
    /// the same blob from the owner's address does raise one.
    #[test]
    fn roster_invite_blob_pushed_by_non_owner_is_dropped() {
        let owner = PrivateIdentity::generate();
        let relayer = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let outcome =
            fake_outcome_roster_invite(author_delivery_hash(&relayer), signed_invite(&owner));
        let events = run_invite_outcome(&store, &me, outcome);
        assert!(
            events.is_empty(),
            "an invite whose sender is not the roster owner must be dropped, got {events:?}",
        );
    }

    /// An invite to a roster we already hold raises no prompt: accepting it
    /// would only fail on the existing row (`roster_join` inserts).
    #[test]
    fn roster_invite_for_an_already_joined_roster_raises_no_prompt() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let invite_blob = signed_invite(&owner);
        let invite = min_store::roster_invite::parse_invite(&invite_blob).unwrap();
        store
            .roster_join(
                invite.roster_id,
                &invite.owner_identity,
                &invite.name,
                invite.policy,
                invite.created_at_ms,
                2_000,
            )
            .unwrap();
        let outcome = fake_outcome_roster_invite(author_delivery_hash(&owner), invite_blob);
        let events = run_invite_outcome(&store, &me, outcome);
        assert!(
            events.is_empty(),
            "an invite to an already-held roster must not prompt again, got {events:?}",
        );
    }

    /// MSGR-DELIVERY: the queue is given up ONLY by TTL. The contract of
    /// `retry::next_backoff` (None after MAX_ATTEMPTS) is deliberately not
    /// applied here — otherwise a 7-day queue would die after about 5 hours.
    #[test]
    fn delivery_backoff_grows_and_never_gives_up() {
        let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(1);
        let first = super::delivery_backoff_ms(1, &mut rng);
        let later = super::delivery_backoff_ms(4, &mut rng);
        assert!(
            first > 0 && later > first,
            "backoff grows: {first} → {later}"
        );
        let cap = min_store::retry::MAX.as_millis() as i64;
        for attempts in [min_store::retry::MAX_ATTEMPTS, 1_000, u32::MAX] {
            let ms = super::delivery_backoff_ms(attempts, &mut rng);
            assert_eq!(
                ms, cap,
                "after the attempts are exhausted we keep to the ceiling interval rather than \
                    giving up",
            );
        }
    }

    #[test]
    fn queue_ttl_boundary_is_inclusive() {
        let p = super::DeliveryPolicy::from_config(&crate::config::OutboxConfig {
            tick_interval_secs: 10,
            unacked_deadline_secs: 30,
            queue_ttl_secs: 60,
            offline_handoff_after_attempts: 1,
            redrive_on_announce: Default::default(),
            waiting_status_after_secs: 3600,
            backoff_seed: None,
        });
        assert_eq!(p.ack_deadline_at(1_000), 31_000);
        assert!(!p.queue_expired(0, 59_999));
        assert!(p.queue_expired(0, 60_000));
    }

    /// MSGR-DELIVERY (SIM-FIND-8): an incoming ACK moves the queue row into
    /// "delivered" and addresses the event to the right bubble by `send_id`.
    /// A duplicate ACK does not change the status (idempotence of the SIM-FIND-4 class).
    #[test]
    fn delivery_ack_marks_row_delivered_and_is_idempotent() {
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let peer = [0x42u8; ADDRESS_LEN];
        let msg_hash = [0x9Fu8; 16];
        let id = store
            .outbox_insert_full(min_store::outbox::OutboxInsertFull {
                send_id: "snd-1",
                dest_hash: peer,
                payload: &[],
                payload_kind: min_store::outbox::PayloadKind::Empty,
                title: None,
                content: b"hi",
                now_ms: 1_000,
                expires_at_ms: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp_f64: None,
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                file_id: None,
                voice: false,
            })
            .unwrap();
        store
            .outbox_set_retry_frame(id, b"ct", 2, &msg_hash)
            .unwrap();
        store.outbox_promote_to_in_flight_until(id, 31_000).unwrap();

        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let sink = Some(EventSink::test(tx.clone()));
        let outcome = fake_outcome_delivery_ack(peer, msg_hash);
        emit_lxmf_or_apply_receipt(Clock::real(), &sink, &store, &me, outcome);

        match rx.try_recv().expect("an event must arrive") {
            NodeEvent::SendReceipt { send_id, status } => {
                assert_eq!(send_id, "snd-1");
                assert!(matches!(status, crate::SendStatus::Delivered { .. }));
            }
            other => panic!("expected SendReceipt, got {other:?}"),
        }
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().status,
            min_store::outbox::Status::DeliveredLxmf,
        );

        // A duplicate: the status is the same, no rollbacks.
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &sink,
            &store,
            &me,
            fake_outcome_delivery_ack(peer, msg_hash),
        );
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().status,
            min_store::outbox::Status::DeliveredLxmf,
        );
    }

    /// An ACK for an unknown hash (the row was cleaned by retention / someone else's confirmation)
    /// — a silent no-op, with no event and no panic.
    #[test]
    fn delivery_ack_for_unknown_hash_is_silent_noop() {
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            fake_outcome_delivery_ack([0x11u8; ADDRESS_LEN], [0xEEu8; min_lxmf::DELIVERY_ACK_LEN]),
        );
        assert!(rx.try_recv().is_err(), "there must be no event");
    }

    #[test]
    fn channel_post_with_forged_sender_silently_dropped() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "t", RosterPolicy::Group, 1)
            .unwrap();
        let rid_hex = hex::encode(rid);
        let attacker = PrivateIdentity::generate();
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        // attacker.hash != owner.hash, but channel_id is correct — a forgery.
        let outcome = fake_outcome_channel(attacker.public().hash(), &rid_hex, b"evil");
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        assert!(
            rx.try_recv().is_err(),
            "forged sender ⇒ silent drop, NOT ChannelPostReceived and NOT LxmfReceived"
        );
    }

    #[test]
    fn channel_post_for_unknown_roster_silently_dropped() {
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        // There is no roster in the store.
        let outcome = fake_outcome_channel([7u8; ADDRESS_LEN], "00".repeat(16).as_str(), b"x");
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        assert!(rx.try_recv().is_err(), "unknown roster ⇒ silent drop");
    }

    #[test]
    fn channel_post_with_invalid_hex_silently_dropped() {
        let me = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let outcome =
            fake_outcome_channel([7u8; ADDRESS_LEN], "not-hex-32-char-zzzzzzzzzzzzzzz", b"x");
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        assert!(rx.try_recv().is_err());
    }

    // ---------------- GROUP-leave-wire / GROUP-remove-wire S2 ----------------

    /// The owner receives a leave from a member — the member disappears from roster_members.
    #[test]
    fn roster_leave_owner_removes_member_emits_left() {
        let owner = PrivateIdentity::generate();
        let member = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let member_id = member.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "g", RosterPolicy::Group, 1_000)
            .unwrap();
        store
            .roster_add_member(
                &rid,
                &member_id,
                min_store::roster::RosterRole::Member,
                1_000,
            )
            .unwrap();
        let rid_hex = hex::encode(rid);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        // source_hash = the member's delivery dest (python-LXMF compat), not the identity hash —
        // roster_leave checks the dest hash against the roster members.
        let member_dest =
            min_identity::Destination::single_input(&member.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash;
        let outcome = fake_outcome_roster_leave(member_dest, &rid_hex, true);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &owner,
            outcome,
        );
        match rx.try_recv().expect("an event must arrive") {
            NodeEvent::RosterMemberLeft {
                roster_id_hex,
                member_source_hash,
            } => {
                assert_eq!(roster_id_hex, rid_hex);
                assert_eq!(member_source_hash, member_dest);
            }
            other => panic!("expected RosterMemberLeft, got {other:?}"),
        }
        let members = store.roster_list_members(&rid).unwrap();
        // Only the owner is left (he is auto-added in roster_create).
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].member_identity, owner_id);
    }

    /// SEC-5: from_parsed zeroes roster_leave/roster_remove when !verified
    /// (an attacker cannot expel a member from someone else's group / cannot
    /// forge a remove on behalf of the owner). The test is built on the real
    /// build_roster_leave/build_roster_remove → parse round-trip, so as not to
    /// construct an LxmfMessage by hand (some fields are private).
    #[test]
    fn from_parsed_strips_roster_meta_on_unverified() {
        let alice = PrivateIdentity::generate();
        let bob_dest = [0xAAu8; ADDRESS_LEN];
        let rid_hex = "aa".repeat(16);
        // roster_leave round-trip
        let wire = min_lxmf::build_roster_leave(&alice, bob_dest, 1.0, &rid_hex);
        let parsed = min_lxmf::parse(&wire).expect("parse roster_leave");
        let stripped = LxmfOutcome::from_parsed(parsed.clone(), false);
        assert!(
            stripped.roster_leave.is_none(),
            "SEC-5: roster_leave zeroed"
        );
        let kept = LxmfOutcome::from_parsed(parsed, true);
        assert_eq!(kept.roster_leave.as_deref(), Some(rid_hex.as_str()));
        // roster_remove round-trip
        let mid_hex = "cc".repeat(64);
        let wire2 = min_lxmf::build_roster_remove(&alice, bob_dest, 1.0, &rid_hex, &mid_hex);
        let parsed2 = min_lxmf::parse(&wire2).expect("parse roster_remove");
        let stripped2 = LxmfOutcome::from_parsed(parsed2.clone(), false);
        assert!(
            stripped2.roster_remove.is_none(),
            "SEC-5: roster_remove zeroed"
        );
        let kept2 = LxmfOutcome::from_parsed(parsed2, true);
        let rr = kept2.roster_remove.expect("the verified branch propagates");
        assert_eq!(rr.roster_id_hex, rid_hex);
        assert_eq!(rr.member_identity_hex, mid_hex);
    }

    /// sender_hash matches no member → silent drop (forge protection).
    #[test]
    fn roster_leave_forged_sender_not_member_silent_drop() {
        let owner = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "g", RosterPolicy::Group, 1_000)
            .unwrap();
        let rid_hex = hex::encode(rid);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        // The same class as `ROSTER-REMOVE-RECV-IDHASH`: the forgery must be
        // checked with the CORRECT kind of hash. With the identity hash the drop would come
        // from a mismatch of kinds, and not from "the sender is not a member".
        let outcome = fake_outcome_roster_leave(sender_source_hash(&attacker), &rid_hex, true);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &owner,
            outcome,
        );
        assert!(rx.try_recv().is_err());
    }

    /// `ROSTER-REMOVE-RECV-IDHASH`: the `source_hash` of an incoming LXMF is
    /// the sender's **delivery dest** (`min_lxmf::lxmf_source_hash`), not its
    /// identity hash. We compute it here via `Destination::single_input`, and
    /// not via the product `lxmf_dest_hash_of` — otherwise the test would agree
    /// with the code by construction and would not catch a repeat of the same substitution.
    fn sender_source_hash(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        min_identity::Destination::single_input(&who.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    /// member_identity == me → roster_delete + RosterRemovedSelf.
    #[test]
    fn roster_remove_self_emits_removed_self() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let me_id = me.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "g", RosterPolicy::Group, 1_000)
            .unwrap();
        store
            .roster_add_member(&rid, &me_id, min_store::roster::RosterRole::Member, 1_000)
            .unwrap();
        let rid_hex = hex::encode(rid);
        // S8c: the remove wire carries the CORE 64B (self-check by core, prefix-match).
        let me_id_hex = hex::encode(&me_id[..64]);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let outcome = fake_outcome_roster_remove(sender_source_hash(&owner), &rid_hex, &me_id_hex);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        match rx.try_recv().expect("an event must arrive") {
            NodeEvent::RosterRemovedSelf { roster_id_hex } => {
                assert_eq!(roster_id_hex, rid_hex);
            }
            other => panic!("expected RosterRemovedSelf, got {other:?}"),
        }
        // The roster is deleted locally (cascade removes members via FK).
        assert!(store.roster_get(&rid).unwrap().is_none());
    }

    /// Another member removed → roster_remove_member + RosterMemberRemoved.
    #[test]
    fn roster_remove_other_emits_removed() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let me_id = me.public_hybrid_bytes();
        let bob_id = bob.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "g", RosterPolicy::Group, 1_000)
            .unwrap();
        store
            .roster_add_member(&rid, &me_id, min_store::roster::RosterRole::Member, 1_000)
            .unwrap();
        store
            .roster_add_member(&rid, &bob_id, min_store::roster::RosterRole::Member, 1_000)
            .unwrap();
        let rid_hex = hex::encode(rid);
        // S8c: the remove wire carries CORE 64B (prefix-match against the 2016B storage).
        let bob_id_hex = hex::encode(&bob_id[..64]);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let outcome = fake_outcome_roster_remove(sender_source_hash(&owner), &rid_hex, &bob_id_hex);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        match rx.try_recv().expect("an event must arrive") {
            NodeEvent::RosterMemberRemoved {
                roster_id_hex,
                member_identity_hex,
            } => {
                assert_eq!(roster_id_hex, rid_hex);
                assert_eq!(member_identity_hex, bob_id_hex);
            }
            other => panic!("expected RosterMemberRemoved, got {other:?}"),
        }
        // The roster is alive, but Bob is removed; me + owner remain.
        let members = store.roster_list_members(&rid).unwrap();
        assert_eq!(members.len(), 2);
        assert!(members.iter().all(|m| m.member_identity != bob_id));
    }

    /// `GROUP-ROSTER-NEVER-REACHES-JOINERS`: resolving credentials by the
    /// announce-verified `path_table`.
    ///
    /// This is exactly the half for whose sake the cheap workaround was rejected
    /// ("learn the pair from the packet's sender"): here the key with which the
    /// announce is signed and the credential key are one and the same, so the link between the
    /// address and
    /// the group member is proven, not assumed.
    #[test]
    fn credentials_resolve_only_through_announce_verified_keys() {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let stranger = PrivateIdentity::generate();
        // TASK-293: the address a member is resolved to is its delivery one.
        let delivery = |who: &PrivateIdentity| {
            min_identity::Destination::single_input(&who.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash
        };
        let alice_dest = delivery(&alice);
        let bob_dest = delivery(&bob);

        let mut pt = min_path::PathTable::new();
        for (dest, who) in [(alice_dest, &alice), (bob_dest, &bob)] {
            pt.seed(
                dest,
                min_path::PathEntry {
                    public_identity: who.public(),
                    hops: 1,
                    app_data: Vec::new(),
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
        }

        let creds = vec![
            alice.public().sign_pub_bytes().to_vec(),
            bob.public().sign_pub_bytes().to_vec(),
            // This is not in the path_table — and it must not resolve.
            stranger.public().sign_pub_bytes().to_vec(),
        ];
        let got = super::resolve_members_via_path_table(&pt, &creds);

        assert_eq!(got.len(), 2, "resolves exactly what the announce confirmed");
        assert!(got.iter().any(|(d, c)| *d == alice_dest && c == &creds[0]));
        assert!(got.iter().any(|(d, c)| *d == bob_dest && c == &creds[1]));
        assert!(
            !got.iter().any(|(d, _)| *d == [0u8; ADDRESS_LEN]),
            "an unknown key must not turn into a placeholder address"
        );
    }

    /// `ROSTER-ADMIN-REMOVE-DEAD`: a scene "owner, admin, two ordinary members".
    /// Returns `(store, rid, rid_hex, me, admin, bob, owner)`.
    #[allow(clippy::type_complexity)]
    fn roster_with_an_admin() -> (
        min_store::Store,
        [u8; 16],
        String,
        PrivateIdentity,
        PrivateIdentity,
        PrivateIdentity,
        PrivateIdentity,
    ) {
        let owner = PrivateIdentity::generate();
        let admin = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(
                &owner.public_hybrid_bytes(),
                "g",
                RosterPolicy::Group,
                1_000,
            )
            .unwrap();
        store
            .roster_add_member(
                &rid,
                &admin.public_hybrid_bytes(),
                min_store::roster::RosterRole::Admin,
                1_000,
            )
            .unwrap();
        for who in [&me, &bob] {
            store
                .roster_add_member(
                    &rid,
                    &who.public_hybrid_bytes(),
                    min_store::roster::RosterRole::Member,
                    1_000,
                )
                .unwrap();
        }
        let rid_hex = hex::encode(rid);
        (store, rid, rid_hex, me, admin, bob, owner)
    }

    /// `ROSTER-ADMIN-REMOVE-DEAD`: the `Admin` role existed in the model, in the
    /// store and in the FFI — and meant nothing on the wire: the receiver checked the
    /// sender ONLY against the owner, so no admin-remove was applied by any recipient.
    /// Now it is applied.
    #[test]
    fn roster_admin_remove_is_honored() {
        let (store, rid, rid_hex, me, admin, bob, _owner) = roster_with_an_admin();
        let bob_id_hex = hex::encode(&bob.public_hybrid_bytes()[..64]);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let outcome = fake_outcome_roster_remove(sender_source_hash(&admin), &rid_hex, &bob_id_hex);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        match rx.try_recv().expect("admin-remove must apply") {
            NodeEvent::RosterMemberRemoved {
                member_identity_hex,
                ..
            } => assert_eq!(member_identity_hex, bob_id_hex),
            other => panic!("expected RosterMemberRemoved, got {other:?}"),
        }
        let members = store.roster_list_members(&rid).unwrap();
        assert!(members
            .iter()
            .all(|m| m.member_identity != bob.public_hybrid_bytes()));
    }

    /// A control arm to the previous one: "applied" must not mean
    /// "applied from anyone". An ordinary member has no `Kick` right, and
    /// his remove is still silently dropped.
    #[test]
    fn roster_plain_member_remove_still_dropped() {
        let (store, rid, rid_hex, me, _admin, bob, _owner) = roster_with_an_admin();
        // The sender is Bob himself (an ordinary member), the target is another ordinary one (me).
        let me_id_hex = hex::encode(&me.public_hybrid_bytes()[..64]);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let outcome = fake_outcome_roster_remove(sender_source_hash(&bob), &rid_hex, &me_id_hex);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        assert!(
            rx.try_recv().is_err(),
            "an ordinary member has no right to remove"
        );
        assert!(store.roster_get(&rid).unwrap().is_some(), "roster in place");
    }

    /// The hierarchy is the same as for groups: `can(Admin, Kick, Owner)` = false.
    /// Without this, "reviving" the role would give the admin the right to remove the owner.
    #[test]
    fn roster_admin_cannot_remove_the_owner() {
        let (store, rid, rid_hex, me, admin, _bob, owner) = roster_with_an_admin();
        let owner_id_hex = hex::encode(&owner.public_hybrid_bytes()[..64]);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let outcome =
            fake_outcome_roster_remove(sender_source_hash(&admin), &rid_hex, &owner_id_hex);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        assert!(rx.try_recv().is_err(), "admin does not remove the owner");
        assert!(store
            .roster_list_members(&rid)
            .unwrap()
            .iter()
            .any(|m| m.member_identity == owner.public_hybrid_bytes()));
    }

    /// sender_hash ≠ hash(owner) → silent drop (forge).
    #[test]
    fn roster_remove_forged_owner_silent_drop() {
        let owner = PrivateIdentity::generate();
        let me = PrivateIdentity::generate();
        let attacker = PrivateIdentity::generate();
        let owner_id = owner.public_hybrid_bytes();
        let me_id = me.public_hybrid_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        let rid = store
            .roster_create(&owner_id, "g", RosterPolicy::Group, 1_000)
            .unwrap();
        store
            .roster_add_member(&rid, &me_id, min_store::roster::RosterRole::Member, 1_000)
            .unwrap();
        let rid_hex = hex::encode(rid);
        let me_id_hex = hex::encode(me_id);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        // The forgery is checked with the CORRECT kind of hash: someone else's delivery dest
        // against the owner's. Previously the identity hash stood here, and the "drop"
        // would come from a mismatch of hash KINDS, and not from a foreign author —
        // that is, the test would pass on a broken check too.
        let outcome =
            fake_outcome_roster_remove(sender_source_hash(&attacker), &rid_hex, &me_id_hex);
        emit_lxmf_or_apply_receipt(
            Clock::real(),
            &Some(EventSink::test(tx.clone())),
            &store,
            &me,
            outcome,
        );
        assert!(rx.try_recv().is_err());
        // The roster and me are intact.
        assert!(store.roster_get(&rid).unwrap().is_some());
        assert_eq!(store.roster_list_members(&rid).unwrap().len(), 2);
    }

    // PQ-BODY-1 P3-C.2: secure establish timeout + the recipient's known static ML-KEM
    // prekey → `try_pq_offline_propagation` seals a PQ
    // offline envelope and initiates an upload Link to the propagation node. We check:
    // (1) the envelope is addressed to B and the node CANNOT read it (red-line);
    // (2) B decrypts the body byte for byte with its static dk;
    // (3) a broadcast LinkRequest to the node + the outbox row promoted
    //     (the row is alive, NOT mark_dead — fail-closed PQ, not classic opportunistic).
    //
    // `PKT-F10b` added a second axis — what we pay for the upload. Both arms run on
    // one body (`run_pq_offline_propagation`), because they differ in exactly
    // two places: the envelope version and `identify_on_up`.
    #[tokio::test]
    async fn pq_offline_propagation_seals_stamped_ver4_by_default() {
        let (envelope, broadcasts) = run_pq_offline_propagation(
            crate::config::PropagationConfig {
                // Cheap work: the test is about the mechanism, not about the cost of brute force.
                stamp_cost: 4,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("pre-key known → PQ upload");

        assert_eq!(envelope[0], 0xC0, "0xC0 propagation prefix");
        assert_eq!(
            envelope[1],
            min_ratchet::offline_envelope::OFFLINE_ENVELOPE_VER_MAILBOX_STAMPED,
            "default = pay with work ⇒ the stamped mailbox version"
        );
        assert!(
            crate::stamp::validate_envelope_stamp(&envelope, 4),
            "the stamp matches the cost that was paid"
        );
        assert_eq!(broadcasts, 1, "one LinkRequest broadcast");
    }

    /// `PKT-F10b`, the second arm: `upload_auth = "identify"` — the envelope `ver=3`
    /// for free, but a `LINKIDENTIFY` goes out on the Link once it is up. The flag is set
    /// here; the sending of the packet itself lives in the LP branch of `node_loop`.
    #[tokio::test]
    async fn pq_offline_propagation_identify_arm_seals_unstamped_ver3() {
        let (envelope, _broadcasts) = run_pq_offline_propagation(
            crate::config::PropagationConfig {
                upload_auth: crate::config::UploadAuth::Identify,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("pre-key known → PQ upload");

        assert_eq!(
            envelope[1],
            min_ratchet::offline_envelope::OFFLINE_ENVELOPE_VER_MAILBOX,
            "name instead of work ⇒ envelope without stamp"
        );
    }

    /// `PKT-F10d` **G1**: to whom the node gives mail.
    ///
    /// The address in the request is a claim. The proof is one thing: `LINKIDENTIFY` plus
    /// the link "address ↔ core key set" from the signed card. Four outcomes
    /// are checked together, because a hole here means not "inconvenient", but
    /// "anyone takes someone else's mail and deletes it from the owner".
    #[test]
    fn sync_authorization_needs_both_a_name_and_a_binding() {
        use super::authorize_sync_dest;
        use crate::config::{PropagationAdmission, PropagationConfig};
        use crate::propagation::sync::SyncStatus;
        use crate::propagation::PropagationGate;
        use min_identity::{Destination, PrivateIdentity, PublicIdentity};
        use min_path::PathTable;
        use min_store::known_dest::KnownDest;

        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let stranger = PrivateIdentity::generate();
        let path_table = PathTable::new();
        let store = min_store::Store::open_in_memory().unwrap();
        // The default is Open: admission rejects nobody, all the earlier outcomes are as before.
        let open = PropagationGate::from_config(&PropagationConfig::default());

        // (1) Did not identify itself — a refusal before all other checks.
        assert_eq!(
            authorize_sync_dest(bob_dest, None, None, &path_table, &store, &open),
            SyncStatus::NoIdentity
        );
        // (2) Identified, but the node does not know the "address ↔ keys" link: it did not
        // hear the card. There is nothing to check ownership with ⇒ NotFound, not "fine, I
        // believe".
        assert_eq!(
            authorize_sync_dest(
                bob_dest,
                Some(bob.public_bytes()),
                None,
                &path_table,
                &store,
                &open
            ),
            SyncStatus::NotFound
        );

        store
            .known_dest_upsert(&KnownDest {
                dest_hash: bob_dest,
                identity_pub: bob.public().hybrid_bytes().unwrap(),
                next_hop: None,
                hops: 0,
                last_seen_ms: 1_000,
                prekey: None,
            })
            .unwrap();

        // (3) The link exists and the core key set matches — its own address.
        assert_eq!(
            authorize_sync_dest(
                bob_dest,
                Some(bob.public_bytes()),
                None,
                &path_table,
                &store,
                &open
            ),
            SyncStatus::Ok
        );
        // (4) A stranger proved HIS key but asks for Bob's mail — a refusal.
        assert_eq!(
            authorize_sync_dest(
                bob_dest,
                Some(stranger.public_bytes()),
                None,
                &path_table,
                &store,
                &open
            ),
            SyncStatus::NoAccess,
            "proving one's own key ≠ owning someone else's address"
        );

        // (5) `PROP-NO-ADMISSION-NO-THROTTLE`: a private node (`AllowList`) with
        // Bob in the list. The lever of the scene is membership: the owner of the address, BUT not
        // admitted, is rejected BEFORE the ownership check; the admitted one passes.
        let bob_core = hex::encode(
            PublicIdentity::from_bytes(&bob.public_bytes())
                .unwrap()
                .hash(),
        );
        let private = PropagationGate::from_config(&PropagationConfig {
            admission: PropagationAdmission::AllowList,
            allowed_uploaders: vec![bob_core],
            ..PropagationConfig::default()
        });
        // Bob is admitted and owns the address ⇒ Ok (the same link as in (3)).
        assert_eq!(
            authorize_sync_dest(
                bob_dest,
                Some(bob.public_bytes()),
                None,
                &path_table,
                &store,
                &private
            ),
            SyncStatus::Ok
        );
        // The stranger proved his key, but is NOT on the admission list ⇒ NoAccess before
        // the ownership check (he has someone else's address anyway, but the refusal is by
        // admission).
        assert_eq!(
            authorize_sync_dest(
                bob_dest,
                Some(stranger.public_bytes()),
                None,
                &path_table,
                &store,
                &private
            ),
            SyncStatus::NoAccess,
            "a private node does not admit anyone absent from allowed_uploaders"
        );
    }

    /// `LINK-PQ-UPGRADE` §5.4: on an upgraded Link the mailbox is the address
    /// the upgrade proved. The node needs no visiting card for it, and a
    /// card cannot widen it: another address is refused even when its card's
    /// core is the proved one. The admission list still applies first.
    #[test]
    fn upgraded_link_takes_only_the_proved_mailbox() {
        use super::authorize_sync_dest;
        use crate::config::{PropagationAdmission, PropagationConfig};
        use crate::propagation::sync::SyncStatus;
        use crate::propagation::PropagationGate;
        use min_identity::{Destination, PrivateIdentity, PublicIdentity};
        use min_path::PathTable;
        use min_store::known_dest::KnownDest;

        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let other_dest = Destination::single_input(&bob.public(), "lxmf", &["other"])
            .unwrap()
            .hash;
        let path_table = PathTable::new();
        let store = min_store::Store::open_in_memory().unwrap();
        let open = PropagationGate::from_config(&PropagationConfig::default());
        let core = Some(bob.public_bytes());

        // No card at all: the proved address is enough.
        assert_eq!(
            authorize_sync_dest(bob_dest, core, Some(bob_dest), &path_table, &store, &open),
            SyncStatus::Ok
        );
        // A card for another address with the same core: still refused — the
        // Link proved `bob_dest`, not whatever a card binds to the core.
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: other_dest,
                identity_pub: bob.public().to_bytes().to_vec(),
                next_hop: None,
                hops: 1,
                last_seen_ms: 1_000,
                prekey: None,
            })
            .unwrap();
        assert_eq!(
            authorize_sync_dest(other_dest, core, Some(bob_dest), &path_table, &store, &open),
            SyncStatus::NoAccess
        );
        // Control: the same card on a classical Link is accepted.
        assert_eq!(
            authorize_sync_dest(other_dest, core, None, &path_table, &store, &open),
            SyncStatus::Ok
        );
        // The admission list is checked before the proved address.
        let private = PropagationGate::from_config(&PropagationConfig {
            admission: PropagationAdmission::AllowList,
            allowed_uploaders: vec![hex::encode(
                PublicIdentity::from_bytes(&PrivateIdentity::generate().public_bytes())
                    .unwrap()
                    .hash(),
            )],
            ..PropagationConfig::default()
        });
        assert_eq!(
            authorize_sync_dest(
                bob_dest,
                core,
                Some(bob_dest),
                &path_table,
                &store,
                &private
            ),
            SyncStatus::NoAccess
        );
    }

    /// `PROP-SYNC-WANT-RESTARTS-BODIES`: a repeated `want` for the same
    /// `transient_id` started a SECOND transfer of the same envelope.
    ///
    /// The `List` arm filters the page by `delivery_in_flight_ids()`; the
    /// `Want` arm, forty lines lower, had no filter at all. A stored
    /// row is removed only by a proof, so the envelope is available without limit, and
    /// each call put a `ResourceSender` into `outgoing` without a cap and held a copy
    /// of the envelope with its zstd stream until `TxTick::Failed` — a whole retry cycle.
    /// A request for 16 ids weighs about 92 B and raised up to 16 transfers of about 1 MiB each.
    ///
    /// The counter — `delivery_in_flight_ids().count()`: with a working filter 1,
    /// with the old code 2. This is not "did not crash", but the number of transfers actually
    /// opened on the Link.
    #[tokio::test]
    async fn repeated_want_for_the_same_envelope_starts_one_transfer() {
        use super::serve_sync_request;
        use crate::config::PropagationConfig;
        use crate::link::state::{LinkRegistry, LinkRole, LinkSession, LinkState, LinkTargetKind};
        use crate::propagation::sync::{SyncRequest, TRANSIENT_ID_LEN};
        use crate::propagation::{PropagationGate, PropagationThrottle};
        use min_identity::{Destination, PrivateIdentity};
        use min_store::known_dest::KnownDest;
        use min_transport::{Transport, TransportAddr, TransportEvent};
        use std::sync::{Arc, Mutex};
        use std::time::Instant;
        use zeroize::Zeroizing;

        struct CaptureTransport {
            sent: Arc<Mutex<usize>>,
        }
        impl Transport for CaptureTransport {
            async fn broadcast(&self, _b: Vec<u8>) -> usize {
                *self.sent.lock().unwrap() += 1;
                1
            }
            async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
                1
            }
            async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
                Ok(())
            }
            async fn recv(&mut self) -> Option<TransportEvent> {
                None
            }
        }

        const LINK_ID: [u8; min_packet::LINK_ID_LEN] = [0x71; min_packet::LINK_ID_LEN];
        const TID: [u8; TRANSIENT_ID_LEN] = [0xA5; TRANSIENT_ID_LEN];

        // The client collects ITS OWN mail: the "address ↔ keys" link is on disk, and
        // `LINKIDENTIFY` has already proven the core key set.
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let store = min_store::Store::open_in_memory().unwrap();
        store
            .known_dest_upsert(&KnownDest {
                dest_hash: bob_dest,
                identity_pub: bob.public().hybrid_bytes().unwrap(),
                next_hop: None,
                hops: 0,
                last_seen_ms: 1_000,
                prekey: None,
            })
            .unwrap();
        assert!(
            store
                .propagation_store(&TID, &bob_dest, &vec![0x5Cu8; 4096], 1_000, None)
                .unwrap(),
            "scene precondition: the envelope sits in the node's queue"
        );

        let now = Instant::now();
        let mut link_registry = LinkRegistry::new();
        let _ = link_registry.insert(LinkSession {
            established_hops: None,
            link_id: LINK_ID,
            derived_key: Zeroizing::new([0x2Bu8; 64]),
            role: LinkRole::Responder,
            target_kind: LinkTargetKind::Propagation,
            state: LinkState::Active,
            activated_at: now,
            last_inbound: now,
            last_keepalive_sent: None,
            awaiting_reply_since: None,
            verified_identity: Some(bob.public_bytes()),
            rtt: None,
            responder_lp_wire: None,
            source: None,
            pq: Default::default(),
            mtu: min_packet::RNS_MTU,
        });

        let gate = PropagationGate::from_config(&PropagationConfig::default());
        let sent = Arc::new(Mutex::new(0usize));
        let transport = CaptureTransport {
            sent: Arc::clone(&sent),
        };

        let want = min_packet::request::Request {
            time_s: 1.0,
            path_hash: [0x01; min_packet::request::TRUNCATED_HASH_LEN],
            data: Some(SyncRequest::want(bob_dest, vec![TID]).encode()),
        };
        // TASK-304 NODE2-1: the same id repeated inside one request.
        let want_repeated = min_packet::request::Request {
            data: Some(SyncRequest::want(bob_dest, vec![TID; 16]).encode()),
            ..want.clone()
        };

        let mut state = sync_scene_state(bob_dest);
        state.store = store;
        state.link_registry = link_registry;
        state.propagation.propagation_throttle =
            PropagationThrottle::from_config(&PropagationConfig::default());

        for round in 1..=2 {
            serve_sync_request(
                LINK_ID,
                [0x02; min_packet::request::TRUNCATED_HASH_LEN],
                if round == 1 { &want_repeated } else { &want },
                &transport,
                &gate,
                1.0,
                &mut state,
            )
            .await;
            let in_flight = state
                .resources
                .resource_links
                .get(&LINK_ID)
                .map(|c| c.delivery_in_flight_ids().count())
                .unwrap_or(0);
            assert_eq!(
                in_flight, 1,
                "round {round}: the envelope must fly in exactly one transfer —   a repeated `want` does not open a second"
            );
        }
    }

    /// TASK-824 (AC#2, the node's half): the reply `serve_sync_request` puts
    /// on the wire says when to come back. A throttled identity is told the
    /// seconds left of the throttle's window (`0x02 ‖ u16 BE`); a client the
    /// node does not admit is told not to come back until something changes
    /// (`0x01`). Read from the sealed frame itself, as the client reads it.
    #[tokio::test]
    async fn a_refusal_on_the_wire_says_when_to_come_back() {
        use super::serve_sync_request;
        use crate::config::{PropagationAdmission, PropagationConfig};
        use crate::link::state::{LinkRegistry, LinkRole, LinkSession, LinkState, LinkTargetKind};
        use crate::propagation::sync::SyncRequest;
        use crate::propagation::{PropagationGate, PropagationThrottle};
        use min_identity::{Destination, PrivateIdentity};
        use min_store::known_dest::KnownDest;
        use min_transport::{Transport, TransportAddr, TransportEvent};
        use std::sync::{Arc, Mutex};
        use std::time::Instant;
        use zeroize::Zeroizing;

        struct CaptureTransport(Arc<Mutex<Vec<Vec<u8>>>>);
        impl Transport for CaptureTransport {
            async fn broadcast(&self, b: Vec<u8>) -> usize {
                self.0.lock().unwrap().push(b);
                1
            }
            async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
                1
            }
            async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
                Ok(())
            }
            async fn recv(&mut self) -> Option<TransportEvent> {
                None
            }
        }

        const LINK_ID: [u8; min_packet::LINK_ID_LEN] = [0x72; min_packet::LINK_ID_LEN];
        const REQUEST_ID: [u8; min_packet::request::TRUNCATED_HASH_LEN] =
            [0x03; min_packet::request::TRUNCATED_HASH_LEN];
        const DK: [u8; 64] = [0x2C; 64];
        const THROTTLE_SECS: u64 = 600;

        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let vi = Some(bob.public_bytes());
        let list = min_packet::request::Request {
            time_s: 1.0,
            path_hash: [0x01; min_packet::request::TRUNCATED_HASH_LEN],
            data: Some(SyncRequest::list(bob_dest).encode()),
        };

        // The reply body to Bob's list at `now`, from a node with `gate` and
        // `throttle`.
        let reply = |gate: PropagationGate, throttle: PropagationThrottle, now: f64| {
            let store = min_store::Store::open_in_memory().unwrap();
            store
                .known_dest_upsert(&KnownDest {
                    dest_hash: bob_dest,
                    identity_pub: bob.public().hybrid_bytes().unwrap(),
                    next_hop: None,
                    hops: 0,
                    last_seen_ms: 1_000,
                    prekey: None,
                })
                .unwrap();
            let at = Instant::now();
            let mut link_registry = LinkRegistry::new();
            let _ = link_registry.insert(LinkSession {
                established_hops: None,
                link_id: LINK_ID,
                derived_key: Zeroizing::new(DK),
                role: LinkRole::Responder,
                target_kind: LinkTargetKind::Propagation,
                state: LinkState::Active,
                activated_at: at,
                last_inbound: at,
                last_keepalive_sent: None,
                awaiting_reply_since: None,
                verified_identity: vi,
                rtt: None,
                responder_lp_wire: None,
                source: None,
                pq: Default::default(),
                mtu: min_packet::RNS_MTU,
            });
            let mut state = sync_scene_state(bob_dest);
            state.store = store;
            state.link_registry = link_registry;
            state.propagation.propagation_throttle = throttle;
            let frames = Arc::new(Mutex::new(Vec::new()));
            let transport = CaptureTransport(Arc::clone(&frames));
            let list = list.clone();
            async move {
                serve_sync_request(
                    LINK_ID, REQUEST_ID, &list, &transport, &gate, now, &mut state,
                )
                .await;
                let frames = frames.lock().unwrap().clone();
                assert_eq!(frames.len(), 1, "one frame answers one request");
                let pkt = min_packet::DataPacket::from_bytes(&frames[0]).expect("a data packet");
                let (_flags, plain) = min_crypto::open_link(
                    &DK,
                    &LINK_ID,
                    LinkRole::Responder.tx_dir(),
                    pkt.context,
                    &pkt.encrypted_token,
                )
                .expect("the session's key opens it");
                let resp = min_packet::request::Response::unpack(&plain).expect("a RESPONSE");
                assert_eq!(resp.request_id, REQUEST_ID);
                resp.response.expect("a response body")
            }
        };

        // Throttled: one refusal at 100 s opened a 600 s window; asked at
        // 160 s, 540 s of it are left.
        let mut throttle = PropagationThrottle::new(1, THROTTLE_SECS as f64);
        throttle.record_reject(vi, 100.0);
        let open = PropagationGate::from_config(&PropagationConfig::default());
        let left = u16::try_from(100 + THROTTLE_SECS - 160).unwrap();
        let mut throttled = vec![0x01, 0x01, 0xF6, 0x02];
        throttled.extend_from_slice(&left.to_be_bytes());
        assert_eq!(
            reply(open, throttle, 160.0).await,
            throttled,
            "a throttled refusal names the seconds left of the window"
        );

        // Not admitted: not until something changes.
        let closed = PropagationGate::from_config(&PropagationConfig {
            admission: PropagationAdmission::AllowList,
            allowed_uploaders: Vec::new(),
            ..PropagationConfig::default()
        });
        assert_eq!(
            reply(closed, PropagationThrottle::new(0, 1.0), 160.0).await,
            vec![0x01, 0x01, 0xF1, 0x01],
            "a client the node does not admit is told not to come back"
        );
    }

    /// `PKT-F10d-G1-SYNC-CAP`: a node that answers the list NOT with a list must not
    /// lead the client around in circles.
    ///
    /// The continuation branch is chosen by `op` **from the node's reply** — by a field
    /// that it fills itself. A node that always answers `op=Want` keeps the
    /// client in the want branch; if the page counter lives in the other (list) branch,
    /// it never moves, and `send_sync_request` updates `awaiting_since` each time,
    /// so the silence timeout does not fire either. There are no bodies at all:
    /// `accepted = 0`.
    ///
    /// The exact number of rounds is checked, not "it will stop someday":
    /// the ceiling is exactly the checkable quantity.
    #[tokio::test]
    async fn a_node_that_never_answers_with_a_list_cannot_loop_the_client() {
        use super::{advance_sync_response, SyncLinkState};
        use crate::propagation::sync::{SyncResponse, MAX_SYNC_ROUNDS};
        use min_identity::{Destination, PrivateIdentity};
        use min_transport::{Transport, TransportAddr};
        use std::collections::{HashMap, HashSet};
        use std::time::Duration;
        use zeroize::Zeroizing;

        struct CountingTransport(std::sync::atomic::AtomicUsize);
        impl Transport for CountingTransport {
            async fn broadcast(&self, _b: Vec<u8>) -> usize {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                1
            }
            async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
                0
            }
            async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
                Ok(())
            }
            async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
                None
            }
        }

        let me = PrivateIdentity::generate();
        let my_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let link_id = [0x5Cu8; min_packet::LINK_ID_LEN];
        let now = tokio::time::Instant::now();

        let mut link_registry = crate::link::state::LinkRegistry::new();
        // `LINK-COUNT-UNCAPPED`: `insert` is marked `#[must_use]` precisely so that
        // an eviction cannot be swallowed silently. Here there must be none for two independent
        // reasons — the registry is empty and the role is Initiator
        // outside the ceiling — so we assert this rather than silence it with `let _`.
        let evicted = link_registry.insert(crate::link::state::LinkSession {
            established_hops: None,
            link_id,
            derived_key: Zeroizing::new([0x33u8; 64]),
            role: crate::link::state::LinkRole::Initiator,
            target_kind: crate::link::state::LinkTargetKind::Propagation,
            state: crate::link::state::LinkState::Active,
            activated_at: std::time::Instant::now(),
            last_inbound: std::time::Instant::now(),
            last_keepalive_sent: None,
            awaiting_reply_since: None,
            verified_identity: None,
            rtt: None,
            responder_lp_wire: None,
            source: None,
            pq: Default::default(),
            mtu: min_packet::RNS_MTU,
        });
        assert!(
            evicted.is_none(),
            "initiator insertion into an empty registry must not evict anyone"
        );

        let mut sync_links: HashMap<[u8; min_packet::LINK_ID_LEN], SyncLinkState> = HashMap::new();
        sync_links.insert(
            link_id,
            SyncLinkState {
                my_dest,
                awaiting: [0u8; min_packet::request::TRUNCATED_HASH_LEN],
                awaiting_since: now,
                response_wait: Duration::from_secs(30),
                requested: HashSet::new(),
                // As if the first page had come in full — from exactly this
                // point the client starts asking for the continuation.
                list_rounds: 0,
                more_expected: true,
                last_request: None,
                identify_retried: false,
                walk: crate::node::pending::MailboxWalk::new(
                    [0; ADDRESS_LEN],
                    crate::node::pending::WalkStage::Addressed,
                    Vec::new(),
                ),
            },
        );

        let transport = CountingTransport(std::sync::atomic::AtomicUsize::new(0));
        let mut node_state = sync_scene_state(my_dest);
        node_state.link_registry = link_registry;
        node_state.propagation.sync_links = sync_links;
        let mut answers = 0usize;
        while let Some(sync_state) = node_state.propagation.sync_links.get(&link_id) {
            let resp = min_packet::request::Response {
                request_id: sync_state.awaiting,
                response: Some(SyncResponse::accepted(0).encode()),
            };
            advance_sync_response(
                link_id,
                &resp,
                &transport,
                &None,
                Clock::default(),
                &me,
                &mut node_state,
            )
            .await;
            answers += 1;
            assert!(
                answers <= MAX_SYNC_ROUNDS as usize + 1,
                "the client did not stop after {} responses — continuation is unbounded",
                answers
            );
        }
        assert_eq!(
            answers,
            MAX_SYNC_ROUNDS as usize + 1,
            "exactly {MAX_SYNC_ROUNDS} continuations, and the next response ends the sync"
        );
        assert_eq!(
            transport.0.load(std::sync::atomic::Ordering::Relaxed),
            MAX_SYNC_ROUNDS as usize,
            "exactly as many list requests went on the air as rounds allowed"
        );
    }

    /// `BUNDLE-B-LAZY-PULL`: the decision "whether to catch up on part B before sending".
    ///
    /// Three inputs — three different answers, and they must not be collapsed: "the key is already
    /// there"
    /// and "the identity is not yet verified" both give `None`, but for opposite
    /// reasons, and in the second case the intent must stay recorded —
    /// otherwise an ordinary fetch will arrive without part B.
    #[test]
    fn top_up_is_planned_only_for_a_bound_peer_whose_prekey_is_missing() {
        use super::{note_prekey_intent, plan_prekey_top_up, PullIntent};
        use min_identity::{Destination, PrivateIdentity, PublicIdentity};
        use min_path::{PathEntry, PathTable};

        let peer = PrivateIdentity::generate();
        let peer_pub = peer.public();
        let dest = Destination::single_input(&peer_pub, "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let store = min_store::Store::open_in_memory().unwrap();
        let noted = |s: &min_store::Store| note_prekey_intent(s, dest, PullIntent::ToSend);

        // (1) The identity is not verified (core-only): part B must not be requested —
        // `verify` would return `PeerNotBound`. But the intent is recorded, and
        // the part-A fetch will pick it up.
        let core = PublicIdentity::from_bytes(&peer_pub.to_bytes()).unwrap();
        assert!(!core.is_pq_bound());
        let mut core_only = PathTable::new();
        core_only.seed(
            dest,
            PathEntry {
                public_identity: core,
                hops: 0,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        let n = noted(&store);
        assert!(plan_prekey_top_up(dest, &store, &core_only, n, OFFLINE_NOW).is_none());
        assert!(
            store
                .prekey_wanted_is_set(dest, min_store::now_ms(), super::PREKEY_WANTED_TTL_MS)
                .unwrap(),
            "the intent must survive the catch-up refusal — otherwise part B will not arrive \
                even with the regular pull"
        );

        // (2) The identity is verified, the prekey is absent — exactly the case for which
        // the catch-up exists: they wrote to us first, the bundle was fetched
        // as `ToVerify`, now we answer ourselves.
        let mut bound = PathTable::new();
        bound.seed(
            dest,
            PathEntry {
                public_identity: peer_pub.clone(),
                hops: 0,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        let n = noted(&store);
        assert!(plan_prekey_top_up(dest, &store, &bound, n, OFFLINE_NOW).is_some());

        // (3) The key is already there — there is nothing to catch up on, we do not bring up a
        // second Link.
        store
            .known_dest_upsert(&min_store::known_dest::KnownDest {
                dest_hash: dest,
                identity_pub: peer_pub.stored_bytes(),
                next_hop: None,
                hops: 0,
                last_seen_ms: 0,
                prekey: Some(min_store::known_dest::PeerPrekey {
                    x25519_pub: [0x5Au8; 32],
                    mlkem_ek: vec![0x5Au8; min_ratchet::pqxdh::MLKEM1024_EK_LEN],
                    valid_until: u64::MAX,
                }),
            })
            .unwrap();
        let n = noted(&store);
        assert!(plan_prekey_top_up(dest, &store, &bound, n, OFFLINE_NOW).is_none());

        // (4) TASK-280: the key is there but stale — the recipient no longer opens
        // what is sealed to it, so it is caught up like a missing one.
        store
            .known_dest_upsert(&min_store::known_dest::KnownDest {
                dest_hash: dest,
                identity_pub: peer_pub.stored_bytes(),
                next_hop: None,
                hops: 0,
                last_seen_ms: 0,
                prekey: Some(cached_prekey(STALE_VALID_UNTIL)),
            })
            .unwrap();
        let n = noted(&store);
        assert!(
            plan_prekey_top_up(dest, &store, &bound, n, OFFLINE_NOW).is_some(),
            "a stale prekey must be caught up, or it is never replaced"
        );
    }

    /// TASK-280 (`OFFLINE-SEAL-STALE-PREKEY`): an offline envelope is not sealed
    /// under a cached prekey whose accept window has closed.
    ///
    /// The recipient stops opening envelopes at `valid_until + GRACE`. Sealed
    /// past it, the letter went to the node, the sender saw it stored, and the
    /// recipient could never open it. The control is the same scene with a
    /// fresh prekey: it assembles, so the refusal is the age and not the scene.
    #[test]
    fn a_stale_prekey_does_not_seal_an_offline_envelope() {
        use super::{offline_target, OfflineDecline};
        use min_identity::{Destination, PrivateIdentity};
        use min_path::{PathEntry, PathTable};

        let node = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"])
            .unwrap()
            .hash;
        let peer_dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let store = min_store::Store::open_in_memory().unwrap();
        let cfg = crate::config::PropagationConfig {
            node_dest_hex: Some(hex::encode(node_prop)),
            ..Default::default()
        };
        let mut table = PathTable::new();
        for (hash, id) in [(node_prop, node.public()), (peer_dest, peer.public())] {
            table.seed(
                hash,
                PathEntry {
                    public_identity: id,
                    hops: 0,
                    app_data: Vec::new(),
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
        }
        let cache = |valid_until| {
            store
                .known_dest_upsert(&min_store::known_dest::KnownDest {
                    dest_hash: peer_dest,
                    identity_pub: peer.public().stored_bytes(),
                    next_hop: None,
                    hops: 0,
                    last_seen_ms: 0,
                    prekey: Some(cached_prekey(valid_until)),
                })
                .unwrap();
        };

        cache(STALE_VALID_UNTIL);
        assert_eq!(
            offline_target(peer_dest, &table, &store, &cfg, &None, OFFLINE_NOW, true).err(),
            Some(OfflineDecline::NoPrekey),
            "sealed under a prekey the recipient no longer opens"
        );

        let fresh = OFFLINE_NOW + 30 * 24 * 60 * 60;
        cache(fresh);
        let target = offline_target(peer_dest, &table, &store, &cfg, &None, OFFLINE_NOW, true)
            .expect("control: a fresh prekey seals");
        assert_eq!(target.recipient_prekey.valid_until, fresh);
    }

    /// `PKT-F10d` **G6**: a node that declared "I do not hold mail" stops
    /// being an offline target. Before G6 there was nothing to say this with, and the client would
    /// upload
    /// into it until the timeout.
    #[test]
    fn node_that_announced_propagation_off_is_not_an_offline_target() {
        use super::{offline_target, OfflineDecline};
        use min_identity::{Destination, PrivateIdentity};
        use min_path::{PathEntry, PathTable};

        let node = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"])
            .unwrap()
            .hash;
        let peer_dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let store = min_store::Store::open_in_memory().unwrap();
        let cfg = crate::config::PropagationConfig {
            node_dest_hex: Some(hex::encode(node_prop)),
            ..Default::default()
        };

        let entry = |app_data: Vec<u8>| PathEntry {
            public_identity: node.public(),
            hops: 0,
            app_data,
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        };

        let mut off = PathTable::new();
        off.seed(
            node_prop,
            entry(crate::pn_announce::encode(false, 1, 10, 0, "c")),
        );
        assert_eq!(
            offline_target(peer_dest, &off, &store, &cfg, &None, OFFLINE_NOW, true).unwrap_err(),
            OfflineDecline::NodeDeclines,
            "the node said it does not propagate — nothing to upload there"
        );

        // Control: the same node with `enabled = true` drops out already for a
        // DIFFERENT reason (no recipient prekey), not for this one — that is,
        // the previous refusal gave exactly the flag, not a general lack of data.
        // `BUNDLE-B-LAZY-PULL`: previously both branches returned an indistinguishable
        // `None`, and "for another reason" rested on a comment; now the
        // difference is checkable.
        let mut on = PathTable::new();
        on.seed(
            node_prop,
            entry(crate::pn_announce::encode(true, 1, 10, 0, "c")),
        );
        // The addressee is put into the table explicitly: otherwise the refusal would happen
        // EARLIER, at
        // `RecipientUnknown`, and the control would prove something else. The former
        // comment "drops out for another reason (no prekey)" was exactly
        // this error — the indistinguishable `None` was what hid it.
        on.seed(
            peer_dest,
            PathEntry {
                public_identity: peer.public(),
                hops: 0,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        assert_eq!(
            offline_target(peer_dest, &on, &store, &cfg, &None, OFFLINE_NOW, true).unwrap_err(),
            OfflineDecline::NoPrekey
        );
    }

    /// `SIM-OFFLINE-DECLINE-ONLY-COUNTS-PREKEY`: **all five reasons are reachable,
    /// and no input goes into two.**
    ///
    /// A barrier to the broken-down counter. The scene `offline_wait_user_surface`
    /// measures the same thing on a live node, but one arm per run; here
    /// is the whole table, and it takes milliseconds.
    ///
    /// The second half of the test is about the breakdown answering NOT the question
    /// it tempts one to read it for. `offline_target` is a linear chain of `?`,
    /// so the FIRST unmet prerequisite is classified, while the later ones are masked.
    /// A zero in a cell means "this check was not reached", and
    /// not "this prerequisite is in order".
    #[test]
    fn every_decline_reason_is_reachable_and_the_first_one_wins() {
        use super::{offline_target, OfflineDecline};
        use min_identity::{Destination, PrivateIdentity};
        use min_path::{PathEntry, PathTable};

        let node = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"])
            .unwrap()
            .hash;
        let peer_dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let store = min_store::Store::open_in_memory().unwrap();

        let no_node = crate::config::PropagationConfig::default();
        let with_node = crate::config::PropagationConfig {
            node_dest_hex: Some(hex::encode(node_prop)),
            ..Default::default()
        };
        let seed = |table: &mut PathTable, hash, id: min_identity::PublicIdentity, app_data| {
            table.seed(
                hash,
                PathEntry {
                    public_identity: id,
                    hops: 0,
                    app_data,
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
        };

        // (1) There is no node in the config — the default of a fresh install.
        assert_eq!(
            offline_target(
                peer_dest,
                &PathTable::new(),
                &store,
                &no_node,
                &None,
                OFFLINE_NOW,
                true
            )
            .unwrap_err(),
            OfflineDecline::NoNode
        );

        // (2) A node is named, but we did not hear its card.
        assert_eq!(
            offline_target(
                peer_dest,
                &PathTable::new(),
                &store,
                &with_node,
                &None,
                OFFLINE_NOW,
                true
            )
            .unwrap_err(),
            OfflineDecline::NodeUnreachable
        );

        // (3) We heard it, and it said "I do not hold mail".
        let mut declines = PathTable::new();
        seed(
            &mut declines,
            node_prop,
            node.public(),
            crate::pn_announce::encode(false, 1, 10, 0, "c"),
        );
        assert_eq!(
            offline_target(
                peer_dest,
                &declines,
                &store,
                &with_node,
                &None,
                OFFLINE_NOW,
                true
            )
            .unwrap_err(),
            OfflineDecline::NodeDeclines
        );

        // (4) The node is in order, but no keys are known for the addressee. An empty
        // `app_data` = there is no PN card at all; the check "does not propagate" passes
        // this, and the refusal must happen further down the chain.
        let mut node_ok = PathTable::new();
        seed(&mut node_ok, node_prop, node.public(), Vec::new());
        assert_eq!(
            offline_target(
                peer_dest,
                &node_ok,
                &store,
                &with_node,
                &None,
                OFFLINE_NOW,
                true
            )
            .unwrap_err(),
            OfflineDecline::RecipientUnknown
        );

        // (5) The addressee is known, the prekey is absent.
        let mut known = PathTable::new();
        seed(&mut known, node_prop, node.public(), Vec::new());
        seed(&mut known, peer_dest, peer.public(), Vec::new());
        assert_eq!(
            offline_target(
                peer_dest,
                &known,
                &store,
                &with_node,
                &None,
                OFFLINE_NOW,
                true
            )
            .unwrap_err(),
            OfflineDecline::NoPrekey
        );

        // --- Masking: several inputs are missing AT ONCE -------------
        // The same input as in (5), but there is no node in the config. The prekey is still
        // absent — and yet the reason is named `NoNode`, because the check did not reach
        // the prekey. Hence the caveat in the counters' doc: a zero
        // cell does not answer "this prerequisite is in order".
        assert_eq!(
            offline_target(
                peer_dest,
                &known,
                &store,
                &no_node,
                &None,
                OFFLINE_NOW,
                true
            )
            .unwrap_err(),
            OfflineDecline::NoNode,
            "masking is broken: the late reason overrode the early one"
        );
        // The same one step deeper. The input differs from (2) in that the addressee
        // is known HERE: what masks it is not an empty table, but the order of the checks.
        let mut peer_only = PathTable::new();
        seed(&mut peer_only, peer_dest, peer.public(), Vec::new());
        assert_eq!(
            offline_target(
                peer_dest,
                &peer_only,
                &store,
                &with_node,
                &None,
                OFFLINE_NOW,
                true
            )
            .unwrap_err(),
            OfflineDecline::NodeUnreachable
        );
    }

    /// `PKT-F10d` **G6**: the stamp cost is set by the NODE through its card, not by our
    /// config.
    ///
    /// The config says `8`, the node declared `2`. The distinguisher is the BYTES of the stamp, not
    /// the
    /// verdict of the check: candidates are enumerated by a counter
    /// ([`crate::stamp::generate_envelope_stamp`], not `OsRng`), so from the
    /// envelope material the stamp is recovered unambiguously, and "our stamp =
    /// mined at the declared `2`" answers exactly the question of "whose number we
    /// took". Before G6 the client always paid its own, and a node that raised the price
    /// silently rejected uploads from old clients.
    ///
    /// **Why not "does not match at 8"** (`TEST-STAMP-COST-FLAKE-1-IN-80`):
    /// that was a false premise of the test, and it turned red on a CORRECT code about 1 time in
    /// 80. The threshold is the same for both costs —
    /// `sha256(wb‖stamp) <= 2^(256-cost)`, so a stamp found at `2`
    /// also satisfies `8` with probability `2^-6`. Measured: a boundary stamp
    /// is built by enumerating materials (material 27, nonce 4), and the old
    /// `assert!` turns red on it; over 400 materials 8 matched (2.0%).
    ///
    /// **Why the scene is DISCARDED rather than pinned.** On the same ~1/64
    /// materials both prices give ONE AND THE SAME stamp — there the artifact
    /// does not distinguish the prices in principle, and a byte comparison would silently go green
    /// on
    /// broken code. There is nothing to pin the material with: the ephemeral X25519 and ML-KEM ct
    /// are taken from `OsRng` inside the seal path (`min-ratchet/src/pqxdh.rs:358`),
    /// the public API has no RNG parameter — measured, 20 pairs of calls with
    /// byte-identical inputs gave 20 different materials. So the
    /// material is not pinned but CHECKED: a scene on which the prices
    /// are indistinguishable is drawn again. Blindness goes to zero by
    /// construction, not "down to 1/64".
    #[tokio::test]
    async fn announced_stamp_cost_wins_over_local_config() {
        /// How many scenes in a row may turn out indistinguishable before
        /// this stops being bad luck: `(1/64)^8 ≈ 3e-15`. A red here is
        /// not a flake, but a message that the threshold has stopped working as a threshold.
        const SCENE_TRIES: usize = 8;

        let mut scenes = 0usize;
        let (envelope, at_announced) = loop {
            scenes += 1;
            let (envelope, _b) = run_pq_offline_propagation(
                crate::config::PropagationConfig {
                    stamp_cost: 8,
                    ..Default::default()
                },
                Some(2),
            )
            .await
            .expect("pre-key known → PQ upload");

            let material = {
                let outer = min_crypto::propagation::parse_envelope_outer(&envelope)
                    .expect("the uploaded envelope is parsed");
                crate::stamp::envelope_stamp_material(outer.stamp_material)
            };
            // Is the scene usable: at the declared and at the config price the stamps
            // must DIFFER, otherwise there is nothing to compare.
            let at_announced = crate::stamp::generate_envelope_stamp(&material, 2);
            let at_configured = crate::stamp::generate_envelope_stamp(&material, 8);
            if at_announced != at_configured {
                break (envelope, at_announced);
            }
            assert!(
                scenes < SCENE_TRIES,
                "{scenes} scenes in a row do not tell price 2 from 8 — at 2^-6 per scene this is \
                    not bad luck but a broken `stamp_valid` threshold"
            );
        };

        assert_eq!(
            envelope[1],
            min_ratchet::offline_envelope::OFFLINE_ENVELOPE_VER_MAILBOX_STAMPED,
            "the payment arm did not change — still by work"
        );
        assert!(
            crate::stamp::validate_envelope_stamp(&envelope, 2),
            "the node accepts: the work matches the cost it announced"
        );
        // Whose number was taken. The scene is already checked for distinguishability, so
        // the equality turns red on the config price ALWAYS, not in 63 cases
        // out of 64.
        let outer = min_crypto::propagation::parse_envelope_outer(&envelope)
            .expect("the uploaded envelope is parsed");
        assert_eq!(
            outer.stamp.expect("ver=4 carries a stamp"),
            &at_announced[..],
            "the config number is ignored: the stamp is the one price 2 gives (scenes played: \
                {scenes})"
        );
    }

    /// `OFFLINE-STAMP-COST-FROM-NODE-UNBOUNDED`: the client paid the price
    /// declared by a FOREIGN node and did not limit it in any way.
    ///
    /// Above 256 this is not "expensive" but impossible: `stamp::stamp_valid` with
    /// `target_cost > 256` is false **unconditionally**, and `generate_envelope_stamp` is
    /// a `loop` without an iteration limit. A `spawn_blocking` thread would burn a core
    /// forever, and `node_loop` would stop on its `.await` — on the very first
    /// offline message to a hostile node. A `spawn_blocking` cannot be cancelled,
    /// so the input is what gets cured.
    ///
    /// Three arms on one scene: the control (a cheap declared price is paid), the
    /// ceiling + 1 (expensive — refusal) and 300 (impossible — refusal). Without the control
    /// a red cannot be told apart from "the offline shoulder is broken entirely".
    #[tokio::test]
    async fn announced_stamp_cost_above_the_ceiling_is_refused() {
        let cheap = crate::config::PropagationConfig {
            stamp_cost: 2,
            ..Default::default()
        };
        assert!(
            run_pq_offline_propagation(cheap.clone(), Some(2))
                .await
                .is_some(),
            "scene precondition: at the announced price 2 the upload is made"
        );
        assert!(
            run_pq_offline_propagation(
                cheap.clone(),
                Some(crate::config::MAX_ACCEPTED_STAMP_COST + 1)
            )
            .await
            .is_none(),
            "price above the ceiling ⇒ no upload, the caller reports an honest Failed"
        );
        assert!(
            run_pq_offline_propagation(cheap, Some(300)).await.is_none(),
            "a price at which no stamp exists ⇒ no upload"
        );
    }

    /// The common body of both arms: returns the envelope from the waiting shoulder and the
    /// number of broadcasts. The checks that do not depend on the payment method (the addressee,
    /// decryption by the recipient, the fate of the outbox row) are done here — otherwise
    /// they would drift apart between the arms.
    /// `None` ⇒ there was no upload (`try_pq_offline_propagation` returned `false`);
    /// the completeness of the refusal is checked right here, so that the refusal arm does not
    /// check it
    /// again.
    async fn run_pq_offline_propagation(
        propagation_cfg: crate::config::PropagationConfig,
        node_stamp_cost: Option<u32>,
    ) -> Option<(Vec<u8>, usize)> {
        use super::{try_pq_offline_propagation, PendingSecureSend};
        use min_identity::{Destination, PrivateIdentity};
        use min_ratchet::offline_envelope::open_offline_envelope;
        use min_ratchet::pqxdh::derive_static_mlkem_from_seed;
        use min_store::Store;
        use min_transport::{Transport, TransportAddr, TransportEvent};
        use std::sync::{Arc, Mutex};

        struct CaptureTransport {
            sent: Arc<Mutex<Vec<Vec<u8>>>>,
        }
        impl Transport for CaptureTransport {
            async fn broadcast(&self, bytes: Vec<u8>) -> usize {
                self.sent.lock().unwrap().push(bytes);
                1
            }
            async fn broadcast_except(&self, _e: TransportAddr, bytes: Vec<u8>) -> usize {
                self.sent.lock().unwrap().push(bytes);
                1
            }
            async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
                Ok(())
            }
            async fn recv(&mut self) -> Option<TransportEvent> {
                None
            }
        }

        let me = PrivateIdentity::generate(); // sender A
        let bob = PrivateIdentity::generate(); // recipient B (offline)
        let node = PrivateIdentity::generate(); // propagation node C

        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let node_prop = Destination::single_input(&node.public(), "lxmf", &["propagation"])
            .unwrap()
            .hash;

        // B's static ML-KEM prekey — as node_loop computes it at startup
        // (deterministically from mlkem_derivation_seed).
        let (bob_dk, bob_ek) = derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());

        let mut store = Store::open_in_memory().unwrap();
        let outbox_id = store.outbox_insert(bob_dest, &[], 1_700_000).unwrap();

        let item = PendingSecureSend {
            send_id: "s-p3c2".to_string(),
            outbox_id,
            title: b"t".to_vec(),
            content: b"offline PQ body".to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            attach: super::pending::OutAttach::none(),
            enqueued_at: tokio::time::Instant::now(),
            wire_ts: 1.0,
        };

        let sent = Arc::new(Mutex::new(Vec::new()));
        let transport = CaptureTransport {
            sent: Arc::clone(&sent),
        };
        // `LINK-PQ-ALL-LEGS`: the shoulder refuses a node whose key is not
        // bound to its address (`PROP-NODE-KEY-TOFU`), so the scene must
        // give the node a bound row — otherwise a "refusal" in the test would mean
        // something other than what the test is about.
        store
            .known_dest_upsert(&min_store::known_dest::KnownDest {
                dest_hash: node_prop,
                identity_pub: node.public().hybrid_bytes().expect("hybrid pub"),
                next_hop: None,
                hops: 1,
                last_seen_ms: min_store::now_ms(),
                prekey: None,
            })
            .unwrap();
        let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let mut state =
            crate::node::tests::queue_rebuild_refuses_multi_file::minimal_state(my_lxmf_dest.hash);
        // TASK-617: mail is filed only under a pair's mailbox, so the pair
        // shares a meeting secret.
        state.rendezvous.set(
            bob_dest,
            zeroize::Zeroizing::new([0x5E; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN]),
        );
        let mailbox = state.rendezvous.mailbox_to(&bob_dest).expect("a mailbox");

        let pushed = try_pq_offline_propagation(
            item.offline_body(),
            bob_dest,
            node_prop,
            &min_ratchet::pq_bundle::SignedPrekey {
                valid_until: u64::MAX,
                x25519_pub: bob.public().encryption_pub_bytes(),
                mlkem_ek: bob_ek,
            },
            crate::Clock::real(),
            &me,
            &my_lxmf_dest,
            &mut store,
            &transport,
            &None,
            &mut state,
            &propagation_cfg,
            node_stamp_cost,
        )
        .await;
        // TASK-279: a stamped upload is finished by the loop's stamp arm once
        // the work is done; before that no leg exists.
        if pushed && !state.propagation.stamps.is_idle() {
            assert!(state.client_legs.is_empty(), "no leg before the stamp");
            let done = state
                .propagation
                .stamps
                .next()
                .await
                .expect("the stamp job");
            std::mem::swap(&mut state.store, &mut store);
            super::on_stamp_done(
                done,
                crate::Clock::real(),
                &my_lxmf_dest,
                &transport,
                &None,
                &mut state,
            )
            .await;
            std::mem::swap(&mut state.store, &mut store);
        }
        if !pushed {
            // The refusal must be complete: neither a waiting shoulder, nor bytes sent,
            // nor a promotion of the queue row — otherwise "not uploaded" would mean
            // "uploaded halfway".
            assert!(state.client_legs.is_empty(), "a refusal leaves no arm");
            assert!(
                sent.lock().unwrap().is_empty(),
                "a refusal sends nothing to the transport"
            );
            let still_pending = store.outbox_list_pending(2_000_000_000_000, 10).unwrap();
            assert!(
                still_pending.iter().any(|e| e.id == outbox_id),
                "the queue row stays pending — its fate is decided by the caller"
            );
            return None;
        }

        // Exactly one waiting upload shoulder, and the envelope is inside it: before
        // the upgrade the bytes go nowhere.
        assert_eq!(state.client_legs.len(), 1, "one upload arm");
        let link_id = state.client_legs.link_ids()[0];
        let envelope = match state.client_legs.take(&link_id) {
            Some(crate::client_channel::ClientLeg::Upload {
                envelope,
                outbox_id: id,
                ..
            }) => {
                assert_eq!(id, outbox_id, "the arm remembers its queue row");
                envelope
            }
            other => panic!("expected the upload arm, got {other:?}"),
        };

        // Node C CANNOT read it (no B's dk) — structurally; B can.
        // Both `ver=3` and `ver=4` open: the stamp is not part of the AEAD tail.
        let (got_dest, body) =
            open_offline_envelope(&bob, &bob_dk, &envelope).expect("B decrypts the envelope");
        assert_eq!(
            got_dest, mailbox,
            "the envelope is filed under the pair's mailbox"
        );
        let parsed = min_lxmf::parse(&body).expect("body = valid signed LXMF");
        assert_eq!(parsed.content, b"offline PQ body", "content byte-for-byte");

        // The outbox row is promoted to in_flight (alive, NOT mark_dead).
        let pending = store.outbox_list_pending(2_000_000_000_000, 10).unwrap();
        assert!(
            pending.iter().all(|e| e.id != outbox_id),
            "row moved from pending to in_flight (durability before LP)"
        );

        let broadcasts = sent.lock().unwrap().len();
        Some((envelope, broadcasts))
    }

    /// PKT-F9, the first half: **a refusal of the upload shoulder does not kill the row
    /// of the long-term queue.** The exact sequence of the prod path of P3-C.2:
    /// the secure-queue row → `try_pq_offline_propagation` (the envelope uploaded to the
    /// propagation node) → no `LinkProof` came within `RESOURCE_LINK_TTL` → GC.
    /// Previously GC called an unconditional `outbox_mark_dead`, and the message died
    /// after 10 seconds — that is, a configured node made delivery WORSE than its
    /// absence (there the row waits for the addressee to return for seven days).
    ///
    /// The control arm in the same test is a one-off send (without a queue mark):
    /// for it the outcome must stay as before, `dead` + `Failed`.
    /// Without it, the change "bury nobody" would pass the test and leave the UI
    /// hanging in "sending" forever.
    #[tokio::test]
    async fn upload_failure_spares_queue_row_but_still_kills_one_shot() {
        use super::{fail_upload_attempt, EventSink};
        use crate::events::{NodeEvent, SendStatus};
        use min_identity::{Destination, PrivateIdentity};
        use min_store::Store;
        use tokio::sync::mpsc;

        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;

        let store = Store::open_in_memory().unwrap();
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(16);
        let events = Some(EventSink::test(tx));

        // The secure-queue row: the `msg_hash` mark + in_flight with the ACK deadline —
        // exactly what `handle_send_lxmf_secure_routed` does.
        let queued = store.outbox_insert(bob_dest, &[], 1_000).unwrap();
        store.outbox_set_msg_hash(queued, &[0x11; 16]).unwrap();
        store
            .outbox_promote_to_in_flight_until(queued, 31_000)
            .unwrap();
        // A one-off send: the same code branch, no mark.
        let one_shot = store.outbox_insert(bob_dest, b"wire", 1_000).unwrap();

        fail_upload_attempt(
            &store,
            &events,
            queued,
            "s-queued".to_string(),
            crate::events::SendFailReason::ConnectionLost,
        );
        fail_upload_attempt(
            &store,
            &events,
            one_shot,
            "s-oneshot".to_string(),
            crate::events::SendFailReason::ConnectionLost,
        );

        // The queue row is intact and still belongs to the delivery tick.
        let row = store.outbox_get(queued).unwrap().unwrap();
        assert_eq!(
            row.status,
            min_store::outbox::Status::InFlight,
            "the queue row survived the upload-arm refusal"
        );
        assert_eq!(
            store.outbox_due_unacked(31_000, 10).unwrap().len(),
            1,
            "and exactly one awaiting-ACK remained — the queue itself"
        );
        // The one-off one is dead, as before.
        assert_eq!(
            store.outbox_get(one_shot).unwrap().unwrap().status,
            min_store::outbox::Status::Dead,
            "a one-shot send is honestly buried"
        );

        // EXACTLY one Failed went to the UI — about the one-off. The queue row
        // stays "sending": "not delivered" may be said only
        // by the delivery tick on TTL expiry.
        let mut failed_ids = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed { .. },
            } = ev
            {
                failed_ids.push(send_id);
            }
        }
        assert_eq!(failed_ids, vec!["s-oneshot".to_string()]);
    }

    /// PKT-F9, the second half: **a row queued before the first
    /// session must be visible to the trigger of the addressee's return.**
    ///
    /// The queue-membership mark (`msg_hash`) was set only by
    /// `handle_send_secure`, that is, by the first SUCCESSFUL encryption. A message to a
    /// peer that had never been on the network does not reach it: there is no
    /// session, the RAM record is removed by `SECURE_SEND_ESTABLISH_TTL`, and the row stays
    /// without a mark — and `outbox_has_unacked` (on which the announce of the returned
    /// addressee decides whether to bring up a session) does not see it. The row honestly lay in
    /// the
    /// queue for all seven days and died silently: surviving the refusal of the upload shoulder
    /// was not enough for it, and there was no one to revive it.
    ///
    /// We check not the presence of "some" hash, but that this is the CORRECT matching key:
    /// we assemble the wire with the same builder and the same
    /// `lxmf_timestamp_f64` that is recorded in the row (the way
    /// `reencrypt_and_send_queued` reassembles it), and look the row up by hash via
    /// `outbox_by_msg_hash` — the path of an incoming delivery ACK.
    #[tokio::test]
    async fn queued_before_first_session_row_is_visible_to_peer_return() {
        use super::{handle_send_lxmf_secure_routed, DeliveryPolicy, SendRequest};
        use crate::clock::Clock;
        use crate::ratchet_session::RatchetRegistry;
        use min_identity::{Destination, PrivateIdentity};
        use min_store::Store;
        use min_transport::{Transport, TransportAddr, TransportEvent};

        struct SilentTransport;
        impl Transport for SilentTransport {
            async fn broadcast(&self, _b: Vec<u8>) -> usize {
                1
            }
            async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
                1
            }
            async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
                Ok(())
            }
            async fn recv(&mut self) -> Option<TransportEvent> {
                None
            }
        }

        let me = PrivateIdentity::generate();
        let alice_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;

        let store = Store::open_in_memory().unwrap();
        let registry = RatchetRegistry::new(alice_dest);
        // `sync_scene_state`: path_table/link_registry/pending_* are already empty
        // by default — exactly what this test built by hand (the addressee was never
        // on the network ⇒ the "enqueue + PathRequest" branch).
        let mut state = sync_scene_state(alice_dest);
        let delivery = DeliveryPolicy::from_config(&crate::config::OutboxConfig::default());

        let content = b"pinned before the first session".to_vec();
        let (store, _registry) = handle_send_lxmf_secure_routed(
            Clock::real(),
            SendRequest {
                send_id: "s-queued".to_string(),
                recipient_hash: bob_dest,
                title: Vec::new(),
                content: content.clone(),
                ttl_secs: None,
                reply_to: None,
                reply_quote: None,
                attach: super::pending::OutAttach::none(),
            },
            &me,
            store,
            registry,
            &SilentTransport,
            &None,
            delivery,
            &mut state,
        )
        .await;

        assert_eq!(
            state
                .delivery
                .pending_secure_send
                .get(&bob_dest)
                .map(|q| q.len()),
            Some(1),
            "the message went into the RAM queue (no session)"
        );

        // The main point: the announce of the returned B will bring up a session for this row.
        assert!(
            store.outbox_has_unacked(bob_dest).unwrap(),
            "the queue row is visible to the recipient-return trigger"
        );

        // And the mark — exactly the key that will arrive in the incoming delivery ACK.
        let rows = store.outbox_list(10).unwrap();
        let row = rows.iter().find(|r| r.dest_hash == bob_dest).unwrap();
        let wire_ts = row
            .lxmf_timestamp_f64
            .expect("the secure row carries a wire timestamp");
        let wire = min_lxmf::build_with_attachments(
            &me,
            bob_dest,
            wire_ts,
            &content,
            None,
            None,
            None,
            &[],
        );
        let msg_hash = min_identity::truncated_hash(&wire);
        assert_eq!(
            store
                .outbox_by_msg_hash(&msg_hash, &bob_dest)
                .unwrap()
                .map(|(id, _)| id),
            Some(row.id),
            "ACK by the signed body hash finds exactly this row"
        );
    }

    /// `ACK-MATCHES-ROW-WITHOUT-CHECKING-SENDER`: `apply_incoming_delivery_ack`
    /// receives the ACK sender's `peer_hash` and must use it, not
    /// merely log it. A queue row to Bob has no right to be closed
    /// by a confirmation that came from Mallory with the same `msg_hash`.
    #[test]
    fn delivery_ack_from_stranger_does_not_close_row() {
        use super::apply_incoming_delivery_ack;
        use min_store::outbox::Status;
        use min_store::Store;

        let bob = [0xB0; ADDRESS_LEN];
        let mallory = [0x33; ADDRESS_LEN];
        let msg_hash = [0xAB; 16];

        let store = Store::open_in_memory().unwrap();
        let id = store.outbox_insert(bob, b"body", 1_000).unwrap();
        store
            .outbox_set_retry_frame(id, b"ct", 2, &msg_hash)
            .unwrap();
        store.outbox_promote_to_in_flight_until(id, 5_000).unwrap();
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().status,
            Status::InFlight,
            "initial scene state"
        );

        apply_incoming_delivery_ack(&None, &store, mallory, msg_hash);
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().status,
            Status::InFlight,
            "an ACK from a stranger closed the row addressed to Bob"
        );

        // A positive control: the path is alive, Bob's own ACK closes the row.
        apply_incoming_delivery_ack(&None, &store, bob, msg_hash);
        assert_eq!(
            store.outbox_get(id).unwrap().unwrap().status,
            Status::DeliveredLxmf,
            "one's own ACK did not close the row — the test checks a dead path"
        );
    }

    /// TASK-331: the files half of the GC tick runs on the node's own store:
    /// a sealed file nothing names and older than the grace leaves the table
    /// and the directory; a young one (a compose in progress) stays.
    #[tokio::test]
    async fn files_gc_tick_frees_an_old_unreferenced_file_only() {
        use min_store::files::{seal_into_dir, UNREFERENCED_GRACE_MS};
        let db = std::env::temp_dir().join(format!("min-node-files-gc-{}.db", std::process::id()));
        let mut state = sync_scene_state([0x12; ADDRESS_LEN]);
        state.store = min_store::Store::open(&db, None).unwrap();
        let dir = state.store.files_dir().unwrap();
        let now = min_store::now_ms();
        let old = seal_into_dir(&dir, &b"old"[..]).unwrap();
        let young = seal_into_dir(&dir, &b"young"[..]).unwrap();
        let store = &state.store;
        store
            .file_insert(&old, "old", "text/plain", now - UNREFERENCED_GRACE_MS - 1)
            .unwrap();
        store
            .file_insert(&young, "young", "text/plain", now)
            .unwrap();

        super::on_files_gc(crate::clock::Clock::real(), &None, &mut state).await;

        let store = &state.store;
        assert!(store.file_info(&old.file_id).unwrap().is_none());
        assert!(store.file_info(&young.file_id).unwrap().is_some());
        let left = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(left, 1, "only the young file is on disk");
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&db);
    }

    /// TASK-492 (3): the keep-files period drops a held file's content on
    /// the GC tick. Before the fix it only logged, and a bubble that had
    /// shown "downloaded" from a live `FileTransfer(Done)` kept showing it
    /// over a file that was gone. The tick now tells the UI. TASK-813: the
    /// period takes received files only, so the file is one pulled whole.
    #[tokio::test]
    async fn files_gc_by_age_tells_the_ui() {
        use min_store::files::{seal_into_dir, UNREFERENCED_GRACE_MS};
        let db = std::env::temp_dir().join(format!(
            "min-node-files-keep-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut state = sync_scene_state([0x14; ADDRESS_LEN]);
        state.store = min_store::Store::open(&db, None).unwrap();
        state.device.file_limits.keep_files_secs = 60;
        let dir = state.store.files_dir().unwrap();
        let now = min_store::now_ms();
        // Older than the keep period, younger than the unreferenced grace:
        // the keep period takes it, not the sweep of unnamed files.
        let held = seal_into_dir(&dir, &b"held a while"[..]).unwrap();
        let held_since = now - 120_000;
        assert!(now - held_since < UNREFERENCED_GRACE_MS, "scene");
        let store = &state.store;
        store
            .file_record_reference(&held, "held", "text/plain", held_since)
            .unwrap();
        store
            .file_transfer_record_done(&held.file_id, &[0x15; ADDRESS_LEN], None, 1, held_since)
            .unwrap();
        let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(8);
        let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let sink = Some(EventSink::new(events_tx, receipts_tx));

        super::on_files_gc(crate::clock::Clock::real(), &sink, &mut state).await;

        assert!(
            !state.store.file_held(&held.file_id).unwrap(),
            "control: the keep period dropped it"
        );
        match receipts_rx.try_recv() {
            Ok(NodeEvent::FilesDropped { files, bytes }) => {
                assert_eq!((files, bytes), (1, held.size));
            }
            other => panic!("expected FilesDropped, got {other:?}"),
        }
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&db);
    }

    /// TASK-336: a propagation node's held files are dated by the node's
    /// clock (`pn_files::on_put`), so their GC reads the same clock. A
    /// virtual clock far from the system's must neither drop a fresh upload
    /// nor keep one past its TTL.
    #[tokio::test(start_paused = true)]
    async fn held_files_gc_reads_the_clock_they_are_dated_by() {
        use min_store::pn_files::{PnFileRequest, PnReservation};
        let db = std::env::temp_dir().join(format!("min-node-pn-gc-{}.db", std::process::id()));
        let mut state = sync_scene_state([0x13; ADDRESS_LEN]);
        state.store = min_store::Store::open(&db, None).unwrap();
        let clock = crate::clock::Clock::virtual_paused(1_750_000_000_000);
        let now = clock.unix_ms_i64();
        let ttl = crate::pn_files::PN_FILE_TTL.as_millis() as i64;
        let reserve = |id: u8, at_ms: i64| {
            let req = PnFileRequest {
                file_id: [id; 32],
                recipient: [0xB0; ADDRESS_LEN],
                uploader: [0xA0; ADDRESS_LEN],
                size: 10,
                chunk_len: 64 * 1024,
                sealed_len: 100,
            };
            let got = state
                .store
                .pn_file_reserve(&req, u64::MAX, u64::MAX, at_ms)
                .unwrap();
            assert_eq!(got, PnReservation::Upload { next_segment: 0 });
        };
        reserve(0xF1, now);
        reserve(0xF2, now - ttl - 1);

        super::on_files_gc(clock, &None, &mut state).await;

        let store = &state.store;
        assert!(store.pn_file(&[0xF1; 32]).unwrap().is_some(), "fresh");
        assert!(store.pn_file(&[0xF2; 32]).unwrap().is_none(), "past TTL");
        drop(state);
        let _ = std::fs::remove_file(&db);
    }

    /// `PROP-SEEN-TABLE`: the GC tick wires both ends of the seen table's
    /// life — the queue TTL-GC records the expired id, and the seen table's
    /// own GC forgets ids older than `SEEN_TTL_MS`. The tick reads time from
    /// `clock`, so the scene is placed relative to a virtual clock.
    #[tokio::test(start_paused = true)]
    async fn proof_gc_tick_records_expired_ids_and_forgets_old_seen_ones() {
        use crate::propagation::{PROP_TTL_MS, SEEN_TTL_MS};
        const NOW: i64 = 1_800_000_000_000;
        let clock = Clock::virtual_paused(NOW as u64);
        assert_eq!(clock.unix_ms_i64(), NOW, "scene: the tick reads this time");

        let mut state = sync_scene_state([0x11; ADDRESS_LEN]);
        let dest = [0xD1; ADDRESS_LEN];
        let expired = [0x01u8; 16];
        let fresh = [0x02u8; 16];
        let old_seen = [0x03u8; 16];
        let young_seen = [0x04u8; 16];
        let store = &state.store;
        store
            .propagation_store(&expired, &dest, b"e", NOW - PROP_TTL_MS - 1, None)
            .unwrap();
        store
            .propagation_store(&fresh, &dest, b"f", NOW - 1, None)
            .unwrap();
        for (tid, seen_at) in [
            (old_seen, NOW - SEEN_TTL_MS - 1),
            (young_seen, NOW - SEEN_TTL_MS + 1),
        ] {
            store
                .propagation_store(&tid, &dest, b"s", NOW - 1, None)
                .unwrap();
            assert!(store.propagation_delete(&tid, seen_at).unwrap());
        }

        let mut config = crate::config::Config::default();
        config.propagation.enabled = true;
        super::on_proof_gc(clock, &config, &mut state);

        let store = &state.store;
        assert!(!store.propagation_contains(&expired).unwrap());
        assert!(
            store.propagation_seen_contains(&expired).unwrap(),
            "the queue TTL-GC recorded the expired id"
        );
        assert!(store.propagation_contains(&fresh).unwrap());
        assert!(!store.propagation_seen_contains(&fresh).unwrap());
        assert!(
            !store.propagation_seen_contains(&old_seen).unwrap(),
            "the seen GC forgot the id older than SEEN_TTL_MS"
        );
        assert!(store.propagation_seen_contains(&young_seen).unwrap());
    }

    /// TASK-436: an edit held for a message that never came goes once its
    /// time runs out, by the ephemeral tick and by the retention tick, on
    /// the node's clock.
    #[tokio::test(start_paused = true)]
    async fn ticks_drop_held_edits_past_their_time() {
        use min_store::held_edits::HELD_EDIT_TTL_MS;
        const NOW: i64 = 1_800_000_000_000;
        let peer = [0x1E; ADDRESS_LEN];
        let stamp = (NOW / 1000) as f64;
        let config = crate::config::Config::default();
        type Tick = fn(Clock, &crate::config::Config, &mut super::NodeLoopState);
        let ticks: [(&str, Tick); 2] = [
            ("ephemeral", |c, _, s| super::on_ephemeral(c, &None, s)),
            ("retention", super::on_proof_gc),
        ];
        for (name, tick) in ticks {
            let mut state = sync_scene_state([0x11; ADDRESS_LEN]);
            state
                .store
                .inbox_set_edit(peer, stamp, b"edited", stamp + 1.0, NOW)
                .unwrap();
            assert_eq!(state.store.held_edits_count().unwrap(), 1, "{name}: held");
            tick(
                Clock::virtual_paused((NOW + HELD_EDIT_TTL_MS - 1) as u64),
                &config,
                &mut state,
            );
            assert_eq!(
                state.store.held_edits_count().unwrap(),
                1,
                "{name}: still in its time, kept"
            );
            tick(
                Clock::virtual_paused((NOW + HELD_EDIT_TTL_MS) as u64),
                &config,
                &mut state,
            );
            assert_eq!(
                state.store.held_edits_count().unwrap(),
                0,
                "{name}: the tick dropped it"
            );
        }
    }

    /// TASK-520: a received disappearing message erased by the ephemeral
    /// tick is announced by its sender and stamp, so the UI can take its
    /// text out of the notification. Ours and an unexpired one are not.
    #[tokio::test(start_paused = true)]
    async fn an_expired_received_message_is_announced() {
        use crate::node::EventSink;
        use crate::NodeEvent;
        use min_store::inbox::InboxInsertFull;
        const NOW: i64 = 1_800_000_000_000;
        let bob = [0x2B; ADDRESS_LEN];
        let mut state = sync_scene_state([0x11; ADDRESS_LEN]);
        let row = |stamp: f64, expires_at_ms: i64| InboxInsertFull {
            from_hash: bob,
            title: None,
            content: b"secret",
            received_at_ms: 1,
            expires_at_ms: Some(expires_at_ms),
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp_f64: Some(stamp),
            image_bytes: None,
            image_type: None,
            file_name: None,
            file_bytes: None,
            msg_hash: None,
            file_id: None,
            voice: false,
            attachments_dropped: 0,
        };
        state.store.inbox_insert_full(row(5.0, NOW - 1)).unwrap();
        state
            .store
            .inbox_insert_full(row(6.0, NOW + 60_000))
            .unwrap();
        let ours = state
            .store
            .outbox_insert(bob, b"p", 1)
            .expect("our own message");
        state.store.outbox_set_expires(ours, Some(NOW - 1)).unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        super::on_ephemeral(
            Clock::virtual_paused(NOW as u64),
            &Some(EventSink::test(tx)),
            &mut state,
        );
        let expired: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|ev| match ev {
                NodeEvent::MessageExpired {
                    peer_hash,
                    target_ts_f64,
                } => Some((peer_hash, target_ts_f64)),
                _ => None,
            })
            .collect();
        assert_eq!(expired, vec![(bob, 5.0)], "only the expired received one");
        assert_eq!(
            state.store.inbox_list(10).unwrap().len(),
            1,
            "execution proof: the sweep ran and kept the unexpired one"
        );
    }
}

/// PROD-FFI-DROP-PATHS #2: the reliable receipts lane of `EventSink` does not lose
/// status events when the droppable `events` lane overflows.
#[cfg(test)]
/// TASK-417: the peer's requests to delete, through the real parser and the
/// receive dispatcher.
mod delete_request_recv_tests {
    use super::*;
    use crate::LxmfOutcome;
    use min_store::inbox::InboxInsertFull;

    fn delivery_hash(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        Destination::single_input(&id.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    struct Chat {
        me: PrivateIdentity,
        bob: PrivateIdentity,
        carol: PrivateIdentity,
        store: min_store::Store,
        sink: Option<EventSink>,
        events: mpsc::Receiver<NodeEvent>,
    }

    impl Chat {
        /// Bob's message 5.0 and A's reply 6.0 in the chat with Bob; Carol's
        /// message 5.0 in hers.
        fn new() -> Self {
            let (tx, events) = mpsc::channel::<NodeEvent>(16);
            let chat = Self {
                me: PrivateIdentity::generate(),
                bob: PrivateIdentity::generate(),
                carol: PrivateIdentity::generate(),
                store: min_store::Store::open_in_memory().unwrap(),
                sink: Some(EventSink::test(tx)),
                events,
            };
            for (from, text) in [(&chat.bob, "from bob"), (&chat.carol, "from carol")] {
                chat.store
                    .inbox_insert_full(InboxInsertFull {
                        from_hash: delivery_hash(from),
                        title: None,
                        content: text.as_bytes(),
                        received_at_ms: 1,
                        expires_at_ms: None,
                        reply_to: None,
                        reply_quote: None,
                        lxmf_timestamp_f64: Some(5.0),
                        image_bytes: None,
                        image_type: None,
                        file_name: None,
                        file_bytes: None,
                        msg_hash: None,
                        file_id: None,
                        voice: false,
                        attachments_dropped: 0,
                    })
                    .unwrap()
                    .unwrap();
            }
            chat.store
                .outbox_insert_full(min_store::outbox::OutboxInsertFull {
                    send_id: "reply",
                    dest_hash: delivery_hash(&chat.bob),
                    payload: &[],
                    payload_kind: min_store::outbox::PayloadKind::Empty,
                    title: None,
                    content: b"to bob",
                    now_ms: 1,
                    expires_at_ms: None,
                    reply_to: None,
                    reply_quote: None,
                    lxmf_timestamp_f64: Some(6.0),
                    image_bytes: None,
                    image_type: None,
                    file_name: None,
                    file_bytes: None,
                    file_id: None,
                    voice: false,
                })
                .unwrap();
            chat
        }

        fn receive(&self, wire: &[u8], verified: bool) {
            let parsed = min_lxmf::parse(wire).expect("parse");
            emit_lxmf_or_apply_receipt(
                Clock::real(),
                &self.sink,
                &self.store,
                &self.me,
                LxmfOutcome::from_parsed(parsed, verified),
            );
        }

        fn to_me(&self) -> [u8; ADDRESS_LEN] {
            delivery_hash(&self.me)
        }

        /// (Bob's inbox rows, Carol's inbox rows, A's rows to Bob).
        fn rows(&self) -> (usize, usize, usize) {
            let inbox = self.store.inbox_list(10).unwrap();
            let from = |id: &PrivateIdentity| {
                inbox
                    .iter()
                    .filter(|e| e.from_hash == delivery_hash(id))
                    .count()
            };
            let to_bob = self.store.outbox_list(10).unwrap().len();
            (from(&self.bob), from(&self.carol), to_bob)
        }

        fn deletes_told(&mut self) -> Vec<(bool, u64)> {
            std::iter::from_fn(|| self.events.try_recv().ok())
                .filter_map(|ev| match ev {
                    NodeEvent::DeleteApplied { mine, count, .. } => Some((mine, count)),
                    _ => None,
                })
                .collect()
        }
    }

    #[test]
    fn the_peer_deletes_its_own_message() {
        let mut chat = Chat::new();
        let wire = min_lxmf::build_delete_message(&chat.bob, chat.to_me(), 9.0, 5.0);
        chat.receive(&wire, true);
        assert_eq!(chat.rows(), (0, 1, 1), "Bob's message gone, Carol's stays");
        assert_eq!(chat.deletes_told(), [(false, 1)]);
    }

    #[test]
    fn the_peer_deletes_our_message_for_everyone() {
        let mut chat = Chat::new();
        let wire = min_lxmf::build_delete_received_message(&chat.bob, chat.to_me(), 9.0, 6.0);
        chat.receive(&wire, true);
        assert_eq!(chat.rows(), (1, 1, 0), "our reply to Bob gone");
        assert_eq!(chat.deletes_told(), [(true, 1)]);
    }

    /// A third party names messages of a chat it is not in: nothing there
    /// is touched.
    #[test]
    fn a_third_partys_request_touches_no_other_chat() {
        let mut chat = Chat::new();
        for wire in [
            min_lxmf::build_delete_received_message(&chat.carol, chat.to_me(), 9.0, 6.0),
            min_lxmf::build_delete_message(&chat.carol, chat.to_me(), 9.1, 5.0),
        ] {
            chat.receive(&wire, true);
        }
        assert_eq!(chat.rows(), (1, 0, 1), "only Carol's own message went");
        assert_eq!(
            chat.deletes_told(),
            [(false, 1)],
            "TASK-551: the absent one is not told"
        );
    }

    /// SEC-5: an unverified request is no request.
    #[test]
    fn an_unverified_request_erases_nothing() {
        let mut chat = Chat::new();
        for wire in [
            min_lxmf::build_delete_message(&chat.bob, chat.to_me(), 9.0, 5.0),
            min_lxmf::build_delete_received_message(&chat.bob, chat.to_me(), 9.1, 6.0),
        ] {
            chat.receive(&wire, false);
        }
        assert_eq!(chat.rows(), (1, 1, 1));
        assert!(chat.deletes_told().is_empty());
    }

    /// The request outran the message: the message, when it comes, is
    /// kept out, and a repeat of the request changes nothing.
    #[test]
    fn a_request_before_its_message_keeps_the_message_out() {
        let mut chat = Chat::new();
        let wire = min_lxmf::build_delete_message(&chat.bob, chat.to_me(), 9.0, 7.0);
        chat.receive(&wire, true);
        chat.receive(&wire, true);
        assert!(
            chat.deletes_told().is_empty(),
            "TASK-551: a message not here is not told"
        );
        let late = chat
            .store
            .inbox_insert_full(InboxInsertFull {
                from_hash: delivery_hash(&chat.bob),
                title: None,
                content: b"late",
                received_at_ms: 2,
                expires_at_ms: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(7.0),
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                msg_hash: None,
                file_id: None,
                voice: false,
                attachments_dropped: 0,
            })
            .unwrap();
        assert_eq!(late, None);
        assert_eq!(chat.rows(), (1, 1, 1), "control: the rest untouched");
    }
}

mod receipt_lane_tests {
    use super::{emit, mpsc, EventSink};
    use crate::events::SendStatus;
    use crate::NodeEvent;
    use min_identity::ADDRESS_LEN;

    /// The main guarantee: when the events buffer is FULL, reliable events
    /// (`SendReceipt`/`BackgroundMessageSpooled`) are still delivered
    /// through the unbounded receipts lane.
    #[tokio::test]
    async fn reliable_event_bypasses_full_events_buffer() {
        let (etx, _erx) = mpsc::channel::<NodeEvent>(1);
        let (rtx, mut rrx) = mpsc::unbounded_channel::<NodeEvent>();
        // We fill the events lane to the brim (cap=1) directly with a clone of the sender.
        etx.try_send(NodeEvent::SendReceipt {
            send_id: "filler".into(),
            status: SendStatus::Queued,
        })
        .unwrap();
        let sink = Some(EventSink::new(etx, rtx));

        // The events buffer is full, but the reliable events go to the receipts lane.
        emit(
            &sink,
            NodeEvent::SendReceipt {
                send_id: "s1".into(),
                status: SendStatus::Sending,
            },
        );
        emit(
            &sink,
            NodeEvent::BackgroundMessageSpooled {
                source_hash: [7u8; ADDRESS_LEN],
            },
        );

        match rrx.try_recv() {
            Ok(NodeEvent::SendReceipt { send_id, .. }) => assert_eq!(send_id, "s1"),
            other => panic!("expected SendReceipt in the receipts lane, got {other:?}"),
        }
        assert!(matches!(
            rrx.try_recv(),
            Ok(NodeEvent::BackgroundMessageSpooled { .. })
        ));
    }

    /// TASK-520: the expiry of a disappearing message is told once; lost on
    /// a full events lane, its text would stay in the notification for good.
    #[tokio::test]
    async fn an_expiry_survives_a_full_events_lane() {
        let (etx, _erx) = mpsc::channel::<NodeEvent>(1);
        let (rtx, mut rrx) = mpsc::unbounded_channel::<NodeEvent>();
        etx.try_send(NodeEvent::SendReceipt {
            send_id: "filler".into(),
            status: SendStatus::Queued,
        })
        .unwrap();
        let sink = Some(EventSink::new(etx, rtx));
        emit(
            &sink,
            NodeEvent::MessageExpired {
                peer_hash: [7u8; ADDRESS_LEN],
                target_ts_f64: 5.0,
            },
        );
        assert!(
            matches!(
                rrx.try_recv(),
                Ok(NodeEvent::MessageExpired { target_ts_f64, .. }) if target_ts_f64 == 5.0
            ),
            "the expiry went to the receipts lane"
        );
    }

    /// Fallback: `EventSink::test` (receipts == None) ⇒ reliable events
    /// fall into the events lane (the existing tests observe one channel).
    #[tokio::test]
    async fn test_sink_routes_reliable_into_events_lane() {
        let (etx, mut erx) = mpsc::channel::<NodeEvent>(4);
        let sink = Some(EventSink::test(etx));
        emit(
            &sink,
            NodeEvent::SendReceipt {
                send_id: "s1".into(),
                status: SendStatus::Sending,
            },
        );
        assert!(matches!(erx.try_recv(), Ok(NodeEvent::SendReceipt { .. })));
    }
}

/// R4b-integ-restart: the startup replay must NOT broadcast a resource row
/// (payload = the raw LXMF wire, NOT a DataPacket) as a single packet — that is
/// garbage on the wire + an eternal `in_flight` ("Sending" forever). Expected:
/// mark_dead + an honest `Failed` (fail-closed, mirroring the empty-payload MISS rows).
#[cfg(test)]
mod lr_retransmit_tests {

    use super::*;

    /// SIM-FIND-6: the backoff schedule 1s/2s/4s, no more than MAX attempts.
    #[test]
    fn lr_retransmit_due_schedule() {
        let t0 = tokio::time::Instant::now();
        // Attempt 0: due after BASE (1s).
        assert!(!lr_retransmit_due(t0 + Duration::from_millis(999), t0, 0));
        assert!(lr_retransmit_due(t0 + Duration::from_secs(1), t0, 0));
        // Attempt 1: after 2×BASE; attempt 2: after 4×BASE.
        assert!(!lr_retransmit_due(t0 + Duration::from_millis(1999), t0, 1));
        assert!(lr_retransmit_due(t0 + Duration::from_secs(2), t0, 1));
        assert!(lr_retransmit_due(t0 + Duration::from_secs(4), t0, 2));
        // Exhausted: attempt MAX never goes out.
        assert!(!lr_retransmit_due(
            t0 + Duration::from_secs(3600),
            t0,
            RATCHET_LR_MAX_ATTEMPTS
        ));
    }

    /// SIM-FIND-10: the gap for copies at the SAME distance must be strictly
    /// less than the SHORTEST retransmit in the system.
    ///
    /// The error this test pins (made and found 2026-07-26): the window
    /// had been set by the outbox-ACK deadline (30s) and turned out wider than
    /// `HS_RETRANSMIT_BASE` (1s). The handshake stage's retransmit through the
    /// relay hub was eaten, a group member did not get the intermediate commit and
    /// fell into `Wrong Epoch` — that is, the amplification was cured, but reliability was
    /// broken. One must compare with the MINIMUM over all retransmits, not with the one
    /// that happened to come first.
    ///
    /// SIM-FIND-13 added `LR_ANNOUNCE_RESEND_MIN_GAP` to this list: with the
    /// transfer of the relay's LR to a hop-based criterion the gap became common to `Data`,
    /// announce and `LinkRequest`, so it must be guarded in one place.
    #[test]
    fn same_hops_gap_is_under_shortest_retransmit() {
        let shortest = [
            crate::ratchet_session::HS_RETRANSMIT_BASE,
            RATCHET_LR_RETRANSMIT_BASE,
            LR_ANNOUNCE_RESEND_MIN_GAP,
            Duration::from_secs(crate::config::DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS),
        ]
        .into_iter()
        .min()
        .expect("non-empty list");
        assert!(
            crate::relay::SAME_HOPS_RELAY_GAP < shortest,
            "the gap {:?} must be < the shortest retransmit {:?}",
            crate::relay::SAME_HOPS_RELAY_GAP,
            shortest
        );
    }

    /// SIM-FIND-10: the return path must outlive the wait window for the reply —
    /// otherwise LP/Proof will reach the relay with an already expired record and will be
    /// dropped instead of delivered.
    ///
    /// `PKT-F16`: we guard not the base but the **maximum** of the window — with scaling
    /// by hops it is no longer a single number. This is also the second reason why
    /// the ceiling [`crate::link::budget::LINK_PROOF_WAIT_MAX`] exists:
    /// to wait for LP longer than the relay keeps the return-path record alive means waiting
    /// for a packet that has nowhere left to be returned to.
    #[test]
    fn reverse_path_ttl_outlives_answer_windows() {
        assert!(crate::relay::REVERSE_PATH_TTL >= crate::link::budget::LINK_PROOF_WAIT_MAX);
        assert!(crate::relay::REVERSE_PATH_TTL >= RATCHET_LINK_TTL_BASE);
        assert!(
            crate::relay::REVERSE_PATH_TTL
                >= Duration::from_secs(crate::config::DEFAULT_OUTBOX_UNACKED_DEADLINE_SECS)
        );
    }
}

#[cfg(test)]
mod outbox_replay_resource_tests {
    use super::{replay_outbox_at_startup, EventSink};
    use crate::clock::Clock;
    use crate::events::{NodeEvent, SendStatus};
    use min_identity::ADDRESS_LEN;
    use min_identity::{Destination, PrivateIdentity};
    use min_store::outbox::PayloadKind;
    use tokio::sync::mpsc;

    /// The startup replay holds no transport: no row it takes reaches the
    /// wire there. A `SignedLxmf` row waits for the outbox tick; every other
    /// kind dies with `Failed`.
    /// `OUTBOX-PAYLOAD-KIND`: an in-flight row whose kind is stated the way
    /// production states it — separately from the bytes.
    fn in_flight_row(
        store: &min_store::Store,
        dest: [u8; ADDRESS_LEN],
        payload: &[u8],
        kind: PayloadKind,
    ) -> i64 {
        let id = store.outbox_insert(dest, &[], 1_000).unwrap();
        store.outbox_update_payload(id, payload, kind).unwrap();
        assert!(store.outbox_promote_to_in_flight(id).unwrap());
        id
    }

    /// Run startup replay over `store`; return the `Failed` reasons emitted.
    async fn replay(
        store: min_store::Store,
    ) -> (min_store::Store, Vec<crate::events::SendFailReason>) {
        let (etx, mut erx) = mpsc::channel::<NodeEvent>(16);
        let sink = Some(EventSink::test(etx));
        let store = replay_outbox_at_startup(Clock::real(), store, &sink).await;
        let mut failed = Vec::new();
        while let Ok(ev) = erx.try_recv() {
            if let NodeEvent::SendReceipt {
                status: SendStatus::Failed { reason },
                ..
            } = ev
            {
                failed.push(reason);
            }
        }
        (store, failed)
    }

    /// Assemble a real resource row: payload = the raw signed LXMF
    /// wire (starts with the dest_hash — a discriminator by construction),
    /// the way the large-attach path puts it (node.rs `outbox_insert_full`
    /// c `payload: &lxmf_wire`).
    fn raw_lxmf_row(me: &PrivateIdentity, dest_hash: [u8; ADDRESS_LEN]) -> Vec<u8> {
        min_lxmf::build_with_attachments(
            me,
            dest_hash,
            1_700_000_000.0,
            b"attach body",
            None,
            None,
            Some(("image/png", &[0xAB; 4096])),
            &[],
        )
    }

    #[tokio::test]
    async fn replay_marks_resource_row_dead() {
        let me = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let store = min_store::Store::open_in_memory().unwrap();
        let lxmf_wire = raw_lxmf_row(&me, dest);
        assert_eq!(
            &lxmf_wire[..ADDRESS_LEN],
            &dest[..],
            "LXMF wire starts with dest"
        );
        in_flight_row(&store, dest, &lxmf_wire, PayloadKind::RawLxmf);

        let (store, failed) = replay(store).await;

        assert_eq!(
            failed,
            vec![crate::events::SendFailReason::InterruptedByRestart]
        );
        // The row is dead — a repeated replay will not pick it up.
        assert!(
            store.outbox_list_pending(i64::MAX, 10).unwrap().is_empty(),
            "the resource row must be mark_dead, not pending"
        );
    }

    /// R4b-replay-gate-envelope: an envelope row (`0xC0||ver=3||dest_hash||…`,
    /// as put by `try_pq_offline_propagation` via `outbox_update_payload`
    /// + promote-to-in_flight) after a restart likewise gets mark_dead + Failed.
    #[tokio::test]
    async fn replay_marks_envelope_row_dead() {
        let me = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let lxmf_raw =
            min_lxmf::build_with_fields(&me, dest, 1_700_000_000.0, b"offline body", None, None);
        let (_dk, peer_mlkem_ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&peer.mlkem_derivation_seed());
        let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
            &dest,
            &peer.public().encryption_pub_bytes(),
            &peer_mlkem_ek,
            &lxmf_raw,
        )
        .expect("seal ver=3 envelope");
        assert_eq!(
            envelope[0],
            min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX,
            "envelope starts with the 0xC0 prefix"
        );
        let store = min_store::Store::open_in_memory().unwrap();
        in_flight_row(&store, dest, &envelope, PayloadKind::PropagationEnvelope);

        let (store, failed) = replay(store).await;

        assert_eq!(
            failed,
            vec![crate::events::SendFailReason::InterruptedByRestart]
        );
        assert!(
            store.outbox_list_pending(i64::MAX, 10).unwrap().is_empty(),
            "the envelope row must be mark_dead, not pending"
        );
    }

    /// TASK-170 §8: a `DataPacket` row holds a classic envelope — the one
    /// writer of this kind built nothing else — and no receiver opens one any
    /// more. It dies with `Failed` rather than waiting `in_flight` for a
    /// proof that cannot come.
    #[tokio::test]
    async fn replay_retires_a_classic_datapacket_row() {
        let dest = [0x3Cu8; ADDRESS_LEN];
        let wire =
            min_packet::DataPacket::new(dest, vec![0x5A; 64], min_packet::CONTEXT_NONE).to_bytes();
        let store = min_store::Store::open_in_memory().unwrap();
        in_flight_row(&store, dest, &wire, PayloadKind::DataPacket);

        let (store, failed) = replay(store).await;

        assert_eq!(failed, vec![crate::events::SendFailReason::OldFormat]);
        assert!(
            store.outbox_list_pending(i64::MAX, 10).unwrap().is_empty(),
            "the row is dead, not pending"
        );
    }

    /// `OUTBOX-PAYLOAD-KIND`, false negative of the retired sniff — the shape
    /// of `f6e318a`: an envelope row in a form the parser does not know. Every
    /// envelope version was such a form until `parse_envelope_outer` learned
    /// it; ver=3 rows went out as garbage broadcasts exactly this way. Here
    /// the version byte is one past the last known one.
    #[tokio::test]
    async fn replay_kills_envelope_row_even_in_a_form_the_parser_rejects() {
        let me = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let lxmf_raw =
            min_lxmf::build_with_fields(&me, dest, 1_700_000_000.0, b"offline body", None, None);
        let (_dk, peer_mlkem_ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&peer.mlkem_derivation_seed());
        let mut envelope = min_ratchet::offline_envelope::seal_offline_envelope(
            &dest,
            &peer.public().encryption_pub_bytes(),
            &peer_mlkem_ek,
            &lxmf_raw,
        )
        .expect("seal ver=3 envelope");
        envelope[1] = min_crypto::propagation::PROPAGATION_ENVELOPE_VER_MAILBOX_STAMPED + 1;
        // Scene: neither sniff rule recognises it, and it hashes as a packet —
        // so the sniff would have broadcast it.
        assert!(min_crypto::propagation::parse_envelope_outer(&envelope).is_err());
        assert_ne!(&envelope[..ADDRESS_LEN], &dest[..]);
        assert!(min_packet::compute_packet_hash(&envelope).is_some());
        let store = min_store::Store::open_in_memory().unwrap();
        in_flight_row(&store, dest, &envelope, PayloadKind::PropagationEnvelope);

        let (store, failed) = replay(store).await;

        assert_eq!(
            failed,
            vec![crate::events::SendFailReason::InterruptedByRestart]
        );
        assert!(
            store.outbox_list_pending(i64::MAX, 10).unwrap().is_empty(),
            "the envelope row must be mark_dead, not pending"
        );
    }
}

#[cfg(test)]
mod resource_refusal_metric_tests {
    use super::{EventSink, Metrics};
    use std::sync::Arc;

    /// `RES-INCOMING-UNCAPPED`: the three refusal reasons reach the snapshot
    /// through THEIR OWN fields.
    ///
    /// At first glance the arm is superfluous — the wiring of the counter is mechanical. But for
    /// three fields of one type, filled by one call, the refusal is exactly one and the
    /// same: swap them, and each would keep growing on its own, and the diagnosis
    /// would turn the other way ("we are flooded with tiny ones" instead of "we were
    /// announced a megabyte each"). They differ only by non-coinciding numbers, so the numbers
    /// here are deliberately distinct.
    ///
    /// The second reason for its existence is named directly: a snapshot field that
    /// no `assert` names is decoration, not an instrument. The mechanism-level arms
    /// live in `resource_session` and read `RouterOut`; up to the snapshot
    /// they do not reach.
    #[test]
    fn the_three_refusal_reasons_reach_the_snapshot_each_in_its_own_field() {
        let metrics = Arc::new(Metrics::default());
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let sink = EventSink::test(tx).with_metrics(metrics.clone());

        sink.note_resource_rx_refused(2, 30, 400, 7, 5);
        let snap = metrics.snapshot();

        assert_eq!(snap.resource_rx_refused_oversize, 2);
        assert_eq!(snap.resource_rx_refused_sessions, 30);
        assert_eq!(snap.resource_rx_refused_bytes, 400);
        assert_eq!(snap.resource_rx_refused_global, 7);
        assert_eq!(snap.resource_rx_refused_reserved, 5);
    }

    /// Zero for all three reasons must not touch the counters: the site is called on
    /// EVERY incoming Resource packet, and without this cut "there were no refusals" would be
    /// indistinguishable from "the call did not arrive".
    #[test]
    fn a_packet_without_refusals_leaves_the_counters_alone() {
        let metrics = Arc::new(Metrics::default());
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let sink = EventSink::test(tx).with_metrics(metrics.clone());

        sink.note_resource_rx_refused(0, 0, 0, 0, 0);
        let snap = metrics.snapshot();

        assert_eq!(
            snap.resource_rx_refused_oversize
                + snap.resource_rx_refused_sessions
                + snap.resource_rx_refused_bytes
                + snap.resource_rx_refused_global
                + snap.resource_rx_refused_reserved,
            0
        );
    }
}

#[cfg(test)]
mod resource_watchdog_period_tests {
    use super::RESOURCE_WATCHDOG_PERIOD;

    /// PKT-F7: the Resource watchdog must poll `tick` no more coarsely than the
    /// SHORTEST part timeout it has to resolve. Otherwise the window is rounded up to a multiple
    /// of the period, and ARQ runs slower than its own constants (measured in `min-resource`,
    /// see there).
    /// `driver_period_coarser_than_timeout_inflates_the_retry_window`).
    #[test]
    fn resource_watchdog_period_resolves_the_shortest_part_timeout() {
        let period = RESOURCE_WATCHDOG_PERIOD.as_secs_f64();
        assert!(
            period > 0.0 && period <= min_resource::consts::MIN_PART_RTX_TIMEOUT,
            "period {period} s is coarser than the shortest part timeout {} s — ARQ windows will \
                round up",
            min_resource::consts::MIN_PART_RTX_TIMEOUT
        );
    }

    /// PKT-F7: the two RNS watchdogs are two DIFFERENT periods, not one.
    /// The regression the test catches: the Resource cycle is again put on the Link
    /// timer (it was so — one `tokio::time::interval` for everything).
    #[test]
    fn resource_watchdog_is_finer_than_the_link_watchdog() {
        assert!(
            RESOURCE_WATCHDOG_PERIOD < crate::link::state::WATCHDOG_MAX_SLEEP,
            "Resource.WATCHDOG_MAX_SLEEP ({RESOURCE_WATCHDOG_PERIOD:?}) must be strictly less \
                than Link.WATCHDOG_MAX_SLEEP ({:?})",
            crate::link::state::WATCHDOG_MAX_SLEEP
        );
    }
}

/// PKT-F19: `delivery_tick` must NAME the peer whose row reached
/// its deadline with no session. Until it did so, the repeat establish depended on
/// the incoming announce of the addressee — and that was wasted if it caught a dead `Pending*` in
/// the registry not yet collected by the gc tick. In `line_conv_L8` at
/// 237 ms/hop the miss was 341 ms and cost 11 messages out of 12.
#[cfg(test)]
mod delivery_tick_establish_tests {
    use super::{delivery_tick, DeliveryPolicy, EventSink};
    use crate::clock::Clock;
    use crate::events::NodeEvent;
    use crate::link::state::LinkRegistry;
    use crate::ratchet_session::RatchetRegistry;
    use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
    use min_transport::{Transport, TransportAddr, TransportEvent};
    use tokio::sync::mpsc;

    struct SilentTransport;
    impl Transport for SilentTransport {
        async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
            0
        }
        async fn broadcast_except(&self, _e: TransportAddr, _bytes: Vec<u8>) -> usize {
            0
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    fn delivery_dest(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        Destination::single_input(&id.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    /// `delivery_tick` takes `state: &mut NodeLoopState` whole — a minimum modeled
    /// on `node_helper_tests::sync_scene_state`: empty everywhere except
    /// `ratchet_registry` (needs `my_dest`); the needed fields are edited by the caller
    /// after construction.
    pub(super) fn minimal_state(my_dest: [u8; ADDRESS_LEN]) -> super::NodeLoopState {
        super::NodeLoopState {
            arrival: None,
            paths: crate::node::PathState {
                path_table: min_path::PathTable::new(),
                pending_path: std::collections::HashMap::new(),
                pending_path_answers: std::collections::HashMap::new(),
                retry_rng: rand::SeedableRng::seed_from_u64(0),
            },
            group_registry: crate::group::session::GroupRegistry::new(),
            store: min_store::Store::open_in_memory().unwrap(),
            link_registry: LinkRegistry::new(),
            ratchet_registry: RatchetRegistry::new(my_dest),
            resources: crate::node::ResourceState {
                resource_links: std::collections::HashMap::new(),
                resource_budget: crate::resource_budget::GlobalRxBudget::with_refill(
                    usize::MAX,
                    u64::MAX,
                ),
                tracked_uploads: std::collections::HashMap::new(),
            },
            propagation: crate::node::PropagationState {
                sync_links: std::collections::HashMap::new(),
                sync_debt: Default::default(),
                propagation_throttle: crate::propagation::PropagationThrottle::new(0, 1.0),
                node_path_requested: false,
                peer_channels: Default::default(),
                peer_table: Default::default(),
                peer_rounds: Default::default(),
                peer_origins: Default::default(),
                stamps: Default::default(),
            },
            pending_ratchet_links: std::collections::HashMap::new(),
            pq_link_state: crate::pq_link::PqLinkState::new([0xC0; 32]),
            relay: super::RelayState::<TransportAddr>::new(),
            nearby: Default::default(),
            visible: Default::default(),
            announce: crate::node::AnnounceState {
                announce_limiter: super::AnnounceRateLimiter::new(
                    9_600,
                    2.0,
                    std::time::Duration::from_secs(60),
                ),
                announce_per_source_rl: super::IncomingPerSourceLimiter::new(),
                announce_verify_budget: crate::announce_rate::AnnounceVerifyBudget::new(
                    crate::announce_rate::ANNOUNCE_VERIFY_BUDGET_CAPACITY,
                    crate::announce_rate::PER_SOURCE_ANNOUNCE_WINDOW,
                ),
                held_announces: Default::default(),
                path_answer_rl: super::PathAnswerLimiter::new(),
                announce_app_data: Vec::new(),
                neighbour_announces: Default::default(),
                diag: Default::default(),
            },
            nonce_tracker: crate::nonce_cache::NonceTracker::new(),
            bundles: crate::node::BundleState {
                bundle_pulls: std::collections::HashMap::new(),
                bundle_served: std::collections::HashSet::new(),
                bundle_relay: Default::default(),
                bundle_serve: Default::default(),
            },
            holds: crate::node::HoldState {
                awaiting_sender_bundle: crate::held_inbound::HeldInbound::default(),
                held_driven_at: tokio::time::Instant::now(),
                blocked_sends: std::collections::HashMap::new(),
                blocked_since: std::collections::HashMap::new(),
            },
            delivery: crate::node::DeliveryState {
                delivery_backlog: std::collections::HashSet::new(),
                delivery_retry: std::collections::HashMap::new(),
                pending_secure_establish: std::collections::HashMap::new(),
                pending_secure_send: std::collections::HashMap::new(),
                delivery_kick: false,
                ack_waits: Default::default(),
                ack_batch: Vec::new(),
                ack_flush_at: None,
                backoff_rng: rand::SeedableRng::seed_from_u64(0),
                wire_clock: Default::default(),
                owed: Default::default(),
                neighbour_redrive_at: None,
                owed_receipts_asked_at: None,
                relinked_from: Default::default(),
                node_letters: Default::default(),
            },
            device: crate::node::DeviceState {
                background_delivery: false,
                background_resend: false,
                power_state: crate::power::PowerState::new(
                    crate::power::Platform::NoBattery,
                    std::time::Instant::now(),
                ),
                profile_status: String::new(),
                file_limits: Default::default(),
            },
            link_pq: Default::default(),
            client_legs: Default::default(),
            file_pulls: Default::default(),
            file_uploads: Default::default(),
            pn_uploads: Default::default(),
            channels: Default::default(),
            pairs: Default::default(),
            profile_push: Default::default(),
            photos: Default::default(),
            rendezvous: crate::rendezvous::Rendezvous::new(
                [0; ADDRESS_LEN],
                crate::clock::Clock::real(),
            ),
        }
    }

    /// `due` = the ACK deadline in the past; `!due` = the confirmation is still awaited.
    /// There is no session with the peer in either case.
    async fn needs_establish_for(due: bool) -> Vec<[u8; ADDRESS_LEN]> {
        let me = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let peer_dest = delivery_dest(&peer);
        let my_dest = delivery_dest(&me);

        let clock = Clock::real();
        let now_ms = clock.unix_ms_i64();
        let store = min_store::Store::open_in_memory().unwrap();
        let outbox_id = store.outbox_insert(peer_dest, b"body", now_ms).unwrap();
        let deadline = if due { now_ms - 1_000 } else { now_ms + 60_000 };
        assert!(store
            .outbox_promote_to_in_flight_until(outbox_id, deadline)
            .unwrap());

        let (etx, _erx) = mpsc::channel::<NodeEvent>(16);
        let mut state = minimal_state(my_dest);
        let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let (_store, _registry, needs) = delivery_tick(
            clock,
            DeliveryPolicy::from_config(&crate::config::OutboxConfig::default()),
            true,
            &me,
            &my_lxmf_dest,
            store,
            RatchetRegistry::new(my_dest),
            &SilentTransport,
            &Some(EventSink::test(etx)),
            &crate::config::PropagationConfig::default(),
            &mut state,
        )
        .await;
        needs
    }

    #[tokio::test]
    async fn due_row_without_session_asks_for_establish() {
        assert_eq!(
            needs_establish_for(true).await.len(),
            1,
            "a row without a session at the deadline is an establish request, not silence"
        );
    }

    /// Anti-storm: while the row's deadline has not come, the tick does not claim about it —
    /// otherwise "the peer offline for a week" would turn into an LR every 10 s. The frequency
    /// the repeats are set by the row's backoff (30 s → 60 s → … → an hour), not by the tick.
    #[tokio::test]
    async fn row_not_yet_due_asks_for_nothing() {
        assert!(
            needs_establish_for(false).await.is_empty(),
            "a row before the deadline must not raise a session"
        );
    }

    /// TASK-371: a due row on a session whose WELCOME went out `elapsed` ago
    /// and was never answered. Returns whether the session survived the
    /// tick, the peers the tick named, and the peers a second tick at once
    /// named.
    async fn unconfirmed_session_after(
        elapsed: std::time::Duration,
    ) -> (bool, Vec<[u8; ADDRESS_LEN]>, Vec<[u8; ADDRESS_LEN]>) {
        let me = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let my_dest = delivery_dest(&me);
        let peer_dest = delivery_dest(&peer);
        let mut registry = super::group_meta_resource_push::established_sender(
            &me,
            my_dest,
            me.public().sign_pub_bytes(),
            &peer,
            peer_dest,
            peer.public().sign_pub_bytes(),
            [0x37; 16],
            [0x73; 64],
        );
        let clock = Clock::virtual_paused(1_700_000_000_000);
        registry.set_clock(clock);
        tokio::time::advance(elapsed).await;

        let now_ms = clock.unix_ms_i64();
        let store = min_store::Store::open_in_memory().unwrap();
        let outbox_id = store.outbox_insert(peer_dest, b"body", now_ms).unwrap();
        assert!(store
            .outbox_promote_to_in_flight_until(outbox_id, now_ms - 1_000)
            .unwrap());

        let (etx, _erx) = mpsc::channel::<NodeEvent>(64);
        let sink = Some(EventSink::test(etx));
        let mut state = minimal_state(my_dest);
        let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let policy = DeliveryPolicy::from_config(&crate::config::OutboxConfig::default());
        let mut ticks = Vec::new();
        let mut held = (store, registry);
        for _ in 0..2 {
            let (store, registry, needs) = delivery_tick(
                clock,
                policy,
                true,
                &me,
                &my_lxmf_dest,
                held.0,
                held.1,
                &SilentTransport,
                &sink,
                &crate::config::PropagationConfig::default(),
                &mut state,
            )
            .await;
            ticks.push((registry.is_established(&peer_dest), needs));
            held = (store, registry);
        }
        let (established, first) = ticks.remove(0);
        (established, first, ticks.remove(0).1)
    }

    /// TASK-371, seed 24: the responder lost its handshake to a cut and
    /// refused every frame of the session for 240 s. A row that outlives
    /// its ACK window on a session the peer never confirmed drops it and
    /// names the peer for a new establish — once per backoff, not per tick.
    #[tokio::test(start_paused = true)]
    async fn unconfirmed_session_past_the_ack_window_is_reestablished() {
        let (established, first, second) =
            unconfirmed_session_after(std::time::Duration::from_secs(40)).await;
        assert!(!established, "the one-sided session must be dropped");
        assert_eq!(first.len(), 1, "the peer is named for a new establish");
        assert!(
            second.is_empty(),
            "the row's backoff paces the next attempt, not the tick"
        );
    }

    /// The control arm: a WELCOME younger than the ACK window is still in
    /// flight, and its session is left alone.
    #[tokio::test(start_paused = true)]
    async fn a_fresh_unconfirmed_session_is_left_alone() {
        let (established, first, _) =
            unconfirmed_session_after(std::time::Duration::from_secs(20)).await;
        assert!(established, "a WELCOME inside its window is not suspect");
        assert!(first.is_empty());
    }

    // ── PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER ────────────────────────────

    /// Run the delivery tick over one overdue row, behind which there is exactly
    /// ONE unanswered attempt, at a given transfer threshold; return the number of
    /// upload Links to the propagation node that were opened.
    ///
    /// The threshold is varied, not the number of attempts: the row's `attempts` is moved
    /// only by the store (`promote` sets 1, `reschedule` increments), and
    /// adjusting it from the test would mean duplicating that arithmetic here.
    async fn uploads_after_tick(handoff_after: u32) -> usize {
        uploads_after_tick_with_verdict_pending(handoff_after, false).await
    }

    /// The same, but with the lever "an envelope is already uploaded for this row, we await the
    /// node's verdict" (`PROP-UPLOAD-REPEATS-STORED-ENVELOPE`). Exactly this state
    /// lives in `tracked_uploads` and in no other map.
    async fn uploads_after_tick_with_verdict_pending(
        handoff_after: u32,
        verdict_pending: bool,
    ) -> usize {
        let me = PrivateIdentity::generate();
        let peer = PrivateIdentity::generate();
        let node = PrivateIdentity::generate();
        let peer_dest = delivery_dest(&peer);
        let my_dest = delivery_dest(&me);
        let node_dest = Destination::single_input(&node.public(), "lxmf", &["propagation"])
            .unwrap()
            .hash;

        let clock = Clock::real();
        let now_ms = clock.unix_ms_i64();
        let store = min_store::Store::open_in_memory().unwrap();
        // The secure-queue row: the body in `content`, the fixed wire ts,
        // the queue-membership mark (`msg_hash`) — as it is put by
        // `handle_send_lxmf_secure_routed`.
        let outbox_id = store
            .outbox_insert_full(min_store::outbox::OutboxInsertFull {
                send_id: "s-handoff",
                dest_hash: peer_dest,
                payload: &[],
                payload_kind: min_store::outbox::PayloadKind::Empty,
                title: None,
                content: b"written while you were away",
                now_ms,
                expires_at_ms: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(1_750_000_000.5),
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                file_id: None,
                voice: false,
            })
            .unwrap();
        store.outbox_set_msg_hash(outbox_id, &[0xA7; 16]).unwrap();
        // `promote` counts the first attempt ⇒ the row has `attempts = 1`.
        assert!(store
            .outbox_promote_to_in_flight_until(outbox_id, now_ms - 1_000)
            .unwrap());

        // Prerequisites of the offline shoulder: the node in path_table, the addressee's prekey
        // in known_destinations.
        let mut path_table = min_path::PathTable::new();
        path_table.record(
            &min_packet::AnnouncePacket {
                destination_hash: node_dest,
                public_key: node.public().to_bytes(),
                name_hash: [0u8; 10],
                random_hash: [0u8; 10],
                signature: [0u8; 64],
                app_data: Vec::new(),
                hops: 0,
                relayed: false,
                is_path_response: false,
            },
            node.public(),
        );
        let (_peer_dk, peer_ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&peer.mlkem_derivation_seed());
        store
            .known_dest_upsert(&min_store::known_dest::KnownDest {
                dest_hash: peer_dest,
                identity_pub: peer.public().stored_bytes(),
                next_hop: None,
                hops: 1,
                last_seen_ms: now_ms,
                // Epoch 0 (seed-derived, identity X25519): still opens
                // decrypt-only, so the rest of the scene is unchanged.
                prekey: Some(min_store::known_dest::PeerPrekey {
                    x25519_pub: peer.public().encryption_pub_bytes(),
                    mlkem_ek: peer_ek.to_vec(),
                    valid_until: u64::MAX,
                }),
            })
            .unwrap();

        let propagation_cfg = crate::config::PropagationConfig {
            node_dest_hex: Some(hex::encode(node_dest)),
            // We do not count the stamp in the test: `stamp_cost` enumerates 2^cost hashes
            // in REAL time, and we are not measuring the processor here.
            stamp_cost: 0,
            ..Default::default()
        };

        // The upload transport has already run: there is no binding in `resource_links`
        // (the proof removed it), but the "awaiting verdict" record is there. The map key is the
        // link_id
        // of that upload; which one exactly does not matter, the gate looks at outbox_id.
        let mut tracked: std::collections::HashMap<
            [u8; min_packet::LINK_ID_LEN],
            super::TrackedUpload,
        > = std::collections::HashMap::new();
        if verdict_pending {
            tracked.insert(
                [0x5A; min_packet::LINK_ID_LEN],
                super::TrackedUpload {
                    send_id: "s-handoff".into(),
                    outbox_id,
                    // The proof of the upload has already arrived — the scene is exactly about the
                    // window between
                    // it and the node's verdict.
                    bytes_delivered: true,
                    early_accepted: false,
                    // Within the verdict's wait (TASK-800).
                    delivered_at: Some(std::time::Instant::now()),
                },
            );
        }
        let (etx, _erx) = mpsc::channel::<NodeEvent>(16);
        let mut state = minimal_state(my_dest);
        state.paths.path_table = path_table;
        state.resources.tracked_uploads = tracked;
        // TASK-617: mail is filed only under a pair's mailbox.
        state.rendezvous.set(
            peer_dest,
            zeroize::Zeroizing::new([0x5E; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN]),
        );
        let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let (store, _registry, _needs) = delivery_tick(
            clock,
            DeliveryPolicy::from_config(&crate::config::OutboxConfig {
                offline_handoff_after_attempts: handoff_after,
                ..Default::default()
            }),
            true,
            &me,
            &my_lxmf_dest,
            store,
            RatchetRegistry::new(my_dest),
            &SilentTransport,
            &Some(EventSink::test(etx)),
            &propagation_cfg,
            &mut state,
        )
        .await;
        // TASK-279: the stamp is worked off the loop; let it finish the upload.
        state.store = store;
        let events = Some(EventSink::test(mpsc::channel::<NodeEvent>(16).0));
        super::stamp_work::finish_all(clock, &my_lxmf_dest, &SilentTransport, &events, &mut state)
            .await;
        // `LINK-PQ-ALL-LEGS`: the upload now waits for the upgrade, not for a `LinkProof`,
        // and it must be counted where it waits.
        state.client_legs.len()
    }

    /// `PROP-UPLOAD-REPEATS-STORED-ENVELOPE`: the envelope has already gone to the node, and
    /// the node has not yet said whether it took it. A second upload in this window must
    /// not happen — it costs the sender a whole repeated body (and with
    /// `upload_auth = "stamp"`, a second PoW as well), and on the node it settles as a second
    /// envelope of the same message.
    ///
    /// The window is not hypothetical: `resource_links` loses the binding on the
    /// Resource proof, while the `stored_on_node` row gets it only with the arrival of
    /// the verdict — between these two events the row is `in_flight`, overdue,
    /// and before this fix every tick took it.
    #[tokio::test]
    async fn upload_awaiting_verdict_is_not_repeated() {
        assert_eq!(
            uploads_after_tick_with_verdict_pending(1, true).await,
            0,
            "until the node answers about the already uploaded envelope, there must be no second \
                upload"
        );
    }

    /// Control arm: the same threshold, the same row, the same scene — exactly one lever is removed
    /// (the verdict is not awaited). Without it, "never upload again" would pass
    /// the test above, and the gate would silently turn into a ban on the offline shoulder.
    #[tokio::test]
    async fn the_same_row_is_handed_off_when_no_verdict_is_pending() {
        assert_eq!(
            uploads_after_tick_with_verdict_pending(1, false).await,
            1,
            "without a pending verdict the row must go out — otherwise the gate closed the arm \
                entirely"
        );
    }

    /// Silence for the length of the threshold ⇒ the message additionally goes as an envelope to
    /// the
    /// propagation node. Previously this branch did not exist at all: the single call of
    /// `try_pq_offline_propagation` stood on the eviction from `pending_secure_send`,
    /// where a message to an ALREADY known peer never lands.
    #[tokio::test]
    async fn silent_row_is_handed_to_propagation_node() {
        assert_eq!(
            uploads_after_tick(1).await,
            1,
            "threshold reached ⇒ the row must go to the node"
        );
    }

    /// Counter-fact: before the threshold the shoulder is silent. Without it, the test above would
    /// pass
    /// also under "hand the node everything in a row from the very first second" — that is, it
    /// would check
    /// nothing except that the code compiles.
    #[tokio::test]
    async fn row_below_threshold_is_not_handed_off() {
        assert_eq!(
            uploads_after_tick(2).await,
            0,
            "threshold not reached — too early to pay the air for the node"
        );
    }
}

/// `PREKEY-ROTATION` S3: `on_prekey_rotation` — gate 1 ("there is no periodic
/// tick; rotation happens only at node load and on someone else's request for part B").
///
/// The logic of `rotate_if_due`/`rotate_own_prekeys` is covered by
/// `crates/min-node/src/pq_bundle_session.rs` (S1/S2/S3) — here we check exactly
/// the TICK WRAPPER: that `ticks::on_prekey_rotation` really takes
/// `state.store` (and not some other field) and rotates the passed
/// `own_prekeys`, WITHOUT a single foreign request for part B — the very thing that before S3
/// did not happen at all.
#[cfg(test)]
mod prekey_rotation_tick_tests {
    use super::ticks::on_prekey_rotation;
    use crate::clock::Clock;
    use crate::link::state::LinkRegistry;
    use crate::ratchet_session::RatchetRegistry;
    use min_identity::ADDRESS_LEN;
    use min_ratchet::prekey_rotation::{OfflinePrekeyStore, PREKEY_ROTATION_PERIOD_SECS};
    use min_transport::TransportAddr;

    /// Minimum modeled on `delivery_tick_establish_tests::minimal_state`:
    /// the tick needs only `state.store`, the rest is the default.
    fn minimal_state(my_dest: [u8; ADDRESS_LEN]) -> super::NodeLoopState {
        super::NodeLoopState {
            arrival: None,
            paths: crate::node::PathState {
                path_table: min_path::PathTable::new(),
                pending_path: std::collections::HashMap::new(),
                pending_path_answers: std::collections::HashMap::new(),
                retry_rng: rand::SeedableRng::seed_from_u64(0),
            },
            group_registry: crate::group::session::GroupRegistry::new(),
            store: min_store::Store::open_in_memory().unwrap(),
            link_registry: LinkRegistry::new(),
            ratchet_registry: RatchetRegistry::new(my_dest),
            resources: crate::node::ResourceState {
                resource_links: std::collections::HashMap::new(),
                resource_budget: crate::resource_budget::GlobalRxBudget::with_refill(
                    usize::MAX,
                    u64::MAX,
                ),
                tracked_uploads: std::collections::HashMap::new(),
            },
            propagation: crate::node::PropagationState {
                sync_links: std::collections::HashMap::new(),
                sync_debt: Default::default(),
                propagation_throttle: crate::propagation::PropagationThrottle::new(0, 1.0),
                node_path_requested: false,
                peer_channels: Default::default(),
                peer_table: Default::default(),
                peer_rounds: Default::default(),
                peer_origins: Default::default(),
                stamps: Default::default(),
            },
            pending_ratchet_links: std::collections::HashMap::new(),
            pq_link_state: crate::pq_link::PqLinkState::new([0xC0; 32]),
            relay: super::RelayState::<TransportAddr>::new(),
            nearby: Default::default(),
            visible: Default::default(),
            announce: crate::node::AnnounceState {
                announce_limiter: super::AnnounceRateLimiter::new(
                    9_600,
                    2.0,
                    std::time::Duration::from_secs(60),
                ),
                announce_per_source_rl: super::IncomingPerSourceLimiter::new(),
                announce_verify_budget: crate::announce_rate::AnnounceVerifyBudget::new(
                    crate::announce_rate::ANNOUNCE_VERIFY_BUDGET_CAPACITY,
                    crate::announce_rate::PER_SOURCE_ANNOUNCE_WINDOW,
                ),
                held_announces: Default::default(),
                path_answer_rl: super::PathAnswerLimiter::new(),
                announce_app_data: Vec::new(),
                neighbour_announces: Default::default(),
                diag: Default::default(),
            },
            nonce_tracker: crate::nonce_cache::NonceTracker::new(),
            bundles: crate::node::BundleState {
                bundle_pulls: std::collections::HashMap::new(),
                bundle_served: std::collections::HashSet::new(),
                bundle_relay: Default::default(),
                bundle_serve: Default::default(),
            },
            holds: crate::node::HoldState {
                awaiting_sender_bundle: crate::held_inbound::HeldInbound::default(),
                held_driven_at: tokio::time::Instant::now(),
                blocked_sends: std::collections::HashMap::new(),
                blocked_since: std::collections::HashMap::new(),
            },
            delivery: crate::node::DeliveryState {
                delivery_backlog: std::collections::HashSet::new(),
                delivery_retry: std::collections::HashMap::new(),
                pending_secure_establish: std::collections::HashMap::new(),
                pending_secure_send: std::collections::HashMap::new(),
                delivery_kick: false,
                ack_waits: Default::default(),
                ack_batch: Vec::new(),
                ack_flush_at: None,
                backoff_rng: rand::SeedableRng::seed_from_u64(0),
                wire_clock: Default::default(),
                owed: Default::default(),
                neighbour_redrive_at: None,
                owed_receipts_asked_at: None,
                relinked_from: Default::default(),
                node_letters: Default::default(),
            },
            device: crate::node::DeviceState {
                background_delivery: false,
                background_resend: false,
                power_state: crate::power::PowerState::new(
                    crate::power::Platform::NoBattery,
                    std::time::Instant::now(),
                ),
                profile_status: String::new(),
                file_limits: Default::default(),
            },
            link_pq: Default::default(),
            client_legs: Default::default(),
            file_pulls: Default::default(),
            file_uploads: Default::default(),
            pn_uploads: Default::default(),
            channels: Default::default(),
            pairs: Default::default(),
            profile_push: Default::default(),
            photos: Default::default(),
            rendezvous: crate::rendezvous::Rendezvous::new(
                [0; ADDRESS_LEN],
                crate::clock::Clock::real(),
            ),
        }
    }

    /// The node is idle (not a single foreign request for part B) for longer than `T`: without
    /// the tick the epoch would stay overdue until the next load. The tick is
    /// the only acting party here.
    #[tokio::test(start_paused = true)]
    async fn idle_node_still_rotates_on_the_tick_alone() {
        const T0: u64 = 1_700_000_000;
        let me = min_identity::PrivateIdentity::generate();
        let dest =
            min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let mut state = minimal_state(dest.hash);
        let mut own_prekeys = OfflinePrekeyStore::new(T0);
        assert_eq!(own_prekeys.current().epoch, 1, "precondition: epoch 1");
        let before = crate::bundle_relay::OwnCached::build(&me, &dest, &own_prekeys);
        state.bundles.bundle_relay.own = Some(before.clone());

        // `on_prekey_rotation` only reads `clock.unix_ms()` — no timers to
        // drive, so the clock is built directly at the target wall-time
        // rather than via `tokio::time::advance`. The runtime is paused all
        // the same: a virtual clock outside one follows the wall (TASK-543).
        let clock = Clock::virtual_paused((T0 + PREKEY_ROTATION_PERIOD_SECS + 1) * 1000);

        on_prekey_rotation(clock, &me, &dest, &mut own_prekeys, &mut false, &mut state);
        assert_eq!(
            own_prekeys.current().epoch,
            2,
            "the tick must rotate the epoch that outlived its term without a single part-B request"
        );
        // TASK-170 §3.0: the bundle for the storage node follows the epoch.
        let after = state.bundles.bundle_relay.own.as_ref().expect("own bundle");
        assert!(!after.is_stale(&own_prekeys), "carries epoch 2");
        assert_ne!(after.digest, before.digest);
        // Sidecar persistence of a rotation is already covered end-to-end by
        // `boot_rotates_an_overdue_sidecar_and_persists_it` in
        // `pq_bundle_session.rs`; the in-memory store here has no path to
        // persist to (`own_prekeys_path()` returns `None`), so this test's
        // scope is deliberately limited to the RAM mutation `on_prekey_rotation`
        // is responsible for.
    }

    /// Counter-fact: before the deadline the tick touches nothing — otherwise "rotates" would be
    /// indistinguishable from "rotates ALWAYS, regardless of the deadline".
    #[tokio::test(start_paused = true)]
    async fn a_fresh_epoch_is_not_rotated_early() {
        const T0: u64 = 1_700_000_000;
        let me = min_identity::PrivateIdentity::generate();
        let dest =
            min_identity::Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let mut state = minimal_state(dest.hash);
        let mut own_prekeys = OfflinePrekeyStore::new(T0);
        let held = crate::bundle_relay::OwnCached::build(&me, &dest, &own_prekeys);
        state.bundles.bundle_relay.own = Some(held.clone());

        let clock = Clock::virtual_paused((T0 + 1) * 1000);
        on_prekey_rotation(clock, &me, &dest, &mut own_prekeys, &mut false, &mut state);
        assert_eq!(
            own_prekeys.current().epoch,
            1,
            "the term has not arrived — the tick must be a no-op"
        );
        // TASK-170 §3.0: the same epoch is not signed again, so the node it
        // was pushed onto is not pushed again.
        assert_eq!(
            state
                .bundles
                .bundle_relay
                .own
                .as_ref()
                .map(|own| own.digest),
            Some(held.digest)
        );
    }
}

/// `PROP-VERDICT-ACCEPTED-ENDS-DIRECT-DELIVERY`: the arm that **executes**
/// `apply_upload_verdict`, and not a neighbour of it.
///
/// The row stayed open not for lack of a cure (it is in the tree), but
/// for lack of a distinguisher: next to it lies
/// `crates/min-node/tests/propagation_upload_reject_e2e.rs`, and counting it
/// would mean taking "looks similar" for "executed". Here the path is called directly,
/// and both branches of the gate are observable through DIFFERENT traces:
/// - a premature `Accepted` (the bytes not yet handed to the node) must leave both
///   the row in `in_flight` and the record in the upload map — that is, the right of the honest
///   verdict to come later;
/// - an `Accepted` after the Resource proof must move the row into
///   `stored_on_node` and remove the record.
///
/// Execution proof: `moved == true` in the second branch is reachable ONLY
/// through `outbox_mark_stored_on_node`, whose SQL requires the previous
/// `in_flight`; the surviving map record in the first — only through `return`
/// before `remove`. Neither of the two traces appears from "did not crash".
#[cfg(test)]
mod prop_verdict_accepted_needs_upload_proof {
    use super::*;
    use crate::propagation::{UploadReject, UploadVerdict};

    const LINK: [u8; min_packet::LINK_ID_LEN] = [7u8; min_packet::LINK_ID_LEN];

    /// The scene: one queue row in `in_flight` and one tracked upload.
    fn scene(bytes_delivered: bool) -> (min_store::Store, HashMap<[u8; 16], TrackedUpload>, i64) {
        let store = min_store::Store::open(":memory:", None).unwrap();
        let id = store
            .outbox_insert_with_send_id(
                "s-verdict",
                [9u8; ADDRESS_LEN],
                b"wire",
                None,
                b"hi",
                1_000,
            )
            .unwrap();
        assert!(
            store.outbox_promote_to_in_flight(id).unwrap(),
            "scene precondition: the row must be in_flight, otherwise the mark_stored_on_node \
                gate does not distinguish the branches"
        );
        let mut tracked = HashMap::new();
        tracked.insert(
            LINK,
            TrackedUpload {
                send_id: "s-verdict".into(),
                outbox_id: id,
                bytes_delivered,
                early_accepted: false,
                delivered_at: None,
            },
        );
        (store, tracked, id)
    }

    fn status(store: &min_store::Store, id: i64) -> min_store::outbox::Status {
        store
            .outbox_get(id)
            .unwrap()
            .expect("the row is in place")
            .status
    }

    /// The red half of the pair: before the Resource proof, `Accepted` is powerless.
    #[tokio::test]
    async fn accepted_before_upload_proof_leaves_the_row_in_flight() {
        let (store, mut tracked, id) = scene(false);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(4);
        apply_upload_verdict(
            &store,
            &Some(EventSink::test(tx)),
            &mut tracked,
            LINK,
            UploadVerdict::Accepted,
        );
        assert_eq!(
            status(&store, id),
            min_store::outbox::Status::InFlight,
            "the row left the schedule on a verdict for which no bytes were paid"
        );
        assert!(
            tracked.contains_key(&LINK),
            "the upload record was removed by a premature verdict — there is no longer anywhere \
                for an honest one to arrive"
        );
        assert!(
            rx.try_recv().is_err(),
            "the UI received StoredOnNode for an unaccepted upload"
        );
    }

    /// The green half: the same verdict after the proof must work. Without
    /// it, the gate "never accept `Accepted`" would pass the test above.
    #[tokio::test]
    async fn accepted_after_upload_proof_moves_the_row_and_clears_the_entry() {
        let (store, mut tracked, id) = scene(true);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(4);
        apply_upload_verdict(
            &store,
            &Some(EventSink::test(tx)),
            &mut tracked,
            LINK,
            UploadVerdict::Accepted,
        );
        assert_eq!(
            status(&store, id),
            min_store::outbox::Status::StoredOnNode,
            "an honest Accepted did not move the row — the path to mark_stored_on_node did not run"
        );
        assert!(
            !tracked.contains_key(&LINK),
            "the upload record was not removed"
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(NodeEvent::SendReceipt {
                status: SendStatus::StoredOnNode,
                ..
            })
        ));
    }

    /// TASK-515 (1): the node's `Accepted` that comes after the direct path
    /// already delivered the row moves nothing in the store, and must not
    /// tell the UI "stored on node" either: that receipt would step the
    /// bubble back from "delivered".
    #[tokio::test]
    async fn stored_on_node_does_not_regress_delivered() {
        let (store, mut tracked, id) = scene(true);
        store
            .outbox_mark_delivered(id, min_store::outbox::ProofKind::Lxmf)
            .unwrap();
        assert_eq!(
            status(&store, id),
            min_store::outbox::Status::DeliveredLxmf,
            "scene precondition: the direct path delivered the row first"
        );
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(4);
        apply_upload_verdict(
            &store,
            &Some(EventSink::test(tx)),
            &mut tracked,
            LINK,
            UploadVerdict::Accepted,
        );
        assert_eq!(
            status(&store, id),
            min_store::outbox::Status::DeliveredLxmf,
            "the verdict downgraded a delivered row"
        );
        assert!(
            !tracked.contains_key(&LINK),
            "the verdict ran past the bytes_delivered gate, so the record is consumed"
        );
        let receipt = rx.try_recv();
        assert!(
            !matches!(
                receipt,
                Ok(NodeEvent::SendReceipt {
                    status: SendStatus::StoredOnNode,
                    ..
                })
            ),
            "StoredOnNode was sent for a row the store kept as delivered"
        );
    }

    /// A refusal by the gate is not touched: it has no bytes by construction (the node
    /// rejects the envelope without receiving it), and it must bury the attempt
    /// at once. The third branch of the same call — without it the change would read as
    /// "the verdict is not applied at all without a proof".
    #[tokio::test]
    async fn rejected_is_applied_without_any_upload_proof() {
        let (store, mut tracked, _id) = scene(false);
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(4);
        apply_upload_verdict(
            &store,
            &Some(EventSink::test(tx)),
            &mut tracked,
            LINK,
            UploadVerdict::Rejected(UploadReject::InvalidStamp),
        );
        assert!(
            !tracked.contains_key(&LINK),
            "a refusal must remove the record"
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(NodeEvent::SendReceipt {
                status: SendStatus::Failed { .. },
                ..
            })
        ));
    }
}

/// `QUEUE-REBUILD-DROPS-FILES-BEYOND-THE-FIRST`: an attachment list longer than
/// one is rejected **on input**, and not silently truncated.
///
/// The hash divergence is already measured by a separate arm
/// (`crates/min-node/tests/queue_rebuild_wire_depends_on_all_files.rs`): the same
/// builder with the same `wire_ts` gives different `truncated_hash` values for "two
/// files" and "the first file". Here something else is checked — that such a message
/// no longer reaches the queue row.
///
/// Execution proof: both arms go through ONE path
/// (`handle_send_lxmf_secure_routed`) and differ only in the length of the list;
/// what distinguishes them is the **number of rows in the outbox** (0 versus 1) and the refusal
/// text. Zero
/// rows here reads as "refused", not as "not visible", because
/// the control arm on the same scene gives 1.
#[cfg(test)]
pub(in crate::node) mod queue_rebuild_refuses_multi_file {
    use super::*;
    use crate::clock::Clock;
    use crate::link::state::LinkRegistry;
    use crate::ratchet_session::RatchetRegistry;
    use min_identity::{Destination, PrivateIdentity};
    use min_path::PathTable;
    use min_store::Store;
    use min_transport::{Transport, TransportAddr, TransportEvent};

    struct SilentTransport;
    impl Transport for SilentTransport {
        async fn broadcast(&self, _b: Vec<u8>) -> usize {
            1
        }
        async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
            1
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    /// `handle_send_lxmf_secure_routed` takes `state: &mut NodeLoopState`
    /// whole — a minimum modeled on `node_helper_tests::sync_scene_state`:
    /// empty everywhere except `ratchet_registry` (needed for `my_dest`).
    pub(in crate::node) fn minimal_state(my_dest: [u8; ADDRESS_LEN]) -> NodeLoopState {
        NodeLoopState {
            arrival: None,
            paths: crate::node::PathState {
                path_table: PathTable::new(),
                pending_path: HashMap::new(),
                pending_path_answers: HashMap::new(),
                retry_rng: rand::SeedableRng::seed_from_u64(0),
            },
            group_registry: crate::group::session::GroupRegistry::new(),
            store: min_store::Store::open_in_memory().unwrap(),
            link_registry: LinkRegistry::new(),
            ratchet_registry: RatchetRegistry::new(my_dest),
            resources: crate::node::ResourceState {
                resource_links: HashMap::new(),
                resource_budget: crate::resource_budget::GlobalRxBudget::with_refill(
                    usize::MAX,
                    u64::MAX,
                ),
                tracked_uploads: HashMap::new(),
            },
            propagation: crate::node::PropagationState {
                sync_links: HashMap::new(),
                sync_debt: Default::default(),
                propagation_throttle: crate::propagation::PropagationThrottle::new(0, 1.0),
                node_path_requested: false,
                peer_channels: Default::default(),
                peer_table: Default::default(),
                peer_rounds: Default::default(),
                peer_origins: Default::default(),
                stamps: Default::default(),
            },
            pending_ratchet_links: HashMap::new(),
            pq_link_state: crate::pq_link::PqLinkState::new([0xC0; 32]),
            relay: RelayState::<TransportAddr>::new(),
            nearby: Default::default(),
            visible: Default::default(),
            announce: crate::node::AnnounceState {
                announce_limiter: AnnounceRateLimiter::new(
                    9_600,
                    2.0,
                    std::time::Duration::from_secs(60),
                ),
                announce_per_source_rl: IncomingPerSourceLimiter::new(),
                announce_verify_budget: crate::announce_rate::AnnounceVerifyBudget::new(
                    crate::announce_rate::ANNOUNCE_VERIFY_BUDGET_CAPACITY,
                    crate::announce_rate::PER_SOURCE_ANNOUNCE_WINDOW,
                ),
                held_announces: Default::default(),
                path_answer_rl: PathAnswerLimiter::new(),
                announce_app_data: Vec::new(),
                neighbour_announces: Default::default(),
                diag: Default::default(),
            },
            nonce_tracker: crate::nonce_cache::NonceTracker::new(),
            bundles: crate::node::BundleState {
                bundle_pulls: HashMap::new(),
                bundle_served: std::collections::HashSet::new(),
                bundle_relay: Default::default(),
                bundle_serve: Default::default(),
            },
            holds: crate::node::HoldState {
                awaiting_sender_bundle: crate::held_inbound::HeldInbound::default(),
                held_driven_at: tokio::time::Instant::now(),
                blocked_sends: HashMap::new(),
                blocked_since: HashMap::new(),
            },
            delivery: crate::node::DeliveryState {
                delivery_backlog: std::collections::HashSet::new(),
                delivery_retry: std::collections::HashMap::new(),
                pending_secure_establish: HashMap::new(),
                pending_secure_send: HashMap::new(),
                delivery_kick: false,
                ack_waits: Default::default(),
                ack_batch: Vec::new(),
                ack_flush_at: None,
                backoff_rng: rand::SeedableRng::seed_from_u64(0),
                wire_clock: Default::default(),
                owed: Default::default(),
                neighbour_redrive_at: None,
                owed_receipts_asked_at: None,
                relinked_from: Default::default(),
                node_letters: Default::default(),
            },
            device: crate::node::DeviceState {
                background_delivery: false,
                background_resend: false,
                power_state: crate::power::PowerState::new(
                    crate::power::Platform::NoBattery,
                    std::time::Instant::now(),
                ),
                profile_status: String::new(),
                file_limits: Default::default(),
            },
            link_pq: Default::default(),
            client_legs: Default::default(),
            file_pulls: Default::default(),
            file_uploads: Default::default(),
            pn_uploads: Default::default(),
            channels: Default::default(),
            pairs: Default::default(),
            profile_push: Default::default(),
            photos: Default::default(),
            rendezvous: crate::rendezvous::Rendezvous::new(
                [0; ADDRESS_LEN],
                crate::clock::Clock::real(),
            ),
        }
    }

    /// Send a message with `files` and return `(rows in the outbox, the last
    /// send status)`.
    async fn send_with_files(files: Vec<(String, Vec<u8>)>) -> (usize, Option<SendStatus>) {
        let me = PrivateIdentity::generate();
        let my_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let bob = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(8);
        let store = Store::open_in_memory().unwrap();
        let mut state = minimal_state(my_dest);
        let (store, _registry) = handle_send_lxmf_secure_routed(
            Clock::real(),
            SendRequest {
                send_id: "s-files".to_string(),
                recipient_hash: bob_dest,
                title: Vec::new(),
                content: b"body".to_vec(),
                ttl_secs: None,
                reply_to: None,
                reply_quote: None,
                attach: super::pending::OutAttach::Inline { image: None, files },
            },
            &me,
            store,
            RatchetRegistry::new(my_dest),
            &SilentTransport,
            &Some(EventSink::test(tx)),
            DeliveryPolicy::from_config(&crate::config::OutboxConfig::default()),
            &mut state,
        )
        .await;
        let mut last = None;
        while let Ok(ev) = rx.try_recv() {
            if let NodeEvent::SendReceipt { status, .. } = ev {
                last = Some(status);
            }
        }
        (store.outbox_list(10).unwrap().len(), last)
    }

    fn f(name: &str) -> (String, Vec<u8>) {
        (name.to_string(), b"payload".to_vec())
    }

    #[tokio::test]
    async fn two_files_are_refused_before_the_queue_row_exists() {
        let (rows, status) = send_with_files(vec![f("a.txt"), f("b.txt")]).await;
        assert_eq!(
            rows, 0,
            "the queue row was stored with a silently truncated attachment list"
        );
        match status {
            Some(SendStatus::Failed { reason }) => assert_eq!(
                reason,
                SendFailReason::OneFilePerMessage,
                "the refusal came for another reason — the user will not learn what to fix"
            ),
            other => panic!("expected an honest refusal, got {other:?}"),
        }
    }

    /// Control on the same scene: one file passes. Without it, the gate "always refuse
    /// when there is an attachment" would pass the test above, and zero rows would read
    /// as a refusal, not as a broken attachment shoulder.
    #[tokio::test]
    async fn one_file_still_reaches_the_queue() {
        let (rows, status) = send_with_files(vec![f("a.txt")]).await;
        assert_eq!(rows, 1, "a single attachment must reach the queue");
        assert!(
            !matches!(status, Some(SendStatus::Failed { .. })),
            "single attachment rejected: {status:?}"
        );
    }
}

/// `RATCHET-RX-SNAPSHOTS-PATH-TABLE-PRE-AUTH`: the snapshot under `spawn_blocking`
/// stopped depending on the size of the path table.
///
/// The distinguisher is structural, not by the clock: the **power of the snapshot** against an
/// independent count of records in the table. The measurement on this scene — 64 records in the
/// table, snapshot 1; before the fix the snapshot would be 64 (all of `path_table.destinations()`),
/// and this very number the test prints in the refusal message. Clocks are not suitable here at
/// all:
/// the machine is under six parallel agents.
#[cfg(test)]
mod ratchet_rx_snapshot_is_pointwise {
    use super::*;
    use min_identity::PrivateIdentity;
    use min_path::PathTable;

    /// A table of `n` addressees; returns it and the address of the last one.
    fn table_of(n: usize) -> (PathTable, [u8; ADDRESS_LEN], [u8; 32]) {
        let mut pt = PathTable::new();
        let mut last = ([0u8; ADDRESS_LEN], [0u8; 32]);
        for _ in 0..n {
            let id = PrivateIdentity::generate();
            let peer = id.public();
            let dest = peer.hash();
            pt.record(
                &min_packet::AnnouncePacket {
                    destination_hash: dest,
                    public_key: [0u8; 64],
                    name_hash: [0u8; 10],
                    random_hash: [0u8; 10],
                    signature: [0u8; 64],
                    app_data: Vec::new(),
                    hops: 0,
                    relayed: false,
                    is_path_response: false,
                },
                peer.clone(),
            );
            last = (dest, peer.sign_pub_bytes());
        }
        (pt, last.0, last.1)
    }

    #[test]
    fn snapshot_holds_one_entry_no_matter_how_big_the_table_is() {
        let (pt, dest, sign_pub) = table_of(64);
        // Execution proof: the scene is really filled, otherwise "1 of 1"
        // would distinguish nothing from "1 of 1".
        assert_eq!(
            pt.len(),
            64,
            "the scene did not fill — nothing to compare with"
        );

        let snap = ratchet_peer_pub_snapshot(&pt, &LinkRegistry::new(), Some(dest));
        assert_eq!(
            snap.len(),
            1,
            "the snapshot grew with the table: {} entries with {} in the table",
            snap.len(),
            pt.len()
        );
        assert_eq!(
            snap.get(&dest).copied(),
            Some(sign_pub),
            "the snapshot has the wrong key — identity-binding will read this as MITM"
        );
    }

    /// Control: without a known addressee the snapshot is empty, not "the whole table".
    /// The only branch where `peer_pub_lookup` is not asked at all
    /// (`BUNDLE_REQUEST` only establishes the `link_id → dest` link).
    #[test]
    fn unknown_link_gives_an_empty_snapshot() {
        let (pt, _dest, _pub) = table_of(8);
        assert_eq!(pt.len(), 8);
        assert!(ratchet_peer_pub_snapshot(&pt, &LinkRegistry::new(), None).is_empty());
    }

    /// Control of the reverse side: the addressee is named, but there is no path to it — the
    /// snapshot
    /// is empty. Without this arm "1 of 64" would also pass for a snapshot that takes the
    /// record past the table.
    #[test]
    fn dest_without_a_path_gives_an_empty_snapshot() {
        let (pt, _dest, _pub) = table_of(4);
        let stranger = PrivateIdentity::generate().public().hash();
        assert!(ratchet_peer_pub_snapshot(&pt, &LinkRegistry::new(), Some(stranger)).is_empty());
    }
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET` part 2: an oversized group
/// meta travels as a Resource where a Link to the addressee is already up — and this is
/// measured by a number, not inferred from the presence of code.
///
/// The distinguisher of the arm is the same on both sides of the fork: **to whom
/// each generated frame is addressed**. Splitting of part 1 generates SINGLE frames to the address
/// of the recipient; the Resource — LINK frames to the `link_id`. Therefore the two arms of this
/// module differ by exactly one argument (`push`), and their expectation is
/// mirrored: with the context — zero SINGLE frames, without it — several of them.
/// The pair is mandatory: a single green arm "there are LINK frames" would be correct
/// also for a scene where the splitting had silently gone off as well.
///
/// The measurement of 2026-09-02 on the same payload (`mls_commit`, signed wire
/// **3148 B**): the Resource — **9 frames, max 475 B**; splitting — **16
/// frames, max 473 B**. 475 is exactly `ORIGINATOR_WIRE_MAX`, that is,
/// the Resource path sits on the ceiling without a margin, and it has no reserve for future growth
/// of the LINK header.
#[cfg(test)]
mod group_meta_resource_push {
    use super::*;
    use min_identity::{Destination, PrivateIdentity};
    use min_packet::{DataPacket, DataTarget};
    use std::sync::{Arc, Mutex};

    /// A transport tap: the frame goes nowhere, but stays in the list. It does not cut the
    /// length — the arm measures the SIZE, not the loss.
    struct TapTransport {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    impl Transport for TapTransport {
        async fn broadcast(&self, b: Vec<u8>) -> usize {
            self.sent.lock().expect("mutex").push(b);
            1
        }
        async fn broadcast_except(&self, _e: TransportAddr, b: Vec<u8>) -> usize {
            self.sent.lock().expect("mutex").push(b);
            1
        }
        async fn send_to(&self, _a: TransportAddr, b: Vec<u8>) -> std::io::Result<()> {
            self.sent.lock().expect("mutex").push(b);
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    fn ident(name: &str) -> (PrivateIdentity, [u8; ADDRESS_LEN], [u8; 32]) {
        let pid = PrivateIdentity::generate();
        let dest = Destination::single_input(&pid.public(), name, &["delivery"])
            .expect("dest")
            .hash;
        let pub32 = pid.public().sign_pub_bytes();
        (pid, dest, pub32)
    }

    /// A full MLS handshake up to the `Established` state on the SENDER's side:
    /// exactly this is what `RatchetRegistry::established_link_id` reads, that is,
    /// exactly this is "the Link to the addressee is up" in the node's terms. The scene
    /// is assembled by a real handshake, not by inserting a record into the registry:
    /// a forged record would say "yes" even at a time when the node
    /// cannot have one.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn established_sender(
        alice_pid: &PrivateIdentity,
        alice_dest: [u8; ADDRESS_LEN],
        alice_pub: [u8; 32],
        bob_pid: &PrivateIdentity,
        bob_dest: [u8; ADDRESS_LEN],
        bob_pub: [u8; 32],
        link_id: [u8; 16],
        link_key: [u8; 64],
    ) -> RatchetRegistry {
        let mut alice = RatchetRegistry::new(alice_dest);
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut store_a = min_store::Store::open_in_memory().expect("store-a");
        let mut store_b = min_store::Store::open_in_memory().expect("store-b");

        alice.start_initiator(bob_dest, alice_pid).expect("start");
        let acts = alice
            .on_link_established_as_initiator(bob_dest, link_id)
            .expect("on_link_established");
        let RatchetAction::SendOnLink {
            wrapper_flags,
            plain: bundle_req,
            ..
        } = &acts[0]
        else {
            panic!("expected SendOnLink(BUNDLE_REQUEST)")
        };
        let wire = wrap_for_ratchet(
            bundle_req,
            &link_id,
            min_crypto::LINK_DIR_INITIATOR,
            *wrapper_flags,
            &link_key,
        );
        let alice_lookup = |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> {
            (*dh == alice_dest).then_some(alice_pub)
        };
        let bob_acts = bob
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(alice_dest),
                bob_pid,
                alice_lookup,
                &mut store_b,
            )
            .expect("bob BUNDLE_REQUEST");
        let RatchetAction::SendOnLink {
            wrapper_flags: rf,
            plain: response_kp,
            ..
        } = &bob_acts[0]
        else {
            panic!("expected SendOnLink(RESPONSE_AND_KP)")
        };
        let wire_response = wrap_for_ratchet(
            response_kp,
            &link_id,
            min_crypto::LINK_DIR_RESPONDER,
            *rf,
            &link_key,
        );
        let bob_lookup =
            |dh: &[u8; ADDRESS_LEN]| -> Option<[u8; 32]> { (*dh == bob_dest).then_some(bob_pub) };
        let alice_acts = alice
            .on_link_message(
                link_id,
                link_key,
                min_crypto::LINK_DIR_RESPONDER,
                &wire_response,
                Some(bob_dest),
                alice_pid,
                bob_lookup,
                &mut store_a,
            )
            .expect("alice RESPONSE_AND_KP");
        assert!(
            alice_acts
                .iter()
                .any(|a| matches!(a, RatchetAction::Established { .. })),
            "scene precondition not met: the handshake did not reach Established"
        );
        assert_eq!(
            alice.established_link_id(&bob_dest),
            Some(link_id),
            "scene precondition: the node must see a Link to the recipient"
        );
        alice
    }

    /// A live session of the Link under the same key, upgraded to `peer`: from it the
    /// Resource path takes the key, the role and the RTT. Meta travels as a Resource only over
    /// an upgraded Link (TASK-229).
    fn upgraded_link_session(
        link_id: [u8; 16],
        link_key: [u8; 64],
        peer: &PrivateIdentity,
        address: [u8; ADDRESS_LEN],
    ) -> LinkRegistry {
        let pq = crate::link::state::LinkPq {
            security: crate::link::state::LinkSecurity::Upgraded(Box::new(
                min_ratchet::link_upgrade::VerifiedPeer {
                    address,
                    identity: peer.public(),
                },
            )),
            ..Default::default()
        };
        link_session_with(link_id, link_key, pq)
    }

    pub(super) fn link_session_with(
        link_id: [u8; 16],
        link_key: [u8; 64],
        pq: crate::link::state::LinkPq,
    ) -> LinkRegistry {
        let mut reg = LinkRegistry::new();
        let now = std::time::Instant::now();
        let evicted = reg.insert(crate::link::state::LinkSession {
            established_hops: None,
            link_id,
            derived_key: Zeroizing::new(link_key),
            role: crate::link::state::LinkRole::Initiator,
            target_kind: crate::link::state::LinkTargetKind::Delivery,
            state: crate::link::state::LinkState::Active,
            activated_at: now,
            last_inbound: now,
            last_keepalive_sent: None,
            awaiting_reply_since: None,
            verified_identity: None,
            rtt: Some(0.05),
            responder_lp_wire: None,
            source: None,
            pq,
            mtu: min_packet::RNS_MTU,
        });
        assert!(evicted.is_none(), "the first session evicts no one");
        reg
    }

    /// Group meta is certainly over the budget of one frame: `mls_commit` at
    /// 3000 B. The number was chosen not "larger" but for the gate: it is below
    /// `MAX_COMMIT_BYTES` (otherwise the field would be cut silently) and above
    /// `ORIGINATOR_WIRE_MAX`, so the overrun branch MUST execute.
    fn oversize_group_meta(me: &PrivateIdentity, dest: [u8; ADDRESS_LEN]) -> Vec<u8> {
        // The filling is NOT compressible, and this is not decoration: `min-resource` compresses
        // the payload
        // before splitting, and a repeating byte would collapse 3000 B into one
        // part — the arm would report "the Resource fit the budget" without ever
        // passing through the multi-part branch. The measurement before the fix: `frames=2`,
        // `max=285`. The generator is deterministic: the scene must be the same
        // from run to run.
        let commit = incompressible(3000);
        assert!((commit.len() as u64) < min_lxmf::MAX_COMMIT_BYTES);
        let wire = min_lxmf::build_mls_commit(me, dest, 1.0, &commit).expect("fits the cap");
        let parsed = min_lxmf::parse(&wire).expect("the assembled meta must parse");
        assert!(
            is_segmentable_group_meta(&parsed),
            "scene precondition: without this gate neither of the two branches runs"
        );
        wire
    }

    fn incompressible(len: u32) -> Vec<u8> {
        (0..len)
            .map(|i| {
                let mut x = i.wrapping_mul(2_654_435_761);
                x ^= x >> 13;
                x = x.wrapping_mul(1_274_126_177);
                (x >> 24) as u8
            })
            .collect()
    }

    /// TASK-170 §5 step 5: a catch-up carries group plaintext, so it rides a
    /// Resource only on an upgraded Link; on a classical one it is cut.
    #[tokio::test]
    async fn a_catchup_rides_a_resource_only_on_an_upgraded_link() {
        for upgraded in [false, true] {
            let (alice_pid, alice_dest, alice_pub) = ident("lxmf");
            let (bob_pid, bob_dest, bob_pub) = ident("lxmf");
            let link_id = [0x3Cu8; 16];
            let link_key = [0x7Eu8; 64];
            let ratchet = established_sender(
                &alice_pid, alice_dest, alice_pub, &bob_pid, bob_dest, bob_pub, link_id, link_key,
            );
            let mut pq = crate::link::state::LinkPq::default();
            if upgraded {
                pq.security = crate::link::state::LinkSecurity::Upgraded(Box::new(
                    min_ratchet::link_upgrade::VerifiedPeer {
                        address: bob_dest,
                        identity: bob_pid.public(),
                    },
                ));
            }
            let links = link_session_with(link_id, link_key, pq);
            let mut resource_links = HashMap::new();
            let catchup = min_lxmf::GroupCatchup {
                group_id: vec![0xE1; 32],
                messages: vec![min_lxmf::CatchupMessage {
                    msg_ts_ms: 1,
                    body: incompressible(3000),
                }],
            };
            let wire =
                min_lxmf::build_group_catchup(&alice_pid, bob_dest, 1.0, &catchup).expect("build");
            assert!(
                wire.len() > min_packet::mtu::ORIGINATOR_WIRE_MAX,
                "scene: oversize"
            );
            let sent = Arc::new(Mutex::new(Vec::new()));
            let transport = TapTransport {
                sent: Arc::clone(&sent),
            };
            let mut store = min_store::Store::open_in_memory().expect("store");
            let mut pairs = crate::pair::store::NodePairs::default();
            hold_confirmed_pair(&mut pairs.registry, &alice_dest, &bob_dest, 0);
            let outcome = send_opportunistic(
                &transport,
                &alice_pid,
                bob_dest,
                &bob_pid.public(),
                &wire,
                &mut HashMap::new(),
                &None,
                &mut store,
                0,
                &mut MetaResourcePush::new(
                    &ratchet,
                    &links,
                    &mut resource_links,
                    &mut pairs,
                    &mut crate::rendezvous::Rendezvous::none(),
                ),
            )
            .await;
            assert_eq!(outcome, OpportunisticSend::Sent);
            let frames = std::mem::take(&mut *sent.lock().expect("mutex"));
            let on_link = frames
                .iter()
                .filter(|f| matches!(target_of(f), DataTarget::Link(_)))
                .count();
            let singles = frames.len() - on_link;
            if upgraded {
                assert_eq!((on_link, singles), (1, 0), "the Resource's advert");
            } else {
                assert_eq!(on_link, 0, "no Resource on a classical Link");
                assert!(singles > 1, "cut: {singles}");
            }
        }
    }

    /// TASK-229: the rest of group meta (here a Commit) follows the
    /// catch-up's rule: a Resource only on an upgraded Link, cut under the
    /// pair on a classical one. A classical Link key over a Commit or a
    /// Welcome left them under X25519 alone: MLS in Min is classical too.
    #[tokio::test]
    async fn group_meta_rides_a_resource_only_on_an_upgraded_link() {
        for upgraded in [false, true] {
            let (alice_pid, alice_dest, alice_pub) = ident("lxmf");
            let (bob_pid, bob_dest, bob_pub) = ident("lxmf");
            let link_id = [0x3Du8; 16];
            let link_key = [0x7Fu8; 64];
            let ratchet = established_sender(
                &alice_pid, alice_dest, alice_pub, &bob_pid, bob_dest, bob_pub, link_id, link_key,
            );
            let mut pq = crate::link::state::LinkPq::default();
            if upgraded {
                pq.security = crate::link::state::LinkSecurity::Upgraded(Box::new(
                    min_ratchet::link_upgrade::VerifiedPeer {
                        address: bob_dest,
                        identity: bob_pid.public(),
                    },
                ));
            }
            let links = link_session_with(link_id, link_key, pq);
            let mut resource_links = HashMap::new();
            let wire = oversize_group_meta(&alice_pid, bob_dest);
            let sent = Arc::new(Mutex::new(Vec::new()));
            let transport = TapTransport {
                sent: Arc::clone(&sent),
            };
            let mut store = min_store::Store::open_in_memory().expect("store");
            let mut pairs = crate::pair::store::NodePairs::default();
            hold_confirmed_pair(&mut pairs.registry, &alice_dest, &bob_dest, 0);
            let outcome = send_opportunistic(
                &transport,
                &alice_pid,
                bob_dest,
                &bob_pid.public(),
                &wire,
                &mut HashMap::new(),
                &None,
                &mut store,
                0,
                &mut MetaResourcePush::new(
                    &ratchet,
                    &links,
                    &mut resource_links,
                    &mut pairs,
                    &mut crate::rendezvous::Rendezvous::none(),
                ),
            )
            .await;
            assert_eq!(outcome, OpportunisticSend::Sent);
            let frames = std::mem::take(&mut *sent.lock().expect("mutex"));
            let on_link = frames
                .iter()
                .filter(|f| matches!(target_of(f), DataTarget::Link(_)))
                .count();
            let singles = frames.len() - on_link;
            if upgraded {
                assert_eq!((on_link, singles), (1, 0), "the Resource's advert");
            } else {
                assert_eq!(on_link, 0, "no Resource on a classical Link");
                assert!(singles > 1, "cut: {singles}");
            }
        }
    }

    /// TASK-170 §5: a catch-up (up to 64 KiB) is cut like other group meta.
    #[test]
    fn a_catchup_is_segmentable_group_meta() {
        let catchup = min_lxmf::GroupCatchup {
            group_id: vec![0xE1; 32],
            messages: vec![min_lxmf::CatchupMessage {
                msg_ts_ms: 1,
                body: b"late".to_vec(),
            }],
        };
        let me = PrivateIdentity::generate();
        let wire =
            min_lxmf::build_group_catchup(&me, [0xD0; ADDRESS_LEN], 1.0, &catchup).expect("build");
        assert!(is_segmentable_group_meta(
            &min_lxmf::parse(&wire).expect("parse")
        ));
    }

    /// Parse the frame and say to whom it is addressed. `None` — this is not Data
    /// (it does not occur in these scenes, but a silent "not Single" would be
    /// a lie in favour of the cure).
    fn target_of(frame: &[u8]) -> DataTarget {
        DataPacket::from_bytes(frame)
            .expect("every frame of these scenes is Data")
            .target
    }

    /// The arm with the context: the Link is up ⇒ the meta travels as a Resource, not a single
    /// SINGLE frame is generated, and EVERY frame of both sides of the transfer fits
    /// into the originator's budget.
    ///
    /// The execution proof here is double, and both halves are mandatory:
    /// the receiver ASSEMBLED exactly the byte wire that was sent (so the path
    /// was traversed in full, and did not break off at the announcement), and the number of
    /// measured frames is more than one (so not only the ADV was measured).
    #[tokio::test]
    async fn oversize_meta_goes_by_resource_when_a_link_is_up() {
        let (alice_pid, alice_dest, alice_pub) = ident("lxmf");
        let (bob_pid, bob_dest, bob_pub) = ident("lxmf");
        let link_id = [0x3Cu8; 16];
        let link_key = [0x7Eu8; 64];

        let ratchet = established_sender(
            &alice_pid, alice_dest, alice_pub, &bob_pid, bob_dest, bob_pub, link_id, link_key,
        );
        let links = upgraded_link_session(link_id, link_key, &bob_pid, bob_dest);
        let mut resource_links: HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext> =
            HashMap::new();

        let bob_public = bob_pid.public();
        assert!(
            bob_public.is_pq_bound(),
            "scene precondition: an unbound recipient would go into the held queue"
        );
        let wire = oversize_group_meta(&alice_pid, bob_dest);
        assert!(
            wire.len() > min_packet::mtu::ORIGINATOR_WIRE_MAX,
            "scene precondition: the meta must be over budget"
        );

        let sent = Arc::new(Mutex::new(Vec::new()));
        let transport = TapTransport {
            sent: Arc::clone(&sent),
        };
        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut pairs = crate::pair::store::NodePairs::default();
        hold_confirmed_pair(&mut pairs.registry, &alice_dest, &bob_dest, 0);
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();

        let outcome = send_opportunistic(
            &transport,
            &alice_pid,
            bob_dest,
            &bob_public,
            &wire,
            &mut blocked,
            &None,
            &mut store,
            0,
            &mut MetaResourcePush::new(
                &ratchet,
                &links,
                &mut resource_links,
                &mut pairs,
                &mut crate::rendezvous::Rendezvous::none(),
            ),
        )
        .await;
        assert_eq!(outcome, OpportunisticSend::Sent);

        // We drive the transfer to the end the same way `node_loop` does:
        // the receiver's replies are wrapped in `new_for_link`, the frames are
        // counted along the way. Without this the arm would measure one ADV and declare
        // the budget respected, knowing nothing about the parts.
        let mut rx = ResourceLinkContext::new(
            link_key,
            link_id,
            crate::events::LinkRole::Responder,
            min_packet::RNS_MTU,
        );
        let mut frames: Vec<Vec<u8>> = Vec::new();
        let mut assembled: Option<Vec<u8>> = None;
        let mut pending: Vec<Vec<u8>> = std::mem::take(&mut *sent.lock().expect("mutex"));
        for _round in 0..64 {
            if pending.is_empty() {
                break;
            }
            let mut next: Vec<Vec<u8>> = Vec::new();
            for frame in pending.drain(..) {
                frames.push(frame.clone());
                let pkt = DataPacket::from_bytes(&frame).expect("Data");
                let out = rx.on_link_packet(pkt.context, &pkt.encrypted_token, 1.0);
                if let Some(done) = out.completed_lxmf {
                    assembled = Some(done);
                }
                for (ctx, payload) in out.sends {
                    let back = DataPacket::new_for_link(link_id, payload, ctx);
                    let tx_ctx = resource_links.get_mut(&link_id).expect("sender context");
                    let fwd = tx_ctx.on_link_packet(back.context, &back.encrypted_token, 1.0);
                    for (c, p) in fwd.sends {
                        next.push(DataPacket::new_for_link(link_id, p, c).to_bytes());
                    }
                }
            }
            pending = next;
        }

        assert_eq!(
            assembled.as_deref(),
            Some(&wire[..]),
            "execution proof: the receiver must assemble exactly the sent wire"
        );
        // The threshold is not "more than one": a single-frame transfer would have no
        // part budget measured at all. The measurement of this scene — 9 frames at wire 3148 B.
        assert!(
            frames.len() >= 4,
            "execution proof: there were almost no parts (frames {}) — the payload              compressed, and the multi-part branch was not exercised",
            frames.len()
        );
        let singles = frames
            .iter()
            .filter(|f| matches!(target_of(f), DataTarget::Single(_)))
            .count();
        assert_eq!(
            singles, 0,
            "slicing ran IN ADDITION to the Resource — the meta went out twice"
        );
        let over = frames
            .iter()
            .filter(|f| f.len() > min_packet::mtu::ORIGINATOR_WIRE_MAX)
            .count();
        assert_eq!(
            over,
            0,
            "frames over budget {}: {} of {} (maximum {} B)",
            min_packet::mtu::ORIGINATOR_WIRE_MAX,
            over,
            frames.len(),
            frames.iter().map(|f| f.len()).max().unwrap_or(0),
        );
    }

    /// `GROUP-SIZE-CEILING-IS-SILENT`: meta that ONLY the carrier's parse sees. A Welcome between
    /// two
    /// ceilings (above `MAX_WELCOME_BYTES`, below `MAX_WELCOME_CARRIED_BYTES`) — exactly the class
    /// `MAX_WELCOME_CARRIED_BYTES`) — exactly the class for whose sake step 2
    /// was done.
    ///
    /// The arm guards the send half: the splitting gate parses its OWN wire,
    /// and if it parsed it with the single-packet ceilings — `is_segmentable_group_meta`
    /// would return `false`, the splitting would not take place, and the oversize would go
    /// as one frame. The distinguisher is not "sent", but the NUMBER of frames over the budget.
    fn carried_group_meta(me: &PrivateIdentity, dest: [u8; ADDRESS_LEN]) -> Vec<u8> {
        // An incompressible filling for the same reason as in `oversize_group_meta`.
        let welcome: Vec<u8> = (0..12_000u32)
            .map(|i| {
                let mut x = i.wrapping_mul(2_654_435_761);
                x ^= x >> 13;
                x = x.wrapping_mul(1_274_126_177);
                (x >> 24) as u8
            })
            .collect();
        assert!(
            (welcome.len() as u64) > min_lxmf::MAX_WELCOME_BYTES
                && (welcome.len() as u64) <= min_lxmf::MAX_WELCOME_CARRIED_BYTES,
            "scene precondition: the Welcome must lie BETWEEN the two caps"
        );
        let wire = min_lxmf::build_mls_welcome(me, dest, 1.0, &welcome).expect("under carried cap");
        // A precondition by which the arm tells the two parses apart: the strict one does not see
        // group meta here at all, the carrier parse sees it.
        assert!(
            !is_segmentable_group_meta(&min_lxmf::parse(&wire).expect("parse")),
            "scene precondition: the single-packet ceiling must cut the field"
        );
        assert!(
            is_segmentable_group_meta(&min_lxmf::parse_carried(&wire).expect("parse_carried")),
            "scene precondition: the carrier parse must see the field"
        );
        wire
    }

    #[tokio::test]
    async fn a_welcome_between_the_two_caps_still_goes_segmented() {
        let (alice_pid, alice_dest, _alice_pub) = ident("lxmf");
        let (bob_pid, bob_dest, _bob_pub) = ident("lxmf");
        let bob_public = bob_pid.public();
        let wire = carried_group_meta(&alice_pid, bob_dest);

        let sent = Arc::new(Mutex::new(Vec::new()));
        let transport = TapTransport {
            sent: Arc::clone(&sent),
        };
        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        let mut pairs = crate::pair::store::NodePairs::default();
        hold_confirmed_pair(&mut pairs.registry, &alice_dest, &bob_dest, 0);

        let outcome = send_opportunistic(
            &transport,
            &alice_pid,
            bob_dest,
            &bob_public,
            &wire,
            &mut blocked,
            &None,
            &mut store,
            0,
            &mut MetaResourcePush::new(
                &Default::default(),
                &Default::default(),
                &mut HashMap::new(),
                &mut pairs,
                &mut crate::rendezvous::Rendezvous::none(),
            ),
        )
        .await;
        assert_eq!(outcome, OpportunisticSend::Sent);

        let frames = sent.lock().expect("mutex").clone();
        // Execution proof: splitting a 12 KB wire by a chunk of
        // `GROUP_META_FRAG_CHUNK_BYTES` must give dozens of frames, not
        // one. One frame is exactly the outcome that the strict parse gives.
        assert!(
            frames.len() > 40,
            "slicing did not run: frames {} at wire {} B",
            frames.len(),
            wire.len(),
        );
        let over = frames
            .iter()
            .filter(|f| f.len() > min_packet::mtu::ORIGINATOR_WIRE_MAX)
            .count();
        assert_eq!(
            over,
            0,
            "frames over budget {}: {over} of {}",
            min_packet::mtu::ORIGINATOR_WIRE_MAX,
            frames.len(),
        );
    }

    /// The counterfactual arm: the same call with the Resource context SWITCHED OFF
    /// (`push = None`). The floor of part 1 must remain in place — the meta goes
    /// by splitting into SINGLE frames, and none of them is over the budget.
    ///
    /// Without this arm the green neighbour would mean only "something went out": it would not
    /// tell the cure apart from swapping one path for another.
    #[tokio::test]
    async fn without_a_link_the_same_meta_still_goes_segmented() {
        let (alice_pid, alice_dest, _alice_pub) = ident("lxmf");
        let (bob_pid, bob_dest, _bob_pub) = ident("lxmf");
        let bob_public = bob_pid.public();
        let wire = oversize_group_meta(&alice_pid, bob_dest);

        let sent = Arc::new(Mutex::new(Vec::new()));
        let transport = TapTransport {
            sent: Arc::clone(&sent),
        };
        let mut store = min_store::Store::open_in_memory().expect("store");
        let mut blocked: HashMap<[u8; ADDRESS_LEN], Vec<Vec<u8>>> = HashMap::new();
        let mut pairs = crate::pair::store::NodePairs::default();
        hold_confirmed_pair(&mut pairs.registry, &alice_dest, &bob_dest, 0);

        let outcome = send_opportunistic(
            &transport,
            &alice_pid,
            bob_dest,
            &bob_public,
            &wire,
            &mut blocked,
            &None,
            &mut store,
            0,
            &mut MetaResourcePush::new(
                &Default::default(),
                &Default::default(),
                &mut HashMap::new(),
                &mut pairs,
                &mut crate::rendezvous::Rendezvous::none(),
            ),
        )
        .await;
        assert_eq!(outcome, OpportunisticSend::Sent);

        let frames = sent.lock().expect("mutex").clone();
        // The measurement of this scene — 16 frames at wire 3148 B and a chunk
        // `GROUP_META_FRAG_CHUNK_BYTES`.
        assert!(
            frames.len() >= 4,
            "execution proof: slicing must produce several frames, produced {}",
            frames.len()
        );
        let links = frames
            .iter()
            .filter(|f| matches!(target_of(f), DataTarget::Link(_)))
            .count();
        assert_eq!(
            links, 0,
            "there is no Link — LINK-addressed frames cannot exist"
        );
        let over = frames
            .iter()
            .filter(|f| f.len() > min_packet::mtu::ORIGINATOR_WIRE_MAX)
            .count();
        assert_eq!(over, 0, "slicing must stay under the originator's budget");
    }

    /// TASK-170 §7.1 through `send_opportunistic`: the seal of a send with
    /// the node's context goes through the funnel.
    mod pair_seal {
        use super::*;
        use crate::pair::intake::split_opened;
        use min_crypto::pair_envelope::{pair_ack, pair_id, PAIR_SEED_LEN};
        use min_ratchet::pair_registry::OutboundPair;
        use min_ratchet::prekey_rotation::{LegacyEpochZero, OfflinePrekeyStore};
        use min_store::known_dest::{KnownDest, PeerPrekey};

        const LINK_ID: [u8; 16] = [0x3C; 16];
        const LINK_KEY: [u8; 64] = [0x7E; 64];

        struct Scene {
            alice: PrivateIdentity,
            bob: PrivateIdentity,
            bob_dest: [u8; ADDRESS_LEN],
            bob_prekeys: OfflinePrekeyStore,
            ratchet: RatchetRegistry,
            links: LinkRegistry,
            resource_links: HashMap<[u8; min_packet::LINK_ID_LEN], ResourceLinkContext>,
            pairs: crate::pair::store::NodePairs,
            store: min_store::Store,
            sent: Arc<Mutex<Vec<Vec<u8>>>>,
            now: u64,
        }

        impl Scene {
            /// `link`: A holds an established Link to B. `prekey`: A's
            /// store holds B's current prekey.
            fn new(link: bool, prekey: bool) -> Self {
                let (alice, alice_dest, alice_pub) = ident("lxmf");
                let (bob, bob_dest, bob_pub) = ident("lxmf");
                let now = Clock::real().unix_secs();
                let ratchet = if link {
                    established_sender(
                        &alice, alice_dest, alice_pub, &bob, bob_dest, bob_pub, LINK_ID, LINK_KEY,
                    )
                } else {
                    RatchetRegistry::new(alice_dest)
                };
                let bob_prekeys = OfflinePrekeyStore::new(now);
                let store = min_store::Store::open_in_memory().expect("store");
                let slot = bob_prekeys.current();
                store
                    .known_dest_upsert(&KnownDest {
                        dest_hash: bob_dest,
                        identity_pub: bob.public().hybrid_bytes().expect("hybrid"),
                        next_hop: None,
                        hops: 1,
                        last_seen_ms: 0,
                        prekey: prekey.then(|| PeerPrekey {
                            x25519_pub: slot.x25519_pub,
                            mlkem_ek: slot.mlkem_ek.to_vec(),
                            valid_until: slot.valid_until,
                        }),
                    })
                    .expect("upsert");
                Self {
                    alice,
                    bob,
                    bob_dest,
                    bob_prekeys,
                    ratchet,
                    links: link_session_with(LINK_ID, LINK_KEY, Default::default()),
                    resource_links: HashMap::new(),
                    pairs: Default::default(),
                    store,
                    sent: Arc::new(Mutex::new(Vec::new())),
                    now,
                }
            }

            fn message(&self) -> Vec<u8> {
                min_lxmf::build(&self.alice, self.bob_dest, self.now as f64, b"hi")
            }

            async fn send(&mut self, wire: &[u8]) -> Vec<Vec<u8>> {
                let (outcome, frames) = self.send_outcome(wire).await;
                assert_eq!(outcome, OpportunisticSend::Sent);
                frames
            }

            async fn send_outcome(&mut self, wire: &[u8]) -> (OpportunisticSend, Vec<Vec<u8>>) {
                let transport = TapTransport {
                    sent: Arc::clone(&self.sent),
                };
                let mut blocked = HashMap::new();
                let outcome = send_opportunistic(
                    &transport,
                    &self.alice,
                    self.bob_dest,
                    &self.bob.public(),
                    wire,
                    &mut blocked,
                    &None,
                    &mut self.store,
                    (self.now * 1000) as i64,
                    &mut MetaResourcePush::new(
                        &self.ratchet,
                        &self.links,
                        &mut self.resource_links,
                        &mut self.pairs,
                        &mut crate::rendezvous::Rendezvous::none(),
                    ),
                )
                .await;
                (
                    outcome,
                    std::mem::take(&mut *self.sent.lock().expect("mutex")),
                )
            }

            /// Run a Resource to its end at B; the bytes B assembled.
            fn assemble_at_b(&mut self, mut pending: Vec<Vec<u8>>) -> Option<Vec<u8>> {
                let mut rx = ResourceLinkContext::new(
                    LINK_KEY,
                    LINK_ID,
                    crate::events::LinkRole::Responder,
                    min_packet::RNS_MTU,
                );
                for _round in 0..64 {
                    let mut next = Vec::new();
                    for frame in pending.drain(..) {
                        let pkt = DataPacket::from_bytes(&frame).expect("Data");
                        assert!(
                            matches!(pkt.target, DataTarget::Link(_)),
                            "only Link frames"
                        );
                        let out = rx.on_link_packet(pkt.context, &pkt.encrypted_token, 1.0);
                        if let Some(done) = out.completed_lxmf {
                            return Some(done);
                        }
                        for (ctx, payload) in out.sends {
                            let tx = self.resource_links.get_mut(&LINK_ID).expect("sender");
                            for (c, p) in tx.on_link_packet(ctx, &payload, 1.0).sends {
                                next.push(DataPacket::new_for_link(LINK_ID, p, c).to_bytes());
                            }
                        }
                    }
                    pending = next;
                }
                None
            }

            fn confirm(&mut self, seed: [u8; PAIR_SEED_LEN]) {
                self.pairs.registry.start_outbound(
                    self.bob_dest,
                    OutboundPair {
                        seed: Zeroizing::new(seed),
                        established_at: self.now,
                        expires_at: min_ratchet::pair_secret::pair_expires_at(self.now, u64::MAX),
                        confirmed: false,
                    },
                );
                assert!(self.pairs.registry.confirm_ack(&pair_ack(&seed)).is_some());
            }
        }

        fn single_token(frames: &[Vec<u8>]) -> Vec<u8> {
            assert_eq!(frames.len(), 1, "one packet");
            let pkt = DataPacket::from_bytes(&frames[0]).expect("Data");
            assert!(matches!(pkt.target, DataTarget::Single(_)));
            pkt.encrypted_token
        }

        #[tokio::test]
        async fn a_first_send_carries_a_new_pair_over_the_link_to_b() {
            let mut scene = Scene::new(true, true);
            let wire = scene.message();
            let frames = scene.send(&wire).await;
            let assembled = scene
                .assemble_at_b(frames)
                .expect("B assembles the Resource");
            let (legacy_dk, _) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(
                &scene.bob.mlkem_derivation_seed(),
            );
            let legacy = LegacyEpochZero {
                me: &scene.bob,
                mlkem_dk: &legacy_dk,
            };
            let opened = scene
                .bob_prekeys
                .open_offline_envelope(legacy, &assembled)
                .expect("B opens the carrying envelope");
            let (lxmf, pair) = split_opened(opened).expect("a pair body");
            assert_eq!(lxmf, wire, "the message rode along");
            let pending = scene
                .pairs
                .registry
                .outbound_pending(&scene.bob_dest, scene.now)
                .expect("A holds the pair unconfirmed");
            assert_eq!(
                pair.expect("carried").transfer.pair_id(),
                pair_id(&pending.seed),
                "B receives the seed A holds"
            );
        }

        #[tokio::test]
        async fn a_confirmed_pair_seals_one_packet_b_opens() {
            let mut scene = Scene::new(true, true);
            let seed = [0x5E; PAIR_SEED_LEN];
            scene.confirm(seed);
            let wire = scene.message();
            let token = single_token(&scene.send(&wire).await);
            let opened = min_crypto::pair_envelope::open(&scene.bob, &token, |id| {
                (*id == pair_id(&seed)).then(|| Zeroizing::new(seed))
            })
            .expect("B opens under the pair");
            assert_eq!(opened.plaintext, min_lxmf::opportunistic_body(&wire));
        }

        /// §7.1: no prekey and no confirmed pair ⇒ the send waits for B's
        /// part B, even over a Link to B; nothing classic goes out.
        #[tokio::test]
        async fn without_a_prekey_the_send_waits_for_the_bundle() {
            let mut scene = Scene::new(true, false);
            let wire = scene.message();
            let (outcome, frames) = scene.send_outcome(&wire).await;
            assert_eq!(outcome, OpportunisticSend::Held);
            assert!(frames.is_empty(), "nothing on the wire");
            let waiting = scene.pairs.wait.take(&scene.bob_dest);
            let [crate::pair::wait::WaitPayload::Wire(waiting)] = &waiting[..] else {
                panic!("one signed LXMF")
            };
            assert_eq!(&waiting[..], &wire[..]);
        }

        /// With no Link, oversize meta is cut; under a confirmed pair every
        /// fragment is a v3 packet in the originator's budget.
        #[tokio::test]
        async fn fragments_under_a_confirmed_pair_are_sealed_with_it() {
            let mut scene = Scene::new(false, true);
            let seed = [0x5E; PAIR_SEED_LEN];
            scene.confirm(seed);
            let wire = oversize_group_meta(&scene.alice, scene.bob_dest);
            let frames = scene.send(&wire).await;
            assert!(frames.len() >= 4, "cut into parts: {}", frames.len());
            for frame in &frames {
                assert!(frame.len() <= min_packet::mtu::ORIGINATOR_WIRE_MAX);
                let token = single_token(std::slice::from_ref(frame));
                min_crypto::pair_envelope::open(&scene.bob, &token, |id| {
                    (*id == pair_id(&seed)).then(|| Zeroizing::new(seed))
                })
                .expect("each fragment opens under the pair");
            }
        }
    }
}

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the sender-side gates of
/// `SendRosterInvite`. The invite carries the roster name and policy, so the
/// handler must (1) refuse a non-owner, (2) never put it on the opportunistic
/// envelope (`PQ-BODY-1`), and (3) never fail silently: every refusal is a
/// `SendReceipt { Failed }` under the caller's `send_id`.
///
/// The three arms share one scene and differ only in the role the store holds
/// and in whether a path to the target is known, so an empty wire in one arm
/// reads as "refused", not "not executed": the receipt is the proof that the
/// handler ran to its decision.
#[cfg(test)]
mod roster_invite_send_gates {
    use super::queue_rebuild_refuses_multi_file::minimal_state;
    use super::*;
    use crate::clock::Clock;
    use min_identity::{Destination, PrivateIdentity};
    use min_packet::DataPacket;
    use min_path::PathEntry;
    use min_store::roster::RosterPolicy;
    use min_transport::{Transport, TransportAddr, TransportEvent};
    use std::sync::{Arc, Mutex};

    struct CaptureTransport {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    impl Transport for CaptureTransport {
        async fn broadcast(&self, bytes: Vec<u8>) -> usize {
            self.sent.lock().unwrap().push(bytes);
            1
        }
        async fn broadcast_except(&self, _e: TransportAddr, bytes: Vec<u8>) -> usize {
            self.sent.lock().unwrap().push(bytes);
            1
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    struct Outcome {
        receipts: Vec<(String, SendStatus)>,
        frames: Vec<Vec<u8>>,
        target: [u8; ADDRESS_LEN],
        state: NodeLoopState,
    }

    impl Outcome {
        /// Frames that are single-destination DATA packets to the target:
        /// exactly what the opportunistic envelope puts on the wire.
        fn opportunistic_frames_to_target(&self) -> usize {
            self.frames
                .iter()
                .filter_map(|f| DataPacket::from_bytes(f).ok())
                .filter(|p| p.target.as_single() == Some(&self.target))
                .count()
        }
    }

    enum Role {
        Owner,
        Member,
    }

    async fn run_invite(role: Role, path_known: bool) -> Outcome {
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let target = PrivateIdentity::generate();
        let target_pub = target.public();
        let target_dest = Destination::single_input(&target_pub, "lxmf", &["delivery"])
            .unwrap()
            .hash;

        let mut state = minimal_state(my_lxmf.hash);
        let roster_id = match role {
            Role::Owner => state
                .store
                .roster_create(&me.public_hybrid_bytes(), "ch", RosterPolicy::Group, 1_000)
                .unwrap(),
            Role::Member => {
                let owner = PrivateIdentity::generate();
                let rid = [0x42; 16];
                state
                    .store
                    .roster_join(
                        rid,
                        &owner.public_hybrid_bytes(),
                        "ch",
                        RosterPolicy::Group,
                        1_000,
                        2_000,
                    )
                    .unwrap();
                rid
            }
        };
        if path_known {
            assert!(
                target_pub.is_pq_bound(),
                "scene: target identity must be PQ-bound"
            );
            state.paths.path_table.seed(
                target_dest,
                PathEntry {
                    public_identity: target_pub,
                    hops: 0,
                    app_data: Vec::new(),
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
        }

        let sent = Arc::new(Mutex::new(Vec::new()));
        let transport = CaptureTransport {
            sent: Arc::clone(&sent),
        };
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(64);
        handle_command(
            Clock::real(),
            NodeCommand::SendRosterInvite {
                send_id: "inv-1".to_string(),
                target_dest_hash: target_dest,
                roster_id_hex: hex::encode(roster_id),
            },
            &me,
            &my_lxmf,
            &transport,
            &Some(EventSink::test(tx)),
            &PathfinderConfig::default(),
            &mut state,
        )
        .await;

        let mut receipts = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let NodeEvent::SendReceipt { send_id, status } = ev {
                receipts.push((send_id, status));
            }
        }
        let frames = sent.lock().unwrap().clone();
        Outcome {
            receipts,
            frames,
            target: target_dest,
            state,
        }
    }

    fn failed(reason: SendFailReason) -> Vec<(String, SendStatus)> {
        vec![("inv-1".to_string(), SendStatus::Failed { reason })]
    }

    /// Gate (1): a member (not the owner) is refused visibly and nothing,
    /// not even a session-establishment attempt, reaches the wire.
    #[tokio::test]
    async fn non_owner_invite_is_refused_visibly_and_puts_nothing_on_the_wire() {
        let out = run_invite(Role::Member, true).await;
        assert_eq!(out.receipts, failed(SendFailReason::NotRosterOwner));
        assert_eq!(
            out.frames.len(),
            0,
            "a refused non-owner must not touch the wire"
        );
        assert!(out.state.pending_ratchet_links.is_empty());
    }

    /// Gate (2)+(3), path known: no secure session ⇒ visible refusal, zero
    /// opportunistic frames to the target, and establishment is started so a
    /// retry can succeed (a pending ratchet Link is the proof).
    #[tokio::test]
    async fn owner_invite_without_secure_session_never_goes_opportunistic() {
        let out = run_invite(Role::Owner, true).await;
        assert_eq!(out.receipts, failed(SendFailReason::NoSecureSession));
        assert_eq!(
            out.opportunistic_frames_to_target(),
            0,
            "PQ-BODY-1: the invite must not fall back to the opportunistic envelope",
        );
        assert_eq!(
            out.state.pending_ratchet_links.len(),
            1,
            "the refusal must start secure-session establishment to the target",
        );
    }

    /// Gate (3), path unknown: the former "HIT-only" silent drop. Now a visible
    /// refusal plus a path request remembered for the establish resume.
    #[tokio::test]
    async fn owner_invite_without_path_fails_visibly_and_requests_path() {
        let out = run_invite(Role::Owner, false).await;
        assert_eq!(out.receipts, failed(SendFailReason::NoSecureSession));
        assert!(
            out.state
                .delivery
                .pending_secure_establish
                .contains_key(&out.target),
            "a path miss must be remembered for the establish resume",
        );
        assert!(!out.frames.is_empty(), "a path request must be broadcast");
    }
}

/// The owner's `ChangeGroupRole` puts a commit on the wire, and a
/// member's node applies it through the production receive path.
///
/// The owner's side runs the production command arm (`handle_command`) over
/// a transport that keeps every frame. A member's side takes the frames
/// addressed to it through `handle_incoming_data` and
/// `handle_incoming_group_meta`, reassembling fragments on the way, as
/// `node_loop` does. What the scenes measure is the promoted member's right
/// to invite (`register_pending_invite`), and the role the UI is told. Each
/// scene first asserts that the arm it measures ran (the frames decoded), so
/// a refusal reads as "no promotion", not as "nothing ran".
#[cfg(test)]
mod role_change_delivery {
    use super::queue_rebuild_refuses_multi_file::minimal_state;
    use super::*;
    use crate::clock::Clock;
    use crate::group::session::{GroupRegistry, HandleKpRespOut};
    use crate::roles::Role;
    use min_identity::{Destination, PrivateIdentity};
    use min_packet::DataPacket;
    use min_path::{PathEntry, PathTable};
    use min_transport::{Transport, TransportAddr, TransportEvent};
    use std::sync::{Arc, Mutex};

    const T0: i64 = 1_000;
    const NEWCOMER: [u8; ADDRESS_LEN] = [0x44; ADDRESS_LEN];

    struct CaptureTransport {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    impl Transport for CaptureTransport {
        async fn broadcast(&self, bytes: Vec<u8>) -> usize {
            self.sent.lock().unwrap().push(bytes);
            1
        }
        async fn broadcast_except(&self, _e: TransportAddr, bytes: Vec<u8>) -> usize {
            self.sent.lock().unwrap().push(bytes);
            1
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    fn capture() -> (CaptureTransport, Arc<Mutex<Vec<Vec<u8>>>>) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let transport = CaptureTransport {
            sent: Arc::clone(&sent),
        };
        (transport, sent)
    }

    struct Peer {
        id: PrivateIdentity,
        dest: [u8; ADDRESS_LEN],
        reg: GroupRegistry,
        store: min_store::Store,
        path: PathTable,
        pairs: crate::pair::store::NodePairs,
    }

    /// The two addresses a received packet names its sender by.
    type Actor = ([u8; ADDRESS_LEN], [u8; ADDRESS_LEN]);

    impl Peer {
        fn new() -> Self {
            let id = PrivateIdentity::generate();
            let dest = Destination::single_input(&id.public(), "lxmf", &["delivery"])
                .unwrap()
                .hash;
            Self {
                id,
                dest,
                reg: GroupRegistry::new(),
                store: min_store::Store::open_in_memory().unwrap(),
                path: PathTable::new(),
                pairs: Default::default(),
            }
        }

        fn actor(&self) -> Actor {
            (self.dest, self.id.public().hash())
        }

        /// A path to `other`, with the PQ-bound identity an announce gives,
        /// and the scene's pairs both ways.
        fn knows(&mut self, other: &Peer) {
            let public_identity = other.id.public();
            assert!(public_identity.is_pq_bound(), "scene: a PQ-bound peer");
            self.path.seed(
                other.dest,
                PathEntry {
                    public_identity,
                    hops: 1,
                    app_data: Vec::new(),
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
            let now = u64::try_from(min_store::now_ms() / 1000).expect("clock after 1970");
            hold_confirmed_pair(&mut self.pairs.registry, &self.dest, &other.dest, now);
            self.pairs.registry.accept_inbound(
                min_ratchet::pair_registry::InboundPair {
                    sender: other.dest,
                    seed: scene_pair_seed(&other.dest, &self.dest),
                    established_at: now,
                    expires_at: u64::MAX,
                    trust: min_ratchet::pair_registry::SenderTrust::Contact,
                    last_used: now,
                },
                now,
            );
        }

        fn may_invite(&mut self, gid: &[u8]) -> bool {
            self.reg
                .register_pending_invite(&self.id, gid, NEWCOMER, T0)
                .is_ok()
        }

        /// Run one production command arm on this node and return the frames
        /// it put on the wire. Registry, store and path table move into the
        /// loop state for the call and back out after it.
        async fn run(&mut self, command: NodeCommand) -> Vec<Vec<u8>> {
            let my_lxmf =
                Destination::single_input(&self.id.public(), "lxmf", &["delivery"]).unwrap();
            let mut state = minimal_state(self.dest);
            std::mem::swap(&mut state.group_registry, &mut self.reg);
            std::mem::swap(&mut state.store, &mut self.store);
            std::mem::swap(&mut state.paths.path_table, &mut self.path);
            std::mem::swap(&mut state.pairs, &mut self.pairs);
            let (transport, sent) = capture();
            handle_command(
                Clock::real(),
                command,
                &self.id,
                &my_lxmf,
                &transport,
                &None,
                &PathfinderConfig::default(),
                &mut state,
            )
            .await;
            std::mem::swap(&mut state.group_registry, &mut self.reg);
            std::mem::swap(&mut state.store, &mut self.store);
            std::mem::swap(&mut state.paths.path_table, &mut self.path);
            std::mem::swap(&mut state.pairs, &mut self.pairs);
            let frames = sent.lock().unwrap().clone();
            frames
        }

        /// Hand every frame addressed to this node to its production receive
        /// path.
        async fn receive(&mut self, frames: &[Vec<u8>]) -> Received {
            let (tx, mut rx) = mpsc::channel::<NodeEvent>(64);
            let metrics = Arc::new(crate::Metrics::default());
            let sink = Some(EventSink::test(tx).with_metrics(Arc::clone(&metrics)));
            let (transport, _) = capture();
            let mut nonces = crate::nonce_cache::NonceTracker::new();
            let mut blocked = HashMap::new();
            let mut decoded = 0;
            for frame in frames {
                let Ok(data) = DataPacket::from_bytes(frame) else {
                    continue;
                };
                if data.target.as_single() != Some(&self.dest) {
                    continue;
                }
                let outcome = crate::handlers::handle_incoming_data_paired(
                    Clock::real(),
                    &data,
                    &self.id,
                    &self.dest,
                    None,
                    &self.path,
                    None,
                    true,
                    &crate::handlers::no_stamp_gate(),
                    &mut nonces,
                    Some(&mut self.pairs.registry),
                );
                let Some(lxmf) = outcome.lxmf else {
                    continue;
                };
                decoded += 1;
                handle_incoming_group_meta(
                    Clock::real(),
                    &sink,
                    &mut self.store,
                    &self.id,
                    &transport,
                    &self.path,
                    &mut self.reg,
                    &lxmf,
                    &mut blocked,
                )
                .await;
            }
            drop(sink);
            let mut events = Vec::new();
            while let Ok(event) = rx.try_recv() {
                events.push(event);
            }
            Received {
                decoded,
                events,
                metrics: metrics.snapshot(),
            }
        }

        /// TASK-170 §7.1: release what waits for `peer`, as `PqBundleBound`
        /// does, and return whether it went, the frames, and this node's
        /// metrics over the release.
        async fn release_to(
            &mut self,
            peer: [u8; ADDRESS_LEN],
        ) -> (bool, Vec<Vec<u8>>, crate::MetricsSnapshot) {
            let mut state = minimal_state(self.dest);
            std::mem::swap(&mut state.group_registry, &mut self.reg);
            std::mem::swap(&mut state.store, &mut self.store);
            std::mem::swap(&mut state.paths.path_table, &mut self.path);
            std::mem::swap(&mut state.pairs, &mut self.pairs);
            let (transport, sent) = capture();
            let (tx, _rx) = mpsc::channel::<NodeEvent>(1024);
            let metrics = Arc::new(crate::Metrics::default());
            let sink = Some(EventSink::test(tx).with_metrics(Arc::clone(&metrics)));
            let released = crate::node::release_bundle_wait(
                peer,
                &self.id,
                &transport,
                &sink,
                Clock::real().unix_ms_i64(),
                &mut state,
            )
            .await;
            std::mem::swap(&mut state.group_registry, &mut self.reg);
            std::mem::swap(&mut state.store, &mut self.store);
            std::mem::swap(&mut state.paths.path_table, &mut self.path);
            std::mem::swap(&mut state.pairs, &mut self.pairs);
            let frames = sent.lock().unwrap().clone();
            (released, frames, metrics.snapshot())
        }

        fn epoch(&self, gid: &[u8]) -> u64 {
            self.reg.session(gid).expect("group held").current_epoch()
        }

        /// The group message `frame` carries, if any: `Some(true)` for a
        /// catch-up, `Some(false)` for MLS ciphertext. Read under a copy of
        /// this node's pairs, so the receive that follows is not a replay.
        fn group_message(&self, frame: &[u8]) -> Option<bool> {
            let data = DataPacket::from_bytes(frame).ok()?;
            let mut probe = min_ratchet::pair_registry::PairRegistry::from_bytes(
                &self.pairs.registry.to_bytes(),
            )
            .expect("pairs round-trip");
            crate::handlers::handle_incoming_data_paired(
                Clock::real(),
                &data,
                &self.id,
                &self.dest,
                None,
                &self.path,
                None,
                true,
                &crate::handlers::no_stamp_gate(),
                &mut crate::nonce_cache::NonceTracker::new(),
                Some(&mut probe),
            )
            .lxmf
            .and_then(|lxmf| {
                let catchup = lxmf.group_catchup.is_some();
                (catchup || lxmf.group_msg.is_some()).then_some(catchup)
            })
        }
    }

    /// What a node's receive path made of a batch of frames.
    #[derive(Debug)]
    struct Received {
        /// Frames addressed to the node that decoded to an LXMF message.
        decoded: usize,
        events: Vec<NodeEvent>,
        metrics: crate::MetricsSnapshot,
    }

    impl Received {
        fn delivered(&self) -> usize {
            self.events
                .iter()
                .filter(|e| matches!(e, NodeEvent::GroupMessageReceived { .. }))
                .count()
        }

        fn decrypt_failed(&self) -> u64 {
            let m = &self.metrics;
            m.group_decrypt_failed_epoch + m.group_decrypt_failed_other
        }
    }

    fn kp_round(owner: &mut Peer, newcomer: &mut Peer) -> HandleKpRespOut {
        let kp = newcomer
            .reg
            .handle_kp_request(&newcomer.id, owner.dest, T0)
            .expect("kp_req");
        owner
            .reg
            .handle_kp_response(newcomer.dest, &kp, &mut owner.store)
            .expect("kp_resp")
            .expect("pending invite matched")
    }

    fn join(newcomer: &mut Peer, out: &HandleKpRespOut) {
        newcomer
            .reg
            .handle_welcome(&newcomer.id, &out.welcome_bytes, None, &mut newcomer.store)
            .expect("newcomer joins");
    }

    /// Alice owns the group, Bob and Carol joined by her Welcomes, and every
    /// node knows a path to every other.
    fn group() -> (Peer, Peer, Peer, Vec<u8>) {
        let mut alice = Peer::new();
        let mut bob = Peer::new();
        let mut carol = Peer::new();
        let gid = alice
            .reg
            .create_group(&alice.id, &[bob.dest, carol.dest], &mut alice.store, T0)
            .expect("create_group");
        let add_bob = kp_round(&mut alice, &mut bob);
        join(&mut bob, &add_bob);
        let add_carol = kp_round(&mut alice, &mut carol);
        let (alice_dest, alice_identity) = alice.actor();
        bob.reg
            .apply_commit_for_group(
                &bob.id,
                &add_carol.commit_bytes,
                &alice_dest,
                &alice_identity,
                &alice.id.public().sign_pub_bytes(),
                &mut bob.store,
                0,
            )
            .expect("apply_commit_for_group")
            .expect("bob applies add-carol");
        join(&mut carol, &add_carol);
        alice.knows(&bob);
        alice.knows(&carol);
        bob.knows(&alice);
        bob.knows(&carol);
        carol.knows(&alice);
        carol.knows(&bob);
        (alice, bob, carol, gid)
    }

    fn told(received: &Received, gid: &[u8], dest: [u8; ADDRESS_LEN], role: Role) -> bool {
        received.events.iter().any(|event| {
            matches!(
                event,
                NodeEvent::GroupRoleChanged { group_id, target_dest_hash, new_role }
                    if group_id == gid
                        && *target_dest_hash == dest
                        && *new_role == role.to_u8()
            )
        })
    }

    #[tokio::test]
    async fn the_owners_promotion_is_a_commit_every_member_applies() {
        let (mut alice, mut bob, mut carol, gid) = group();
        assert!(!bob.may_invite(&gid), "scene: Bob is a Member");
        let frames = alice
            .run(NodeCommand::ChangeGroupRole {
                group_id: gid.clone(),
                target_dest_hash: bob.dest,
                new_role: Role::Admin.to_u8(),
            })
            .await;
        assert_eq!(
            alice.reg.role_of(&gid, &bob.dest),
            Some(Role::Admin),
            "proof of execution: the owner's arm committed the promotion"
        );

        let bob_dest = bob.dest;
        for (name, peer) in [("bob", &mut bob), ("carol", &mut carol)] {
            let received = peer.receive(&frames).await;
            assert!(received.decoded > 0, "{name}: proof of execution");
            assert_eq!(
                peer.reg.role_of(&gid, &bob_dest),
                Some(Role::Admin),
                "{name} reads Bob's role off the applied commit: {received:?}"
            );
            assert!(
                told(&received, &gid, bob_dest, Role::Admin),
                "{name}'s UI is told Bob's new role: {received:?}"
            );
        }
        assert!(bob.may_invite(&gid), "Bob invites as an admin");
    }

    /// TASK-170 (t): Carol waits for her part B while Alice sends one group
    /// message and makes two Commits; the message waits as plaintext, the
    /// Commits as signed LXMFs, and the release puts the Commits first.
    /// Whichever order Carol takes them in, the message opens: a catch-up
    /// rides the pair, not the MLS epoch. The release here seals under a
    /// pair the test grants again, not a carrying envelope — the carrier
    /// is not what this measures.
    ///
    /// Counterfactuals, measured 2026-10-04: the wait keeps the epoch-N MLS
    /// wire ⇒ with the Commits first, delivered 0 and
    /// `group_decrypt_failed_epoch` 1; the release re-encrypts in MLS at
    /// Alice's epoch ⇒ with the catch-up first, delivered 0, the epoch
    /// failure at the parse and again at the flush after the Commits. The
    /// spec's third reading, Alice's `group_mls_encrypted` flat over the
    /// release, did not move under the second arm either: that counter is
    /// the command path's, not `Session::encrypt`'s, so it is not read.
    #[tokio::test]
    async fn a_waiting_group_message_lands_across_two_commits_in_either_order() {
        for commits_first in [true, false] {
            let half = if commits_first {
                "commits first"
            } else {
                "catch-up first"
            };
            let (mut alice, mut bob, mut carol, gid) = group();
            alice.pairs.registry.drop_outbound(&carol.dest);
            let start = carol.epoch(&gid);
            alice
                .run(NodeCommand::SendGroupMessage {
                    send_id: "t".into(),
                    group_id: gid.clone(),
                    plaintext: b"waits".to_vec(),
                })
                .await;
            assert!(alice.pairs.wait.holds(&carol.dest), "{half}: Carol waits");
            for role in [Role::Admin, Role::Member] {
                let frames = alice
                    .run(NodeCommand::ChangeGroupRole {
                        group_id: gid.clone(),
                        target_dest_hash: bob.dest,
                        new_role: role.to_u8(),
                    })
                    .await;
                assert!(
                    bob.receive(&frames).await.decoded > 0,
                    "{half}: a Commit went"
                );
            }
            assert_eq!(alice.epoch(&gid), start + 2, "{half}: two Commits at Alice");
            let now = u64::try_from(min_store::now_ms() / 1000).expect("clock after 1970");
            hold_confirmed_pair(&mut alice.pairs.registry, &alice.dest, &carol.dest, now);

            let (released, frames, at_alice) = alice.release_to(carol.dest).await;
            assert!(released, "{half}: the release ran");
            assert_eq!(
                at_alice.needs_bundle_released, 3,
                "{half}: two Commits and the message"
            );
            let kinds: Vec<Option<bool>> = frames.iter().map(|f| carol.group_message(f)).collect();
            let message: Vec<Vec<u8>> = frames
                .iter()
                .zip(&kinds)
                .filter(|(_, kind)| kind.is_some())
                .map(|(f, _)| f.clone())
                .collect();
            let commits: Vec<Vec<u8>> = frames
                .iter()
                .zip(&kinds)
                .filter(|(_, kind)| kind.is_none())
                .map(|(f, _)| f.clone())
                .collect();
            assert_eq!(message.len(), 1, "{half}: one frame carries the message");

            let (first, then) = if commits_first {
                (commits, message)
            } else {
                (message, commits)
            };
            let early = carol.receive(&first).await;
            let at_catchup = if commits_first { start + 2 } else { start };
            if commits_first {
                assert_eq!(
                    carol.epoch(&gid),
                    at_catchup,
                    "{half}: Carol took both Commits"
                );
            }
            let late = carol.receive(&then).await;
            if !commits_first {
                assert_eq!(early.delivered(), 1, "{half}: opened at epoch {at_catchup}");
            }
            assert_eq!(
                early.delivered() + late.delivered(),
                1,
                "{half}: delivered once: {early:?} {late:?}"
            );
            assert_eq!(early.decrypt_failed() + late.decrypt_failed(), 0, "{half}");
            assert_eq!(
                carol.epoch(&gid),
                start + 2,
                "{half}: Carol ends at Alice's epoch"
            );
            assert_eq!(
                kinds.iter().rposition(Option::is_some),
                Some(frames.len() - 1),
                "{half}: released after the Commits"
            );
            assert!(
                kinds.contains(&Some(true)),
                "{half}: the message went as a catch-up"
            );
        }
    }

    #[tokio::test]
    async fn the_owners_demotion_takes_the_invite_right_back() {
        let (mut alice, mut bob, _carol, gid) = group();
        for role in [Role::Admin, Role::Member] {
            let frames = alice
                .run(NodeCommand::ChangeGroupRole {
                    group_id: gid.clone(),
                    target_dest_hash: bob.dest,
                    new_role: role.to_u8(),
                })
                .await;
            let received = bob.receive(&frames).await;
            assert!(
                told(&received, &gid, bob.dest, role),
                "proof of execution: Bob applied the change to {role:?}: {received:?}"
            );
        }
        assert!(!bob.may_invite(&gid), "a demoted admin invites no more");
    }
}

/// `RESOURCE-IDLE-BLIND-TO-UNTRACKED`: a handshake stage (WELCOME) rides an
/// untracked Resource, which neither `outgoing_ids` nor `outgoing_delivery`
/// records. When a tracked body on the same Link proved first, the idle
/// predicate saw nothing in flight and the context went with the stage still
/// unfinished: its lost part could no longer be re-requested and the session
/// never came up (`long_body` seed 9 after `LINK-PQ-DELIVERY-LEGS` step 3).
#[test]
fn an_untracked_transfer_in_flight_keeps_the_link_context() {
    let link_id = [7u8; min_packet::LINK_ID_LEN];
    let mut rctx = ResourceLinkContext::new(
        [3u8; 64],
        link_id,
        crate::events::LinkRole::Initiator,
        min_packet::RNS_MTU,
    );
    rctx.start_send_untracked(&[0u8; 900], &random4(), &random4())
        .expect("start")
        .expect("serialize_outgoing is off: the send starts at once");
    let mut links = HashMap::new();
    links.insert(link_id, rctx);
    assert!(
        !link_resource_context_is_idle(&links, &link_id),
        "an untracked transfer is still on the Link"
    );
}

/// `LINK-PQ-DELIVERY-LEGS` step 4 (§16.7): the raw-Link Resource path for an
/// attachment is gone. The only command that reached it — a channel post with
/// an attachment too large for one packet — now fails visibly and opens no
/// Link. Before the removal it broadcast a `LinkRequest` and reported
/// `Sending`. Proof of execution: the `Failed` receipt under the caller's
/// `send_id`.
#[cfg(test)]
mod attachment_raw_link_path_removed {
    use super::queue_rebuild_refuses_multi_file::minimal_state;
    use super::*;
    use crate::clock::Clock;
    use min_identity::{Destination, PrivateIdentity};
    use min_path::PathEntry;
    use min_transport::{Transport, TransportAddr, TransportEvent};
    use std::sync::{Arc, Mutex};

    struct CaptureTransport {
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    impl Transport for CaptureTransport {
        async fn broadcast(&self, bytes: Vec<u8>) -> usize {
            self.sent.lock().unwrap().push(bytes);
            1
        }
        async fn broadcast_except(&self, _e: TransportAddr, bytes: Vec<u8>) -> usize {
            self.sent.lock().unwrap().push(bytes);
            1
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    fn send_lxmf(
        channel_id_hex: Option<String>,
        image: Option<(String, Vec<u8>)>,
        files: Vec<(String, Vec<u8>)>,
    ) -> NodeCommand {
        NodeCommand::SendLxmf {
            send_id: "s".to_string(),
            recipient_hash: [0x11; ADDRESS_LEN],
            title: Vec::new(),
            content: b"post".to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image,
            files,
            channel_id_hex,
            rel_from_hex: None,
        }
    }

    /// TASK-170 §8: a post with an attachment leaves without its channel
    /// field, so it is a 1-1 body and goes secure; only a pure post goes
    /// through the funnel.
    #[test]
    fn only_a_pure_channel_post_stays_off_the_secure_path() {
        let channel = || Some("00".repeat(16));
        let image = || Some(("webp".to_string(), vec![0x5A; 16]));
        let file = || vec![("a.txt".to_string(), vec![0x5A; 16])];
        assert!(super::command::sends_secure(&send_lxmf(
            None,
            None,
            Vec::new()
        )));
        assert!(super::command::sends_secure(&send_lxmf(
            channel(),
            image(),
            Vec::new()
        )));
        assert!(super::command::sends_secure(&send_lxmf(
            channel(),
            None,
            file()
        )));
        assert!(!super::command::sends_secure(&send_lxmf(
            channel(),
            None,
            Vec::new()
        )));
        assert!(!super::command::sends_secure(&NodeCommand::DekLock));
    }

    /// What the command arm routes secure never reaches `handle_command`;
    /// a direct call is refused visibly, with no row and nothing on the wire
    /// (there is no classic envelope to build it with).
    #[tokio::test]
    async fn handle_command_takes_only_a_channel_post() {
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let target_pub = PrivateIdentity::generate().public();
        let target = Destination::single_input(&target_pub, "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let mut state = minimal_state(my_lxmf.hash);
        state.paths.path_table.seed(
            target,
            PathEntry {
                public_identity: target_pub,
                hops: 0,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        let sent = Arc::new(Mutex::new(Vec::new()));
        let transport = CaptureTransport {
            sent: Arc::clone(&sent),
        };
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(64);
        handle_command(
            Clock::real(),
            NodeCommand::SendLxmf {
                send_id: "att-1".to_string(),
                recipient_hash: target,
                title: Vec::new(),
                content: b"post".to_vec(),
                ttl_secs: None,
                reply_to: None,
                reply_quote: None,
                image: Some(("webp".to_string(), vec![0x5A; 16])),
                files: Vec::new(),
                channel_id_hex: Some("00".repeat(16)),
                rel_from_hex: None,
            },
            &me,
            &my_lxmf,
            &transport,
            &Some(EventSink::test(tx)),
            &PathfinderConfig::default(),
            &mut state,
        )
        .await;
        let mut receipts = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let NodeEvent::SendReceipt { send_id, status } = ev {
                receipts.push((send_id, status));
            }
        }
        assert!(
            matches!(
                receipts.as_slice(),
                [(id, SendStatus::Failed { .. })] if id == "att-1"
            ),
            "one visible refusal: {receipts:?}"
        );
        assert!(sent.lock().unwrap().is_empty(), "nothing on the wire");
        assert!(
            state.store.outbox_list(10).unwrap().is_empty(),
            "no row for it"
        );
    }
}

/// TASK-200: a group message "from the future" is stored at our clock, so it
/// neither sits above real messages nor outlives them in `group_inbox_gc`.
#[test]
fn a_group_message_from_the_future_is_stored_at_our_clock() {
    let now_ms = 1_700_000_000_000;
    assert_eq!(group_recv_ts_ms(4_000_000_000_000, now_ms), now_ms);
    assert_eq!(
        group_recv_ts_ms(1_600_000_000_000, now_ms),
        1_600_000_000_000,
        "a past timestamp is kept"
    );
}

/// TASK-170 §5: pushing out a young dedup entry is counted.
mod group_dedup_eviction_tests {
    use super::{deliver_group_message, EventSink, GroupSpool};
    use crate::group::session::GroupRegistry;
    use crate::Metrics;
    use min_identity::ADDRESS_LEN;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    #[test]
    fn a_young_entry_pushed_out_is_counted() {
        let store = min_store::Store::open_in_memory().unwrap();
        let mut reg = GroupRegistry::with_dedup_capacity(1);
        let metrics = Arc::new(Metrics::default());
        let (tx, _rx) = mpsc::channel(8);
        let sink = Some(EventSink::test(tx).with_metrics(Arc::clone(&metrics)));
        let author = [0xA1; ADDRESS_LEN];
        let me = min_identity::PrivateIdentity::generate();
        let spool = GroupSpool {
            me: &me,
            background_delivery: true,
        };
        let mut deliver = |body: &[u8]| {
            deliver_group_message(
                &mut reg,
                &store,
                &sink,
                spool,
                &[0xE1; 32],
                Some(author),
                &author,
                7,
                body.to_vec(),
                1_000,
            )
        };
        assert!(deliver(b"one"));
        assert_eq!(metrics.snapshot().group_dedup_mem_evicted_young, 0);
        assert!(deliver(b"two"));
        assert_eq!(metrics.snapshot().group_dedup_mem_evicted_young, 1);
    }

    /// TASK-219: a group message that comes while the store is locked was
    /// shown and never written; after the unlock the history lacked it, and
    /// MLS had spent its key, so no repeat could bring it back.
    #[test]
    fn a_group_message_on_a_locked_store_is_in_the_history_after_unlock() {
        let me = min_identity::PrivateIdentity::generate();
        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut reg = GroupRegistry::default();
        let (tx, mut rx) = mpsc::channel(8);
        let sink = Some(EventSink::test(tx));
        let group = [0xE2; 32];
        let author = [0xA2; ADDRESS_LEN];

        let spool = GroupSpool {
            me: &me,
            background_delivery: true,
        };

        store.lock();
        assert!(deliver_group_message(
            &mut reg,
            &store,
            &sink,
            spool,
            &group,
            Some(author),
            &author,
            7,
            b"while locked".to_vec(),
            1_000,
        ));
        assert!(rx.try_recv().is_ok(), "the event still goes at once");

        store.unlock([0x3C; 32]);
        let events = super::drain_inbound_spool_sync(&store, &me);
        assert!(
            events.is_empty(),
            "the event went live; the drain adds none"
        );
        let history = store.group_history(&group, 10).unwrap();
        assert_eq!(history.len(), 1, "the message is in the history");
        assert_eq!(history[0].plaintext, b"while locked");
        assert_eq!(store.spool_count().unwrap(), 0, "the spool row is used up");
    }

    /// TASK-291: the event names the `ts_ms` its row is stored under, on an
    /// open store and through the spool of a locked one alike — the key the
    /// UI dedups history against a parked event with.
    #[test]
    fn the_event_carries_the_stored_ts() {
        let me = min_identity::PrivateIdentity::generate();
        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut reg = GroupRegistry::default();
        let (tx, mut rx) = mpsc::channel(8);
        let sink = Some(EventSink::test(tx));
        let group = [0xE4; 32];
        let author = [0xA4; ADDRESS_LEN];
        let spool = GroupSpool {
            me: &me,
            background_delivery: true,
        };
        // The store is keyed from the start, as on a device: an unsealed row
        // under a DEK is refused (TASK-174).
        store.unlock([0x3C; 32]);
        let mut sent_ts = Vec::new();
        for (locked, msg_ts, body) in [(false, 700, b"open"), (true, 9_000, b"lock")] {
            if locked {
                store.lock();
            }
            assert!(deliver_group_message(
                &mut reg,
                &store,
                &sink,
                spool,
                &group,
                Some(author),
                &author,
                msg_ts,
                body.to_vec(),
                1_000,
            ));
            match rx.try_recv().expect("the event goes at once") {
                crate::NodeEvent::GroupMessageReceived { ts_ms, .. } => sent_ts.push(ts_ms),
                other => panic!("unexpected event {other:?}"),
            }
        }
        store.unlock([0x3C; 32]);
        assert!(super::drain_inbound_spool_sync(&store, &me).is_empty());

        let stored: Vec<i64> = store
            .group_history(&group, 10)
            .unwrap()
            .iter()
            .map(|row| row.ts_ms)
            .collect();
        assert_eq!(stored.len(), 2, "both rows are in the history");
        assert_eq!(sent_ts, vec![700, 1_000], "a future timestamp is clamped");
        for ts in &sent_ts {
            assert!(stored.contains(ts), "event ts {ts} names a row: {stored:?}");
        }
    }

    /// TASK-219: with «background delivery» off a locked store keeps nothing
    /// of a group message on disk, as for a 1-1 one.
    #[test]
    fn a_group_message_on_a_locked_store_is_not_spooled_with_background_delivery_off() {
        let me = min_identity::PrivateIdentity::generate();
        let mut store = min_store::Store::open_in_memory().unwrap();
        let mut reg = GroupRegistry::default();
        let (tx, _rx) = mpsc::channel(8);
        let sink = Some(EventSink::test(tx));
        let spool = GroupSpool {
            me: &me,
            background_delivery: false,
        };

        store.lock();
        deliver_group_message(
            &mut reg,
            &store,
            &sink,
            spool,
            &[0xE3; 32],
            Some([0xA3; ADDRESS_LEN]),
            &[0xA3; ADDRESS_LEN],
            7,
            b"not kept".to_vec(),
            1_000,
        );
        assert_eq!(store.spool_count().unwrap(), 0);
    }
}

/// TASK-170 §3.2–§3.3 through the node: B takes the pair an opened envelope
/// carried and acks it; the ack, run through A's receive path, confirms A's
/// outbound pair.
#[cfg(test)]
mod pair_transfer_node_tests {
    use super::delivery_tick_establish_tests::minimal_state;
    use super::*;
    use crate::pair::intake::{split_opened, CarriedPair};
    use crate::propagation::PropagationGate;
    use min_ratchet::pair_registry::OutboundPair;
    use min_ratchet::pair_secret::encode_pair_body;
    use min_ratchet::prekey_rotation::{OpenedOfflineEnvelope, PREKEY_EPOCH_LEGACY};
    use std::sync::Mutex;

    const SEED: [u8; 32] = [0x5E; 32];
    /// The SPK B opens the transfers with.
    const OPENED_SPK: [u8; 32] = [0x51; 32];
    /// No Link: the ack goes as a single packet.
    const NO_LINK: [u8; 16] = [0x11; 16];

    #[derive(Default)]
    struct Capture(Mutex<Vec<Vec<u8>>>);
    impl Transport for Capture {
        async fn broadcast(&self, bytes: Vec<u8>) -> usize {
            self.0.lock().unwrap().push(bytes);
            1
        }
        async fn broadcast_except(&self, _e: TransportAddr, bytes: Vec<u8>) -> usize {
            self.broadcast(bytes).await
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    struct Side {
        me: Arc<PrivateIdentity>,
        lxmf: Destination,
        state: NodeLoopState,
        metrics: Arc<Metrics>,
        sink: Option<EventSink>,
        _events: mpsc::Receiver<NodeEvent>,
    }

    impl Side {
        fn new() -> Self {
            let me = PrivateIdentity::generate();
            let lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
            let metrics = Arc::new(Metrics::default());
            let (tx, events) = mpsc::channel::<NodeEvent>(64);
            Self {
                state: minimal_state(lxmf.hash),
                me: Arc::new(me),
                lxmf,
                sink: Some(EventSink::test(tx).with_metrics(Arc::clone(&metrics))),
                metrics,
                _events: events,
            }
        }

        fn knows(&mut self, other: &Side) {
            self.state.paths.path_table.seed(
                other.lxmf.hash,
                min_path::PathEntry {
                    public_identity: other.me.public(),
                    hops: 1,
                    app_data: Vec::new(),
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
        }
    }

    /// A pair body from `a` to `b`, opened under `epoch`: the pair and the
    /// message that rode along, as B's receive path sees them.
    fn opened_at_b(a: &Side, b: &Side, epoch: u32, now: u64) -> (CarriedPair, Vec<u8>) {
        opened_with_seed(a, b, &SEED, epoch, now)
    }

    fn opened_with_seed(
        a: &Side,
        b: &Side,
        seed: &[u8; 32],
        epoch: u32,
        now: u64,
    ) -> (CarriedPair, Vec<u8>) {
        let lxmf = min_lxmf::build(&a.me, b.lxmf.hash, now as f64, b"hello with a pair");
        let body = encode_pair_body(&a.me, &b.lxmf.hash, now, seed, &lxmf);
        let opened = OpenedOfflineEnvelope {
            epoch,
            dest_hash: b.lxmf.hash,
            body,
            delete_key: None,
            accept_until: u64::MAX,
            x25519_pub: OPENED_SPK,
        };
        let (wire, pair) = split_opened(opened).unwrap();
        (pair.unwrap(), wire)
    }

    async fn take_at_b(b: &mut Side, pair: CarriedPair, wire: &[u8], out: &Capture) {
        take_at_b_on(Clock::real(), b, pair, wire, out).await;
    }

    async fn take_at_b_on(
        clock: Clock,
        b: &mut Side,
        pair: CarriedPair,
        wire: &[u8],
        out: &Capture,
    ) {
        let lxmf = crate::handlers::ingest_link_lxmf(
            clock,
            wire,
            &b.state.paths.path_table,
            None,
            &b.me,
            false,
            None,
        );
        super::recv_pair::take_carried_pair(
            pair,
            super::recv_pair::verified_sender(lxmf.as_ref()),
            NO_LINK,
            clock,
            out,
            &b.sink,
            &mut b.state,
        )
        .await;
    }

    #[tokio::test]
    async fn a_pair_is_recorded_acked_once_per_interval_and_confirmed_at_a() {
        let clock = Clock::real();
        let now = clock.unix_secs();
        let mut a = Side::new();
        let mut b = Side::new();
        b.knows(&a);
        a.state.pairs.registry.start_outbound(
            b.lxmf.hash,
            OutboundPair {
                seed: zeroize::Zeroizing::new(SEED),
                established_at: now,
                expires_at: min_ratchet::pair_secret::pair_expires_at(now, u64::MAX),
                confirmed: false,
            },
        );
        let out = Capture::default();

        let (pair, wire) = opened_at_b(&a, &b, 1, now);
        take_at_b(&mut b, pair, &wire, &out).await;
        let id = min_crypto::pair_envelope::pair_id(&SEED);
        assert!(
            b.state.pairs.registry.inbound(&id).is_some(),
            "B holds the pair"
        );
        let sent = std::mem::take(&mut *out.0.lock().unwrap());
        assert_eq!(sent.len(), 1, "one ack");
        let b_counts = b.metrics.snapshot();
        assert_eq!(b_counts.pair_ack_sent_single, 1);

        let (pair, wire) = opened_at_b(&a, &b, 1, now);
        take_at_b(&mut b, pair, &wire, &out).await;
        assert!(
            out.0.lock().unwrap().is_empty(),
            "no re-ack within the interval"
        );
        assert_eq!(b.metrics.snapshot().pair_ack_throttled, 1);

        let ack = DataPacket::from_bytes(&sent[0]).unwrap();
        assert_eq!(ack.context, min_packet::CONTEXT_PAIR_ACK);
        assert_eq!(
            ack.encrypted_token,
            min_crypto::pair_envelope::pair_ack(&SEED).to_vec(),
            "§3.3: the single ack goes open"
        );
        assert!(a
            .state
            .pairs
            .registry
            .outbound_confirmed(&b.lxmf.hash, now)
            .is_none());
        let from = TransportAddr::Tcp("127.0.0.1:1".parse().unwrap());
        let gate = PropagationGate::from_config(&crate::config::PropagationConfig::default());
        super::recv_data::on_nonlink_data(
            ack,
            from,
            clock,
            &a.me,
            &a.lxmf,
            &None,
            &gate,
            &out,
            &a.sink,
            &mut a.state,
        )
        .await;
        assert!(
            a.state
                .pairs
                .registry
                .outbound_confirmed(&b.lxmf.hash, now)
                .is_some(),
            "the ack B sent confirms A's pair"
        );
        assert_eq!(a.metrics.snapshot().pair_ack_confirmed, 1);
        assert_eq!(a.metrics.snapshot().pair_ack_unmatched, 0);
    }

    /// TASK-866: the wire of a node killed at any moment: it keeps the pair
    /// sidecar as it was on disk when each frame left.
    struct DiskAtSend {
        sidecar: std::path::PathBuf,
        seen: Mutex<Vec<Option<Vec<u8>>>>,
    }
    impl Transport for DiskAtSend {
        async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
            self.seen
                .lock()
                .unwrap()
                .push(std::fs::read(&self.sidecar).ok());
            1
        }
        async fn broadcast_except(&self, _e: TransportAddr, bytes: Vec<u8>) -> usize {
            self.broadcast(bytes).await
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    /// TASK-866: A counts the pair as confirmed from the ack on, so the pair
    /// is on disk before the ack leaves; a kill right after it loses
    /// nothing. A burst of pairs costs two writes: the first pair's own, and
    /// the debounced one that takes the rest.
    #[tokio::test(start_paused = true)]
    async fn a_pair_is_on_disk_before_its_ack_and_a_burst_costs_two_writes() {
        const BURST: u8 = 5;
        let clock = Clock::real();
        let now = clock.unix_secs();
        let db = std::env::temp_dir().join(format!("min-node-pair-ack-{}.db", std::process::id()));
        let sidecar = min_store::pair_secrets::pair_secrets_path_for(&db);
        let clean = || {
            let _ = std::fs::remove_file(&sidecar);
            let _ = std::fs::remove_file(&db);
        };
        clean();
        let mut b = Side::new();
        b.state.store = min_store::Store::open(&db, Some([0x3C; 32])).unwrap();
        b.state.pairs = crate::pair::store::NodePairs::boot(&b.state.store, now);
        let out = DiskAtSend {
            sidecar: sidecar.clone(),
            seen: Mutex::default(),
        };
        let held_on_disk = |b: &Side| {
            let booted = crate::pair::store::NodePairs::boot(&b.state.store, now);
            (0..BURST)
                .filter(|n| {
                    let id = min_crypto::pair_envelope::pair_id(&[n + 1; 32]);
                    booted.registry.inbound(&id).is_some()
                })
                .count()
        };
        for n in 0..BURST {
            let a = Side::new();
            b.knows(&a);
            let (pair, _) = opened_with_seed(&a, &b, &[n + 1; 32], 1, now);
            super::recv_pair::take_carried_pair(
                pair,
                Some(a.lxmf.hash),
                NO_LINK,
                clock,
                &out,
                &b.sink,
                &mut b.state,
            )
            .await;
            assert_eq!(
                out.seen.lock().unwrap().len(),
                usize::from(n) + 1,
                "scene: each pair is acked at once"
            );
            assert_eq!(held_on_disk(&b), 1, "after pair {n}: the first is on disk");
        }
        assert!(
            out.seen.lock().unwrap()[0].is_some(),
            "the first pair was written before its ack left"
        );
        // The node loop: the debounced write takes the rest.
        let at = tokio::time::Instant::now();
        b.state.pairs.schedule(at, false);
        let due = b.state.pairs.flush_deadline().expect("the rest waits");
        tokio::time::sleep_until(due).await;
        flush_pairs(clock, &mut b.state).await;
        assert_eq!(held_on_disk(&b), usize::from(BURST), "the rest is on disk");
        // A write seals under a new nonce, so each leaves other bytes.
        let mut writes: Vec<Vec<u8>> = out
            .seen
            .into_inner()
            .unwrap()
            .into_iter()
            .flatten()
            .collect();
        writes.push(std::fs::read(&sidecar).unwrap());
        writes.dedup();
        assert_eq!(writes.len(), 2, "two writes for the burst");
        clean();
    }

    #[tokio::test]
    async fn a_legacy_epoch_or_an_unverified_message_gets_no_pair() {
        let now = Clock::real().unix_secs();
        let a = Side::new();
        let mut b = Side::new();
        let out = Capture::default();
        let id = min_crypto::pair_envelope::pair_id(&SEED);

        let (pair, wire) = opened_at_b(&a, &b, 1, now);
        take_at_b(&mut b, pair, &wire, &out).await;
        assert_eq!(b.metrics.snapshot().pair_refused_unverified, 1, "A unknown");

        b.knows(&a);
        let (pair, wire) = opened_at_b(&a, &b, PREKEY_EPOCH_LEGACY, now);
        take_at_b(&mut b, pair, &wire, &out).await;
        assert_eq!(b.metrics.snapshot().pair_refused_legacy_epoch, 1);

        assert!(b.state.pairs.registry.inbound(&id).is_none());
        assert!(
            out.0.lock().unwrap().is_empty(),
            "no ack for a pair not taken"
        );
    }

    /// TASK-840: a contact known by its card has no path row; its bound
    /// identity lives on disk, and the pair it carries is taken and acked.
    #[tokio::test]
    async fn a_pair_from_a_sender_known_on_disk_only_is_taken() {
        let now = Clock::real().unix_secs();
        let a = Side::new();
        let mut b = Side::new();
        let a_pub = a.me.public();
        assert!(a_pub.is_pq_bound(), "scene: a PQ-bound sender");
        b.state
            .store
            .known_dest_upsert(&min_store::known_dest::KnownDest {
                dest_hash: a.lxmf.hash,
                identity_pub: a_pub.stored_bytes(),
                next_hop: None,
                hops: crate::pq_bundle_session::NO_PATH_HOPS,
                last_seen_ms: 0,
                prekey: None,
            })
            .unwrap();
        assert!(b.state.paths.path_table.get(&a.lxmf.hash).is_none());
        let out = Capture::default();

        let (pair, _) = opened_at_b(&a, &b, 1, now);
        super::recv_pair::take_carried_pair(
            pair,
            Some(a.lxmf.hash),
            NO_LINK,
            Clock::real(),
            &out,
            &b.sink,
            &mut b.state,
        )
        .await;
        let counts = b.metrics.snapshot();
        assert_eq!(counts.pair_refused_unverified, 0, "A known on disk");
        assert_eq!(counts.pair_ack_sent_single, 1, "one ack");
        let id = min_crypto::pair_envelope::pair_id(&SEED);
        assert!(b.state.pairs.registry.inbound(&id).is_some());
    }

    #[tokio::test]
    async fn a_message_whose_signature_does_not_check_gets_no_pair() {
        let now = Clock::real().unix_secs();
        let a = Side::new();
        let mut b = Side::new();
        // B holds another key under A's address: the message is unverified.
        let impostor = Side::new();
        b.state.paths.path_table.seed(
            a.lxmf.hash,
            min_path::PathEntry {
                public_identity: impostor.me.public(),
                hops: 1,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        let out = Capture::default();

        let (pair, wire) = opened_at_b(&a, &b, 1, now);
        take_at_b(&mut b, pair, &wire, &out).await;
        let counts = b.metrics.snapshot();
        assert_eq!(counts.pair_refused_unverified, 1);
        assert_eq!(counts.pair_bind_rejected, 0, "refused before the binding");
        assert!(out.0.lock().unwrap().is_empty());
    }

    /// §3.2 step 3: the pair waits with its message for A's bundle.
    async fn hold_at_b(b: &mut Side, a: &Side, pair: CarriedPair, wire: &[u8], out: &Capture) {
        super::recv_pair::hold_with_message(
            pair,
            a.lxmf.hash,
            wire,
            NO_LINK,
            true,
            Clock::real(),
            out,
            &b.sink,
            &mut b.state,
        )
        .await;
    }

    /// TASK-236: B opened the transfer on its SPK but cannot check A yet,
    /// so it says the SPK lives instead of acking. At A the receipt takes
    /// the transfers on that SPK off its misses and confirms no pair.
    #[tokio::test]
    async fn a_held_pair_tells_a_its_spk_lives_without_confirming_the_pair() {
        let clock = Clock::real();
        let now = clock.unix_secs();
        let mut a = Side::new();
        let mut b = Side::new();
        a.state.pairs.registry.start_outbound(
            b.lxmf.hash,
            OutboundPair {
                seed: zeroize::Zeroizing::new(SEED),
                established_at: now,
                expires_at: min_ratchet::pair_secret::pair_expires_at(now, u64::MAX),
                confirmed: false,
            },
        );
        let at = tokio::time::Instant::now();
        for key in [[1u8; 32], [2u8; 32]] {
            a.state
                .pairs
                .proofs
                .record_transfer(b.lxmf.hash, key, OPENED_SPK, at);
        }
        a.state.pairs.proofs.note_life(&b.lxmf.hash, at);
        let out = Capture::default();

        for _ in 0..2 {
            let (pair, wire) = opened_at_b(&a, &b, 1, now);
            hold_at_b(&mut b, &a, pair, &wire, &out).await;
        }
        let sent = std::mem::take(&mut *out.0.lock().unwrap());
        assert_eq!(sent.len(), 1, "one receipt per interval");
        let counts = b.metrics.snapshot();
        assert_eq!(
            (counts.pair_alive_sent, counts.pair_alive_throttled),
            (1, 1)
        );
        assert_eq!(counts.pair_ack_sent_single, 0, "no pair taken");
        let receipt = DataPacket::from_bytes(&sent[0]).unwrap();
        assert_eq!(receipt.context, min_packet::CONTEXT_PAIR_ACK);
        assert_eq!(
            receipt.encrypted_token,
            min_crypto::pair_envelope::pair_alive(&SEED, &OPENED_SPK).to_vec()
        );

        let from = TransportAddr::Tcp("127.0.0.1:1".parse().unwrap());
        let gate = PropagationGate::from_config(&crate::config::PropagationConfig::default());
        super::recv_data::on_nonlink_data(
            receipt,
            from,
            clock,
            &a.me,
            &a.lxmf,
            &None,
            &gate,
            &out,
            &a.sink,
            &mut a.state,
        )
        .await;
        let counts = a.metrics.snapshot();
        assert_eq!(
            (
                counts.pair_alive_taken,
                counts.pair_ack_confirmed,
                counts.pair_ack_unmatched
            ),
            (1, 0, 0)
        );
        assert!(a
            .state
            .pairs
            .registry
            .outbound_confirmed(&b.lxmf.hash, now)
            .is_none());
        assert!(
            a.state
                .pairs
                .proofs
                .stale_spks(at + crate::pair::proof::PAIR_PROOF_WAIT)
                .is_empty(),
            "two transfers past the wait with life, and no stale SPK"
        );
    }

    async fn release_at_b(b: &mut Side, a: &Side, wires: Vec<Vec<u8>>, out: &Capture) {
        let me = Arc::clone(&b.me);
        super::replay_held_inbound(
            Clock::real(),
            a.lxmf.hash,
            wires,
            &me,
            out,
            &b.sink,
            false,
            &mut b.state,
        )
        .await;
    }

    /// TASK-499: a held message released while the store is locked follows
    /// its siblings. Background delivery off: nothing kept it, so no
    /// `LxmfReceived` (the chat would show a message the disk lacks). On:
    /// spooled, so a content-less `BackgroundMessageSpooled` and no
    /// `LxmfReceived` with its text (TASK-428). The print is evidence that
    /// both arms ran, not a debug trace.
    #[allow(clippy::print_stdout)]
    #[tokio::test]
    async fn held_inbound_replay_honours_not_stored() {
        let now = Clock::real().unix_secs();
        let mut wrong = Vec::new();
        for background_delivery in [false, true] {
            let a = Side::new();
            let mut b = Side::new();
            b.knows(&a);
            b.state.store.lock();
            let wire = min_lxmf::build(&a.me, b.lxmf.hash, now as f64, b"held while locked");
            let me = Arc::clone(&b.me);
            super::replay_held_inbound(
                Clock::real(),
                a.lxmf.hash,
                vec![wire],
                &me,
                &Capture::default(),
                &b.sink,
                background_delivery,
                &mut b.state,
            )
            .await;
            let (mut received, mut spooled) = (0, 0);
            while let Ok(ev) = b._events.try_recv() {
                match ev {
                    NodeEvent::LxmfReceived { .. } => received += 1,
                    NodeEvent::BackgroundMessageSpooled { .. } => spooled += 1,
                    _ => {}
                }
            }
            let rows = b.state.store.spool_count().unwrap();
            println!(
                "background_delivery={background_delivery}: LxmfReceived={received} \
                 BackgroundMessageSpooled={spooled} spool rows={rows}"
            );
            let expected = if background_delivery {
                (0, 1, 1)
            } else {
                (0, 0, 0)
            };
            if (received, spooled, rows) != expected {
                wrong.push(background_delivery);
            }
        }
        assert!(
            wrong.is_empty(),
            "a held message released under a locked store was shown against \
             the store on background_delivery = {wrong:?}"
        );
    }

    #[tokio::test]
    async fn a_pair_held_with_its_message_is_taken_when_the_message_is_released() {
        let now = Clock::real().unix_secs();
        let a = Side::new();
        let mut b = Side::new();
        let out = Capture::default();
        let id = min_crypto::pair_envelope::pair_id(&SEED);

        let (pair, wire) = opened_at_b(&a, &b, 1, now);
        hold_at_b(&mut b, &a, pair, &wire, &out).await;
        assert_eq!(b.metrics.snapshot().pair_held, 1);
        assert!(b.state.pairs.registry.inbound(&id).is_none(), "not yet");

        b.knows(&a);
        release_at_b(&mut b, &a, vec![wire], &out).await;
        assert!(
            b.state.pairs.registry.inbound(&id).is_some(),
            "taken with its message"
        );
        let counts = b.metrics.snapshot();
        assert_eq!(counts.pair_ack_sent_single, 1);
        assert_eq!(counts.pair_refused_unverified, 0);
    }

    #[tokio::test]
    async fn a_held_pair_is_lost_when_its_own_message_does_not_verify_on_release() {
        let now = Clock::real().unix_secs();
        let a = Side::new();
        let mut b = Side::new();
        let out = Capture::default();
        let id = min_crypto::pair_envelope::pair_id(&SEED);

        // Another verified message of A is released; the pair's is not.
        let (pair, _its_wire) = opened_at_b(&a, &b, 1, now);
        hold_at_b(&mut b, &a, pair, b"the message it rode with", &out).await;
        b.knows(&a);
        let other = min_lxmf::build(&a.me, b.lxmf.hash, now as f64, b"another message");
        release_at_b(&mut b, &a, vec![other], &out).await;
        assert!(b.state.pairs.registry.inbound(&id).is_none());
        let counts = b.metrics.snapshot();
        assert_eq!(counts.pair_refused_unverified, 1, "counted as lost");
        assert_eq!(counts.pair_ack_sent_single, 0);

        // The pair's own message, signed by another key under A's address.
        let impostor = Side::new();
        let mut b = Side::new();
        let (pair, wire) = opened_at_b(&a, &b, 1, now);
        hold_at_b(&mut b, &a, pair, &wire, &out).await;
        b.state.paths.path_table.seed(
            a.lxmf.hash,
            min_path::PathEntry {
                public_identity: impostor.me.public(),
                hops: 1,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        release_at_b(&mut b, &a, vec![wire], &out).await;
        assert!(b.state.pairs.registry.inbound(&id).is_none());
        let counts = b.metrics.snapshot();
        assert_eq!(counts.pair_refused_unverified, 1);
        assert_eq!(counts.pair_ack_sent_single, 0);
    }

    #[tokio::test]
    async fn a_held_pair_goes_when_its_message_expires_unreleased() {
        let now = Clock::real().unix_secs();
        let a = Side::new();
        let mut b = Side::new();
        let out = Capture::default();

        let (pair, wire) = opened_at_b(&a, &b, 1, now);
        let at = tokio::time::Instant::now();
        let held = b.state.holds.awaiting_sender_bundle.hold(
            a.lxmf.hash,
            wire.clone(),
            at,
            crate::held_inbound::SenderKnowledge::Unknown,
        );
        assert_eq!(held, crate::held_inbound::HoldOutcome::Held, "scene");
        hold_at_b(&mut b, &a, pair, &wire, &out).await;

        let me = Arc::clone(&b.me);
        let later = at + crate::held_inbound::HELD_INBOUND_TTL;
        super::drive_held_inbound(
            Clock::real(),
            &me,
            &out,
            &b.sink,
            false,
            later,
            &mut b.state,
        )
        .await;
        assert!(
            b.state.holds.awaiting_sender_bundle.is_empty(),
            "scene: expired"
        );
        assert_eq!(b.metrics.snapshot().pair_refused_unverified, 1);
        assert!(
            b.state.pairs.intake.take_held(&a.lxmf.hash).is_empty(),
            "no pair left without its message"
        );
    }

    /// B's end of a Link A raised and proved itself on.
    fn upgraded_link_from(b: &mut Side, a: &Side, link_id: [u8; 16], key: [u8; 64]) {
        let now = std::time::Instant::now();
        let _ = b
            .state
            .link_registry
            .insert(crate::link::state::LinkSession {
                established_hops: None,
                link_id,
                derived_key: zeroize::Zeroizing::new([0x2B; 64]),
                role: crate::link::state::LinkRole::Responder,
                target_kind: crate::link::state::LinkTargetKind::Delivery,
                state: crate::link::state::LinkState::Active,
                activated_at: now,
                last_inbound: now,
                last_keepalive_sent: None,
                awaiting_reply_since: None,
                verified_identity: None,
                rtt: None,
                responder_lp_wire: None,
                source: None,
                pq: Default::default(),
                mtu: min_packet::RNS_MTU,
            });
        let registry = &mut b.state.link_registry;
        assert!(registry.set_upgrading(&link_id, crate::link::state::UpgradeStage::AwaitFin));
        assert!(registry.upgrade(
            &link_id,
            &key,
            min_ratchet::link_upgrade::VerifiedPeer {
                address: a.lxmf.hash,
                identity: a.me.public(),
            },
        ));
    }

    async fn reack_at_b(
        b: &mut Side,
        link_id: [u8; 16],
        peer: [u8; ADDRESS_LEN],
        clock: Clock,
        out: &Capture,
    ) {
        super::recv_pair::reack_on_link(link_id, peer, clock, out, &b.sink, &mut b.state).await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_acks_of_a_senders_pairs_are_repeated_over_its_link_once_per_interval() {
        let clock = Clock::virtual_paused(Clock::real().unix_ms());
        let now = clock.unix_secs();
        let a = Side::new();
        let mut b = Side::new();
        b.knows(&a);
        let out = Capture::default();
        let (pair, wire) = opened_at_b(&a, &b, 1, now);
        take_at_b_on(clock, &mut b, pair, &wire, &out).await;
        assert_eq!(b.metrics.snapshot().pair_ack_sent_single, 1);
        out.0.lock().unwrap().clear();

        const LINK: [u8; 16] = [0x7A; 16];
        const KEY: [u8; 64] = [0x3C; 64];
        upgraded_link_from(&mut b, &a, LINK, KEY);
        let peer = a.lxmf.hash;
        reack_at_b(&mut b, LINK, peer, clock, &out).await;
        assert!(
            out.0.lock().unwrap().is_empty(),
            "the transfer ack just went: the spacing holds the repeat back"
        );

        tokio::time::advance(std::time::Duration::from_millis(
            crate::pair::intake::PAIR_REACK_MIN_MS + 1,
        ))
        .await;
        reack_at_b(&mut b, LINK, peer, clock, &out).await;
        let sent = std::mem::take(&mut *out.0.lock().unwrap());
        assert_eq!(sent.len(), 1, "one live pair, one ack");
        let pkt = DataPacket::from_bytes(&sent[0]).unwrap();
        assert_eq!(pkt.context, min_packet::CONTEXT_PAIR_ACK);
        assert!(
            matches!(pkt.target, min_packet::DataTarget::Link(id) if id == LINK),
            "over A's Link"
        );
        let (_, plain) = min_crypto::open_link(
            &KEY,
            &LINK,
            crate::link::state::LinkRole::Responder.tx_dir(),
            pkt.context,
            &pkt.encrypted_token,
        )
        .unwrap();
        assert_eq!(plain, min_crypto::pair_envelope::pair_ack(&SEED).to_vec());
        assert_eq!(b.metrics.snapshot().pair_reack_sent_link, 1);

        reack_at_b(&mut b, LINK, peer, clock, &out).await;
        assert!(out.0.lock().unwrap().is_empty(), "once per interval");
    }
    /// B holds a live pair of `a`, never acked yet.
    fn pair_of_at_b(b: &mut Side, a: &Side, now: u64) {
        use min_ratchet::pair_registry::{InboundPair, SenderTrust};
        b.state.pairs.registry.accept_inbound(
            InboundPair {
                sender: a.lxmf.hash,
                seed: zeroize::Zeroizing::new(SEED),
                established_at: now,
                expires_at: now + min_ratchet::pair_secret::PAIR_LIFETIME_SECS,
                trust: SenderTrust::Contact,
                last_used: now,
            },
            now,
        );
    }

    /// B switched `link_id` and sent M4; `resends_left` copies remain.
    fn done_flight_at_b(
        b: &mut Side,
        link_id: [u8; 16],
        resends_left: u32,
        last_sent: std::time::Instant,
    ) {
        b.state.link_pq.flights.insert(
            link_id,
            crate::link::pq::Flight {
                started: last_sent,
                last_progress: last_sent,
                m1_len: 0,
                dest: None,
                needs_bundle: false,
                neighbour: None,
                stage: crate::link::pq::Stage::Done {
                    version: 1,
                    resends_left,
                    last_sent,
                },
            },
        );
    }

    /// The pair acks `out` holds on `link_id`.
    fn pair_acks_on(out: &Capture, link_id: [u8; 16]) -> usize {
        out.0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|bytes| DataPacket::from_bytes(bytes).ok())
            .filter(|pkt| {
                pkt.context == min_packet::CONTEXT_PAIR_ACK
                    && matches!(pkt.target, min_packet::DataTarget::Link(id) if id == link_id)
            })
            .count()
    }

    const SWITCHED: [u8; 16] = [0x7B; 16];

    /// TASK-170 §7.3: I's first Resource packet under `base'` ends B's M4
    /// resends as any packet does, and the acks go with it.
    #[tokio::test]
    async fn the_first_resource_packet_under_the_new_key_sends_the_acks() {
        let clock = Clock::real();
        let a = Side::new();
        let mut b = Side::new();
        let out = Capture::default();
        pair_of_at_b(&mut b, &a, clock.unix_secs());
        upgraded_link_from(&mut b, &a, SWITCHED, [0x3C; 64]);
        done_flight_at_b(
            &mut b,
            SWITCHED,
            min_ratchet::link_upgrade::LINK_PQ_DONE_RESENDS,
            std::time::Instant::now(),
        );
        let me = Arc::clone(&b.me);
        super::pq_upgrade::on_resource_outcome(
            SWITCHED,
            super::pq_upgrade::Phase::Upgraded,
            super::pq_upgrade::ResourceUpgrade {
                opened: true,
                quarantine_drops: 0,
                message: None,
                rx_failed: false,
                progressed: false,
            },
            clock,
            &me,
            &None,
            false,
            &out,
            &b.sink,
            &mut b.state,
        )
        .await;
        assert!(b.state.link_pq.flights.is_empty(), "the resends ended");
        assert_eq!(pair_acks_on(&out, SWITCHED), 1);
        assert_eq!(b.metrics.snapshot().pair_reack_sent_link, 1);
    }

    /// TASK-170 §7.3: I sent nothing under `base'` while B resent M4; the
    /// acks go with the end of the resends.
    #[tokio::test]
    async fn the_last_m4_resend_sends_the_acks_when_i_stayed_silent() {
        let clock = Clock::real();
        let a = Side::new();
        let mut b = Side::new();
        let out = Capture::default();
        pair_of_at_b(&mut b, &a, clock.unix_secs());
        upgraded_link_from(&mut b, &a, SWITCHED, [0x3C; 64]);
        let long_ago = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(60))
            .expect("the host is up a minute");
        done_flight_at_b(&mut b, SWITCHED, 0, long_ago);
        super::pq_upgrade::on_tick(Vec::new(), clock, &out, &b.sink, &mut b.state).await;
        assert!(b.state.link_pq.flights.is_empty(), "the resends ran out");
        assert_eq!(pair_acks_on(&out, SWITCHED), 1);
        assert_eq!(b.metrics.snapshot().pair_reack_sent_link, 1);
    }

    /// TASK-378: the end of an upgrade message's sender, reported by the
    /// Resource tick, fails the upgrade in that tick with its own reason —
    /// not a silence window later as a `Timeout`. The control is the same
    /// fresh flight on a tick that reports nothing: it lives on.
    #[tokio::test]
    async fn an_upgrade_sender_that_gave_up_fails_the_upgrade_at_once() {
        use crate::link::pq::{Flight, LinkPqFailure, Stage};
        const LINK: [u8; 16] = [0x7C; 16];
        let clock = Clock::real();
        let a = Side::new();
        let mut b = Side::new();
        let out = Capture::default();
        upgraded_link_from(&mut b, &a, LINK, [0x3D; 64]);
        let now = std::time::Instant::now();
        b.state.link_pq.flights.insert(
            LINK,
            Flight {
                started: now,
                last_progress: now,
                m1_len: 0,
                dest: None,
                needs_bundle: false,
                neighbour: None,
                stage: Stage::AwaitInit,
            },
        );
        super::pq_upgrade::on_tick(Vec::new(), clock, &out, &b.sink, &mut b.state).await;
        assert!(
            b.state.link_pq.flights.contains_key(&LINK),
            "a fresh flight outlives a quiet tick"
        );
        super::pq_upgrade::on_tick(
            vec![(LINK, LinkPqFailure::ResourceTx)],
            clock,
            &out,
            &b.sink,
            &mut b.state,
        )
        .await;
        assert!(b.state.link_pq.flights.is_empty(), "the upgrade failed");
        let m = b.metrics.snapshot();
        assert_eq!(
            (m.link_pq_failed_resource_tx, m.link_pq_failed_timeout),
            (1, 0)
        );
    }
}

/// TASK-170 §3.1, step 5f-4: the direct leg. A has B's prekey and no Link
/// to B, so the carrying envelope raises a classic Link and rides it as a
/// Resource once B proves it; B opens the message and the pair.
#[cfg(test)]
mod pair_carry_direct_tests {
    use super::delivery_tick_establish_tests::minimal_state;
    use super::*;
    use crate::pair::intake::split_opened;
    use min_ratchet::prekey_rotation::{
        LegacyEpochZero, OfflinePrekeyStore, PREKEY_ROTATION_PERIOD_SECS,
    };
    use min_store::erase::ChatMessage;
    use min_store::known_dest::{KnownDest, PeerPrekey};
    use min_transport::{try_parse_packet, IncomingPacket};
    use std::sync::Mutex;

    #[derive(Default)]
    struct Capture(Mutex<Vec<Vec<u8>>>);
    impl Capture {
        fn take(&self) -> Vec<Vec<u8>> {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }
    impl Transport for Capture {
        async fn broadcast(&self, bytes: Vec<u8>) -> usize {
            self.0.lock().unwrap().push(bytes);
            1
        }
        async fn broadcast_except(&self, _e: TransportAddr, bytes: Vec<u8>) -> usize {
            self.broadcast(bytes).await
        }
        async fn send_to(&self, _a: TransportAddr, bytes: Vec<u8>) -> std::io::Result<()> {
            self.broadcast(bytes).await;
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    /// What A's record of B's prekey holds.
    enum HeldPrekey {
        /// B's live slot.
        Live,
        /// Epoch 0 on B's identity key: an old record, or a seeded one.
        EpochZero,
        None,
    }

    struct Scene {
        alice: Arc<PrivateIdentity>,
        alice_dest: Destination,
        bob: PrivateIdentity,
        bob_dest: Destination,
        bob_prekeys: OfflinePrekeyStore,
        state: NodeLoopState,
        out: Capture,
        metrics: Arc<Metrics>,
        sink: Option<EventSink>,
        _events: mpsc::Receiver<NodeEvent>,
        /// TASK-354: the MTU B settled the Link on when it answered A's LR
        /// (`prove_at_a`); B's Resource end slices and counts parts by it.
        b_mtu: Option<u32>,
    }

    impl Scene {
        fn new() -> Self {
            let alice = PrivateIdentity::generate();
            let alice_dest =
                Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
            let bob = PrivateIdentity::generate();
            let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
            let bob_prekeys = OfflinePrekeyStore::new(Clock::real().unix_secs());
            let state = minimal_state(alice_dest.hash);
            let slot = bob_prekeys.current();
            state
                .store
                .known_dest_upsert(&KnownDest {
                    dest_hash: bob_dest.hash,
                    identity_pub: bob.public().hybrid_bytes().expect("hybrid"),
                    next_hop: None,
                    hops: 1,
                    last_seen_ms: 0,
                    prekey: Some(PeerPrekey {
                        x25519_pub: slot.x25519_pub,
                        mlkem_ek: slot.mlkem_ek.to_vec(),
                        valid_until: slot.valid_until,
                    }),
                })
                .expect("upsert");
            let metrics = Arc::new(Metrics::default());
            let (tx, events) = mpsc::channel::<NodeEvent>(64);
            Self {
                alice: Arc::new(alice),
                alice_dest,
                bob,
                bob_dest,
                bob_prekeys,
                state,
                out: Capture::default(),
                sink: Some(EventSink::test(tx).with_metrics(Arc::clone(&metrics))),
                metrics,
                _events: events,
                b_mtu: None,
            }
        }

        fn message(&self, text: &[u8]) -> Vec<u8> {
            let now = Clock::real().unix_secs_f64();
            min_lxmf::build(&self.alice, self.bob_dest.hash, now, text)
        }

        async fn send(&mut self, wire: &[u8]) {
            assert_eq!(self.send_outcome(wire).await, OpportunisticSend::Sent);
        }

        async fn send_outcome(&mut self, wire: &[u8]) -> OpportunisticSend {
            let state = &mut self.state;
            send_opportunistic(
                &self.out,
                &self.alice,
                self.bob_dest.hash,
                &self.bob.public(),
                wire,
                &mut state.holds.blocked_sends,
                &self.sink,
                &mut state.store,
                Clock::real().unix_ms_i64(),
                &mut MetaResourcePush::new(
                    &state.ratchet_registry,
                    &state.link_registry,
                    &mut state.resources.resource_links,
                    &mut state.pairs,
                    &mut state.rendezvous,
                ),
            )
            .await
        }

        /// A's record of B's prekey.
        fn hold_prekey(&self, held: HeldPrekey) {
            let prekey = match held {
                HeldPrekey::Live => {
                    let slot = self.bob_prekeys.current();
                    Some(PeerPrekey {
                        x25519_pub: slot.x25519_pub,
                        mlkem_ek: slot.mlkem_ek.to_vec(),
                        valid_until: slot.valid_until,
                    })
                }
                HeldPrekey::EpochZero => {
                    let (_, ek) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(
                        &self.bob.mlkem_derivation_seed(),
                    );
                    Some(PeerPrekey {
                        x25519_pub: self.bob.public().encryption_pub_bytes(),
                        mlkem_ek: ek.to_vec(),
                        valid_until: u64::MAX,
                    })
                }
                HeldPrekey::None => None,
            };
            self.state
                .store
                .known_dest_upsert(&KnownDest {
                    dest_hash: self.bob_dest.hash,
                    identity_pub: self.bob.public().hybrid_bytes().expect("hybrid"),
                    next_hop: None,
                    hops: 1,
                    last_seen_ms: 0,
                    prekey,
                })
                .expect("upsert");
        }

        /// A's pair to B, confirmed.
        fn confirm_pair(&mut self) {
            use min_crypto::pair_envelope::{pair_ack, PAIR_SEED_LEN};
            let seed = [0x5E; PAIR_SEED_LEN];
            let now = Clock::real().unix_secs();
            self.state.pairs.registry.start_outbound(
                self.bob_dest.hash,
                min_ratchet::pair_registry::OutboundPair {
                    seed: Zeroizing::new(seed),
                    established_at: now,
                    expires_at: min_ratchet::pair_secret::pair_expires_at(now, u64::MAX),
                    confirmed: false,
                },
            );
            assert!(self
                .state
                .pairs
                .registry
                .confirm_ack(&pair_ack(&seed))
                .is_some());
        }

        /// `signer` proves `frame` to A.
        fn prove(&mut self, frame: &[u8], signer: &PrivateIdentity) {
            let hash = min_packet::compute_packet_hash(frame).expect("hash");
            let proof = min_packet::ProofPacket::build(hash, min_packet::ProofKind::Packet, signer);
            super::recv::on_proof(proof, &self.sink, &mut self.state);
        }

        async fn release(&mut self) -> bool {
            super::release_bundle_wait(
                self.bob_dest.hash,
                &self.alice,
                &self.out,
                &self.sink,
                Clock::real().unix_ms_i64(),
                &mut self.state,
            )
            .await
        }

        /// Alice's group, Bob in it, and a path to Bob: the group send
        /// resolves members by it. The group id.
        fn group_with_bob(&mut self) -> Vec<u8> {
            let now = Clock::real().unix_ms_i64();
            let gid = self.invite_bob();
            let kp = crate::group::session::GroupRegistry::new()
                .handle_kp_request(&self.bob, self.alice_dest.hash, now)
                .expect("kp_req");
            self.state
                .group_registry
                .handle_kp_response(self.bob_dest.hash, &kp, &mut self.state.store)
                .expect("kp_resp")
                .expect("pending invite matched");
            self.state.paths.path_table.seed(
                self.bob_dest.hash,
                min_path::PathEntry {
                    public_identity: self.bob.public(),
                    hops: 1,
                    app_data: Vec::new(),
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
            gid
        }

        /// Alice's group with Bob invited, not joined. The group id.
        fn invite_bob(&mut self) -> Vec<u8> {
            self.state
                .group_registry
                .create_group(
                    &self.alice,
                    &[self.bob_dest.hash],
                    &mut self.state.store,
                    Clock::real().unix_ms_i64(),
                )
                .expect("create_group")
        }

        async fn send_group(&mut self, gid: &[u8], text: &[u8]) {
            handle_command(
                Clock::real(),
                NodeCommand::SendGroupMessage {
                    send_id: format!("s-{}", hex::encode(text)),
                    group_id: gid.to_vec(),
                    plaintext: text.to_vec(),
                },
                &self.alice,
                &self.alice_dest,
                &self.out,
                &self.sink,
                &PathfinderConfig::default(),
                &mut self.state,
            )
            .await;
        }

        fn wait_group_app(&mut self, gid: &[u8], body: &[u8]) {
            let payload = crate::pair::wait::WaitPayload::GroupApp {
                group_id: Arc::from(gid),
                msg_ts_ms: Clock::real().unix_ms_i64(),
                body: Arc::from(body),
            };
            self.state
                .pairs
                .wait
                .push(self.bob_dest.hash, payload, tokio::time::Instant::now())
                .expect("queued");
        }

        async fn drive_wait(&mut self, now: tokio::time::Instant) {
            super::drive_bundle_wait(
                &self.alice,
                &self.out,
                &self.sink,
                Clock::real().unix_ms_i64(),
                now,
                &mut self.state,
            )
            .await;
        }

        /// §7.3: the proof registry's tick at `now`.
        async fn judge(&mut self, now: tokio::time::Instant) {
            super::drive_proof_wait(
                &self.alice,
                &self.out,
                &self.sink,
                Clock::real().unix_ms_i64(),
                now,
                &mut self.state,
            )
            .await;
        }

        /// A runs a single packet `data` addressed to it.
        async fn take_single(&mut self, data: DataPacket) {
            let from = TransportAddr::Tcp("127.0.0.1:1".parse().unwrap());
            let gate = crate::propagation::PropagationGate::from_config(
                &crate::config::PropagationConfig::default(),
            );
            let sink = Capture::default();
            super::recv_data::on_nonlink_data(
                data,
                from,
                Clock::real(),
                &self.alice,
                &self.alice_dest,
                &None,
                &gate,
                &sink,
                &self.sink,
                &mut self.state,
            )
            .await;
        }

        /// B sends A a message, live, as a single packet.
        async fn bob_says(&mut self, text: &[u8]) {
            let now = Clock::real().unix_secs_f64();
            let wire = min_lxmf::build(&self.bob, self.alice_dest.hash, now, text);
            let token = seal_under_scene_pair(
                &mut self.state.pairs.registry,
                &self.alice.public(),
                &self.bob_dest.hash,
                &self.alice_dest.hash,
                &wire,
                Clock::real().unix_secs(),
            );
            let data = DataPacket::new(self.alice_dest.hash, token, min_packet::CONTEXT_NONE);
            self.take_single(data).await;
        }

        /// TASK-220: B names group messages it cannot open, as a single
        /// packet to A; what A sends in answer on the Link lands in `out`.
        /// A's proof of the NACK packet is taken off: B's Link end reads
        /// only Link data.
        async fn bob_nacks(&mut self, nack: &min_lxmf::GroupNack) {
            let now = Clock::real().unix_secs_f64();
            let wire = min_lxmf::build_group_nack(&self.bob, self.alice_dest.hash, now, nack)
                .expect("build");
            let token = seal_under_scene_pair(
                &mut self.state.pairs.registry,
                &self.alice.public(),
                &self.bob_dest.hash,
                &self.alice_dest.hash,
                &wire,
                Clock::real().unix_secs(),
            );
            let data = DataPacket::new(self.alice_dest.hash, token, min_packet::CONTEXT_NONE);
            let from = TransportAddr::Tcp("127.0.0.1:1".parse().unwrap());
            let gate = crate::propagation::PropagationGate::from_config(
                &crate::config::PropagationConfig::default(),
            );
            super::recv_data::on_nonlink_data(
                data,
                from,
                Clock::real(),
                &self.alice,
                &self.alice_dest,
                &None,
                &gate,
                &self.out,
                &self.sink,
                &mut self.state,
            )
            .await;
            let link_data: Vec<Vec<u8>> = self
                .out
                .take()
                .into_iter()
                .filter(|frame| DataPacket::from_bytes(frame).is_ok())
                .collect();
            self.out.0.lock().unwrap().extend(link_data);
        }

        /// B acks the pair A holds pending to it.
        async fn bob_acks(&mut self) {
            let now = Clock::real().unix_secs();
            let seed = self
                .state
                .pairs
                .registry
                .outbound_pending(&self.bob_dest.hash, now)
                .expect("a pending pair")
                .seed
                .clone();
            let ack = min_crypto::pair_envelope::pair_ack(&seed);
            let data = DataPacket::new(
                self.alice_dest.hash,
                ack.to_vec(),
                min_packet::CONTEXT_PAIR_ACK,
            );
            self.take_single(data).await;
        }

        /// B's announce stamped `secs`, as A's receive path takes it.
        async fn bob_announces(&mut self, secs: u64, tag: u8) {
            self.bob_announce_copy(secs, tag, 0, false).await;
        }

        /// One copy of B's announce with the fields nobody signs: B's own
        /// (`hops` 0, not relayed), or one a node relayed.
        async fn bob_announce_copy(&mut self, secs: u64, tag: u8, hops: u8, relayed: bool) {
            let mut random = [tag; 10];
            random[5..].copy_from_slice(&secs.to_be_bytes()[3..]);
            let mut announce =
                min_packet::AnnouncePacket::build(&self.bob, &self.bob_dest, random, b"bob");
            announce.hops = hops;
            announce.relayed = relayed;
            let config = crate::config::Config::default();
            let from = TransportAddr::Tcp("127.0.0.1:1".parse().unwrap());
            super::recv_announce::on_announce(
                announce,
                from,
                Clock::real(),
                &config,
                DeliveryPolicy::from_config(&config.outbox),
                &self.alice,
                &self.alice_dest,
                &self.out,
                &self.sink,
                &mut self.state,
            )
            .await;
            assert_eq!(
                self.state
                    .paths
                    .path_table
                    .emitted(&self.bob_dest.hash)
                    .map(|s| s >= secs),
                Some(true),
                "scene: A took the announce"
            );
        }

        /// B sends a frame on a Link of A's, upgraded to B or classic.
        async fn bob_frame_on_link(&mut self, upgraded: bool) {
            let link_id = [0x4C; 16];
            let key = [0x7E; 64];
            let mut pq = crate::link::state::LinkPq::default();
            if upgraded {
                pq.security = crate::link::state::LinkSecurity::Upgraded(Box::new(
                    min_ratchet::link_upgrade::VerifiedPeer {
                        address: self.bob_dest.hash,
                        identity: self.bob.public(),
                    },
                ));
            }
            let now = std::time::Instant::now();
            let evicted = self
                .state
                .link_registry
                .insert(crate::link::state::LinkSession {
                    established_hops: None,
                    link_id,
                    derived_key: Zeroizing::new(key),
                    role: crate::link::state::LinkRole::Initiator,
                    target_kind: crate::link::state::LinkTargetKind::Delivery,
                    state: crate::link::state::LinkState::Active,
                    activated_at: now,
                    last_inbound: now,
                    last_keepalive_sent: None,
                    awaiting_reply_since: None,
                    verified_identity: None,
                    rtt: Some(0.05),
                    responder_lp_wire: None,
                    source: None,
                    pq,
                    mtu: min_packet::RNS_MTU,
                });
            assert!(evicted.is_none(), "scene: the only Link");
            let dir = crate::link::state::LinkRole::Responder.tx_dir();
            let sealed =
                min_crypto::seal_link(&key, &link_id, dir, min_packet::CONTEXT_NONE, 0, b"frame");
            let data = DataPacket::new_for_link(link_id, sealed, min_packet::CONTEXT_NONE);
            let config = crate::config::Config::default();
            let gate = crate::propagation::PropagationGate::from_config(&config.propagation);
            let mut own_prekeys = OfflinePrekeyStore::new(Clock::real().unix_secs());
            super::recv_data::on_link_data(
                data,
                TransportAddr::Tcp("127.0.0.1:1".parse().unwrap()),
                Clock::real(),
                &config,
                &self.alice,
                &self.alice_dest,
                &None,
                &mut own_prekeys,
                &gate,
                &self.out,
                &self.sink,
                &mut self.state,
            )
            .await;
        }

        /// A relays a channel post `wire` to B, as the roster owner does.
        async fn relay(&mut self, wire: &[u8]) {
            let state = &mut self.state;
            super::send_relay_copies(
                vec![super::RelayCopy {
                    dest: self.bob_dest.hash,
                    identity: self.bob.public(),
                    wire: wire.to_vec(),
                }],
                &self.alice,
                &self.out,
                &self.sink,
                Clock::real().unix_ms_i64(),
                &mut state.store,
                &mut state.holds.blocked_sends,
                &mut MetaResourcePush::new(
                    &state.ratchet_registry,
                    &state.link_registry,
                    &mut state.resources.resource_links,
                    &mut state.pairs,
                    &mut state.rendezvous,
                ),
            )
            .await;
        }

        /// A's path to B, so a send that reads B's key from it goes.
        fn seed_bob_path(&mut self) {
            self.state.paths.path_table.seed(
                self.bob_dest.hash,
                min_path::PathEntry {
                    public_identity: self.bob.public(),
                    hops: 1,
                    app_data: Vec::new(),
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
        }

        async fn command(&mut self, cmd: NodeCommand) {
            handle_command(
                Clock::real(),
                cmd,
                &self.alice,
                &self.alice_dest,
                &self.out,
                &self.sink,
                &PathfinderConfig::default(),
                &mut self.state,
            )
            .await;
        }

        /// A group message to B under the confirmed pair, sent: the group.
        async fn group_message_under_the_pair(&mut self) -> Vec<u8> {
            let gid = self.group_with_bob();
            self.confirm_pair();
            self.send_group(&gid, b"hi").await;
            assert_eq!(self.out.take().len(), 1, "one packet");
            assert_eq!(self.state.pairs.proofs.unproven(&self.bob_dest.hash), 1);
            gid
        }

        /// B answers the LR in `frames`; A takes B's proof. B's end of the
        /// Link: its id and key.
        async fn prove_at_a(&mut self, frames: &[Vec<u8>]) -> ([u8; 16], [u8; 64]) {
            let [frame] = frames else {
                panic!("one frame, the LR: {}", frames.len())
            };
            let Some(IncomingPacket::LinkRequest(lr)) = try_parse_packet(frame) else {
                panic!("an LR")
            };
            assert_eq!(lr.destination_hash, self.bob_dest.hash, "to B");
            let at_b = Capture::default();
            let mut b_links = LinkRegistry::new();
            let from = TransportAddr::Tcp("127.0.0.1:1".parse().unwrap());
            let link_id = crate::handlers::handle_incoming_link_request(
                Clock::real(),
                &lr,
                &self.bob,
                &self.bob_dest,
                None,
                &at_b,
                from,
                &mut b_links,
            )
            .await
            .expect("B takes the LR")
            .link_id;
            let b_key = b_links.derived_key(&link_id).expect("B's session");
            self.b_mtu = Some(b_links.mtu(&link_id));
            let [lp] = &at_b.take()[..] else {
                panic!("one LP")
            };
            let Some(IncomingPacket::LinkProof(lp)) = try_parse_packet(lp) else {
                panic!("an LP")
            };
            super::recv_link_proof::on_link_proof(
                lp,
                from,
                Clock::real(),
                &Arc::clone(&self.alice),
                &self.alice_dest,
                &self.out,
                &self.sink,
                &mut self.state,
            )
            .await;
            (link_id, *b_key)
        }

        /// B runs the Resources A sent on `link_id` to their end; what B
        /// assembled, in order.
        fn assemble_at_b(&mut self, link_id: [u8; 16], b_key: [u8; 64]) -> Vec<Vec<u8>> {
            let mut rx = ResourceLinkContext::new(
                b_key,
                link_id,
                crate::events::LinkRole::Responder,
                self.b_mtu.expect("B answered the LR (`prove_at_a`)"),
            );
            let mut assembled = Vec::new();
            let mut pending = self.out.take();
            for _round in 0..256 {
                if pending.is_empty() {
                    break;
                }
                let mut next = Vec::new();
                for frame in pending.drain(..) {
                    let pkt = DataPacket::from_bytes(&frame).expect("Data");
                    let out = rx.on_link_packet(pkt.context, &pkt.encrypted_token, 1.0);
                    assembled.extend(out.completed_lxmf);
                    for (ctx, payload) in out.sends {
                        let tx = self
                            .state
                            .resources
                            .resource_links
                            .get_mut(&link_id)
                            .expect("A's end");
                        let back = tx.on_link_packet(ctx, &payload, 1.0);
                        for (c, p) in back.sends {
                            next.push(DataPacket::new_for_link(link_id, p, c).to_bytes());
                        }
                    }
                }
                pending = next;
            }
            assembled
        }

        /// B opens a carrying envelope: the message and the pair's seed id.
        fn open_at_b(&self, envelope: &[u8]) -> (Vec<u8>, [u8; 8]) {
            let (legacy_dk, _) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(
                &self.bob.mlkem_derivation_seed(),
            );
            let legacy = LegacyEpochZero {
                me: &self.bob,
                mlkem_dk: &legacy_dk,
            };
            let mut opened = self
                .bob_prekeys
                .open_offline_envelope(legacy, envelope)
                .expect("B opens the carrying envelope");
            // TASK-798: a mailbox envelope names the mailbox; B reads it as
            // its own, as `recv_resource` does.
            if min_ratchet::offline_envelope::is_mailbox_version(envelope[1]) {
                opened.dest_hash = self.bob_dest.hash;
            }
            let (lxmf, pair) = split_opened(opened).expect("a pair body");
            (lxmf, pair.expect("carried").transfer.pair_id())
        }
    }

    #[tokio::test]
    async fn the_envelopes_ride_a_classic_link_raised_to_b() {
        let mut scene = Scene::new();
        let first = scene.message(b"first");
        let second = scene.message(b"second");
        scene.send(&first).await;
        let lr = scene.out.take();
        scene.send(&second).await;
        assert!(
            scene.out.take().is_empty(),
            "the second waits for the same Link"
        );
        let (link_id, b_key) = scene.prove_at_a(&lr).await;
        assert!(
            scene.state.link_registry.verified_peer(&link_id).is_none(),
            "the Link stays classic"
        );
        let assembled = scene.assemble_at_b(link_id, b_key);
        assert_eq!(assembled.len(), 2, "both envelopes arrived");
        let now = Clock::real().unix_secs();
        let seed = scene
            .state
            .pairs
            .registry
            .outbound_pending(&scene.bob_dest.hash, now)
            .expect("A holds the pair")
            .seed
            .clone();
        let id = min_crypto::pair_envelope::pair_id(&seed);
        for (envelope, wire) in assembled.iter().zip([&first, &second]) {
            assert_eq!(scene.open_at_b(envelope), (wire.clone(), id));
        }
        let m = scene.metrics.snapshot();
        assert_eq!(
            (
                m.pair_carry_link_raised,
                m.pair_carry_sent_direct,
                m.pair_carry_lost
            ),
            (1, 2, 0)
        );

        let third = scene.message(b"third");
        scene.send(&third).await;
        let again = scene.assemble_at_b(link_id, b_key);
        assert_eq!(again.len(), 1, "the proved Link carries the next one");
        assert_eq!(scene.open_at_b(&again[0]).0, third);
        assert_eq!(scene.metrics.snapshot().pair_carry_link_raised, 1);
    }

    /// TASK-604: for a pair with a rendezvous secret the Link that carries
    /// the envelope is asked on the pair's address, after a path request
    /// for it; B's own address is not on the air.
    #[tokio::test]
    async fn the_carrying_link_of_a_pair_with_a_secret_names_its_rendezvous_address() {
        let mut scene = Scene::new();
        scene.state.rendezvous.set(
            scene.bob_dest.hash,
            zeroize::Zeroizing::new([0x5A; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN]),
        );
        let dial = scene
            .state
            .rendezvous
            .dial(&scene.bob_dest.hash)
            .expect("the pair has a secret");
        let message = scene.message(b"first");
        scene.send(&message).await;
        let frames = scene.out.take();
        let [path_request, lr] = &frames[..] else {
            panic!("a path request, then the LR: {}", frames.len())
        };
        let Some(IncomingPacket::PathRequest(pr)) = try_parse_packet(path_request) else {
            panic!("a path request")
        };
        assert_eq!(pr.target_hash, dial.addr);
        let Some(IncomingPacket::LinkRequest(lr)) = try_parse_packet(lr) else {
            panic!("an LR")
        };
        assert_eq!(lr.destination_hash, dial.addr, "to the pair's address");
        assert_ne!(dial.addr, scene.bob_dest.hash);
        assert_eq!(scene.metrics.snapshot().pair_carry_link_raised, 1);
    }

    /// §8: a carrying envelope no leg takes is lost and counted; nothing
    /// falls back to a classic envelope on the wire.
    #[tokio::test]
    async fn a_carrying_envelope_past_the_link_queue_is_dropped() {
        let mut scene = Scene::new();
        for n in 0..crate::pair::carry::CARRY_ENVELOPES_PER_PEER {
            let wire = scene.message(format!("{n}").as_bytes());
            scene.send(&wire).await;
        }
        assert_eq!(scene.out.take().len(), 1, "one Link request");
        let wire = scene.message(b"one too many");
        assert_eq!(scene.send_outcome(&wire).await, OpportunisticSend::Dropped);
        assert!(scene.out.take().is_empty(), "nothing on the wire");
        assert_eq!(scene.metrics.snapshot().pair_carry_lost, 1);
    }

    /// TASK-256: past `CARRY_LINKS_MAX` Links being raised, a carrying
    /// envelope waits for a slot instead of being lost; the tick that frees
    /// one raises its Link, and the envelope rides it to B.
    #[tokio::test(start_paused = true)]
    async fn past_the_link_cap_a_carrying_envelope_waits_for_a_slot() {
        let mut scene = Scene::new();
        for n in 0..crate::pair::carry::CARRY_LINKS_MAX {
            let peer = PrivateIdentity::generate();
            let dest = [n as u8; ADDRESS_LEN];
            let built =
                crate::link::initiator::build_direct_link_request(dest, peer.public().to_bytes());
            assert!(scene.state.pairs.carry.raise(
                dest,
                built.pending,
                Vec::new(),
                tokio::time::Instant::now(),
            ));
        }
        let wire = scene.message(b"past the cap");
        scene.send(&wire).await;
        assert!(scene.out.take().is_empty(), "no slot, no Link request yet");
        assert_eq!(scene.metrics.snapshot().pair_carry_lost, 0);

        tokio::time::advance(crate::pair::carry::CARRY_LINK_PROOF_WAIT).await;
        path_retry(&mut scene).await;
        let to_b: Vec<Vec<u8>> = scene
            .out
            .take()
            .into_iter()
            .filter(|frame| {
                matches!(try_parse_packet(frame),
                    Some(IncomingPacket::LinkRequest(lr)) if lr.destination_hash == scene.bob_dest.hash)
            })
            .collect();
        let (link_id, b_key) = scene.prove_at_a(&to_b).await;
        let assembled = scene.assemble_at_b(link_id, b_key);
        assert_eq!(assembled.len(), 1, "the waiting envelope rode the Link");
        assert_eq!(scene.open_at_b(&assembled[0]).0, wire);
        let m = scene.metrics.snapshot();
        assert_eq!(
            (
                m.pair_carry_waiting,
                m.pair_carry_sent_direct,
                m.pair_carry_lost
            ),
            (1, 1, crate::pair::carry::CARRY_LINKS_MAX as u64),
            "only the placeholders, expired with no node, are lost"
        );
    }

    async fn path_retry(scene: &mut Scene) {
        path_retry_with(scene, &Config::default()).await;
    }

    async fn path_retry_with(scene: &mut Scene, config: &Config) {
        super::path_retry::on_path_retry(
            Clock::real(),
            config,
            &Arc::clone(&scene.alice),
            &scene.alice_dest,
            &scene.out,
            &scene.sink,
            &PathfinderConfig::default(),
            &mut scene.state,
        )
        .await;
        // TASK-279: and the stamp arm the loop runs once the stamps are worked.
        super::stamp_work::finish_all(
            Clock::real(),
            &scene.alice_dest,
            &scene.out,
            &scene.sink,
            &mut scene.state,
        )
        .await;
    }

    /// The path-retry tick drops a Link that got no proof in time, with its
    /// envelopes, and forgets a proved one that is gone.
    #[tokio::test(start_paused = true)]
    async fn the_tick_drops_an_unproved_link_and_forgets_a_gone_one() {
        let mut scene = Scene::new();
        let first = scene.message(b"first");
        scene.send(&first).await;
        let second = scene.message(b"second");
        scene.send(&second).await;
        let lr = scene.out.take();
        tokio::time::advance(crate::pair::carry::CARRY_LINK_PROOF_WAIT).await;
        path_retry(&mut scene).await;
        assert_eq!(scene.metrics.snapshot().pair_carry_lost, 2);
        let (link_id, _) = scene.prove_at_a(&lr).await;
        assert!(
            scene.state.link_registry.get(&link_id).is_none(),
            "a late proof finds nothing to carry"
        );

        let third = scene.message(b"third");
        scene.send(&third).await;
        let lr = scene.out.take();
        let (link_id, _) = scene.prove_at_a(&lr).await;
        scene.out.take();
        assert_eq!(
            scene.state.pairs.carry.open_link(&scene.bob_dest.hash),
            Some(link_id)
        );
        scene.state.link_registry.close(&link_id);
        path_retry(&mut scene).await;
        assert_eq!(
            scene.state.pairs.carry.open_link(&scene.bob_dest.hash),
            None
        );
        assert_eq!(scene.metrics.snapshot().pair_carry_link_raised, 2);
    }

    /// A storage node Alice knows by its bound key, configured as hers.
    fn storage_node(scene: &mut Scene) -> (Config, [u8; ADDRESS_LEN]) {
        let node = PrivateIdentity::generate();
        let node_dest = Destination::single_input(&node.public(), "lxmf", &["propagation"])
            .unwrap()
            .hash;
        scene.state.paths.path_table.record(
            &min_packet::AnnouncePacket {
                destination_hash: node_dest,
                public_key: node.public().to_bytes(),
                name_hash: [0u8; 10],
                random_hash: [0u8; 10],
                signature: [0u8; 64],
                app_data: Vec::new(),
                hops: 1,
                relayed: false,
                is_path_response: false,
            },
            node.public(),
        );
        scene
            .state
            .store
            .known_dest_upsert(&KnownDest {
                dest_hash: node_dest,
                identity_pub: node.public().hybrid_bytes().expect("hybrid"),
                next_hop: None,
                hops: 1,
                last_seen_ms: 0,
                prekey: None,
            })
            .expect("upsert");
        let mut config = Config::default();
        config.propagation.node_dest_hex = Some(hex::encode(node_dest));
        config.propagation.stamp_cost = 0;
        (config, node_dest)
    }

    /// A direct Link that got no proof hands its envelopes to the storage
    /// node: one post-quantum client leg to the node holds them, each the
    /// stamped body of the envelope sealed once, and B opens it.
    ///
    /// TASK-798: the pair has a meeting secret, so the envelopes are filed
    /// under its mailbox (`ver=8` once stamped), and the leg pays with the
    /// stamp under a throwaway identity.
    #[tokio::test(start_paused = true)]
    async fn without_a_proof_the_envelopes_go_to_the_storage_node() {
        let mut scene = Scene::new();
        scene.state.rendezvous.set(
            scene.bob_dest.hash,
            zeroize::Zeroizing::new([0x5A; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN]),
        );
        let mailbox = scene
            .state
            .rendezvous
            .mailbox_to(&scene.bob_dest.hash)
            .expect("the pair has a mailbox");
        let (config, node_dest) = storage_node(&mut scene);
        let first = scene.message(b"first");
        scene.send(&first).await;
        let second = scene.message(b"second");
        scene.send(&second).await;
        scene.out.take();
        tokio::time::advance(crate::pair::carry::CARRY_LINK_PROOF_WAIT).await;
        path_retry_with(&mut scene, &config).await;

        let [lr] = &scene.out.take()[..] else {
            panic!("one LR, to the node")
        };
        let Some(IncomingPacket::LinkRequest(lr)) = try_parse_packet(lr) else {
            panic!("an LR")
        };
        assert_eq!(lr.destination_hash, node_dest);
        let [link_id] = &scene.state.client_legs.link_ids()[..] else {
            panic!("one client leg")
        };
        let Some(crate::client_channel::ClientLeg::Carry {
            dest,
            envelopes,
            unnamed,
        }) = scene.state.client_legs.take(link_id)
        else {
            panic!("a carry leg")
        };
        assert_eq!(dest, scene.bob_dest.hash);
        assert!(unnamed, "a stamped carry shows no name to the node");
        assert_eq!(envelopes.len(), 2);
        for (envelope, wire) in envelopes.iter().zip([&first, &second]) {
            assert_eq!(
                envelope[1],
                min_ratchet::offline_envelope::OFFLINE_ENVELOPE_VER_MAILBOX_STAMPED
            );
            let outer = min_ratchet::offline_envelope::parse_offline_envelope(envelope)
                .expect("an envelope");
            assert_eq!(outer.dest_hash, mailbox, "filed under the mailbox");
            assert_eq!(&scene.open_at_b(envelope).0, wire);
        }
        assert_eq!(scene.metrics.snapshot().pair_carry_lost, 0);
    }

    /// TASK-798: with no meeting secret the envelopes name B's permanent
    /// address, and they do not go to the storage node: it would learn
    /// whose mail it holds. They are counted lost; no Link to the node.
    #[tokio::test(start_paused = true)]
    async fn without_a_mailbox_the_envelopes_do_not_go_to_the_storage_node() {
        let mut scene = Scene::new();
        let (config, _) = storage_node(&mut scene);
        let first = scene.message(b"first");
        scene.send(&first).await;
        scene.out.take();
        tokio::time::advance(crate::pair::carry::CARRY_LINK_PROOF_WAIT).await;
        path_retry_with(&mut scene, &config).await;

        assert!(
            scene.out.take().is_empty(),
            "nothing on the air to the node"
        );
        assert!(
            scene.state.client_legs.link_ids().is_empty(),
            "no client leg"
        );
        assert_eq!(scene.metrics.snapshot().pair_carry_lost, 1);
    }

    /// TASK-798 AC#2: a hidden B pulls only the mailboxes its own meeting
    /// secrets give (`Rendezvous::own_mailboxes`, what its sync asks the
    /// node for), never its permanent address. The envelope A carried to the
    /// node lies under one of them, and B opens it with its prekey alone.
    #[tokio::test(start_paused = true)]
    async fn a_hidden_b_pulls_the_carried_envelope_by_its_mailbox() {
        let secret = [0x5A; min_crypto::rendezvous::RENDEZVOUS_SECRET_LEN];
        let mut scene = Scene::new();
        scene
            .state
            .rendezvous
            .set(scene.bob_dest.hash, zeroize::Zeroizing::new(secret));
        let mut bob_rendezvous =
            crate::rendezvous::Rendezvous::new(scene.bob_dest.hash, Clock::real());
        bob_rendezvous.set(scene.alice_dest.hash, zeroize::Zeroizing::new(secret));
        let pulled = bob_rendezvous.own_mailboxes();
        assert!(
            !pulled.contains(&scene.bob_dest.hash),
            "control: B's sync does not name its permanent address"
        );
        let (config, _) = storage_node(&mut scene);
        let wire = scene.message(b"carried");
        scene.send(&wire).await;
        scene.out.take();
        tokio::time::advance(crate::pair::carry::CARRY_LINK_PROOF_WAIT).await;
        path_retry_with(&mut scene, &config).await;

        let [link_id] = &scene.state.client_legs.link_ids()[..] else {
            panic!("one client leg, to the node")
        };
        let Some(crate::client_channel::ClientLeg::Carry { envelopes, .. }) =
            scene.state.client_legs.take(link_id)
        else {
            panic!("a carry leg")
        };
        let [envelope] = &envelopes[..] else {
            panic!("one envelope carried")
        };
        let outer =
            min_ratchet::offline_envelope::parse_offline_envelope(envelope).expect("an envelope");
        assert!(
            pulled.contains(&outer.dest_hash),
            "the envelope lies under a mailbox B pulls"
        );
        assert_eq!(&scene.open_at_b(envelope).0, &wire);
    }

    /// Once the node's Link is up, the carry leg sends each envelope on it as
    /// a Resource. B's end stands in for the node's.
    #[tokio::test]
    async fn an_upgraded_carry_leg_sends_its_envelopes() {
        let mut scene = Scene::new();
        let first = scene.message(b"first");
        scene.send(&first).await;
        let lr = scene.out.take();
        let (link_id, b_key) = scene.prove_at_a(&lr).await;
        assert_eq!(scene.assemble_at_b(link_id, b_key).len(), 1);

        let second = scene.message(b"second");
        scene.state.pairs.carry.forget_open(&scene.bob_dest.hash);
        let envelope = {
            let now = Clock::real().unix_secs();
            let prekey = scene
                .state
                .store
                .known_dest_prekey(scene.bob_dest.hash)
                .unwrap();
            let target = crate::pair::send::SealTarget {
                dest: scene.bob_dest.hash,
                identity: &scene.bob.public(),
                prekey: prekey.as_ref(),
                mailbox: None,
            };
            match crate::pair::send::seal_for_peer(
                &scene.alice,
                &target,
                &mut scene.state.pairs.registry,
                &second,
                now,
            ) {
                crate::pair::send::PeerSeal::Envelope(envelope) => envelope,
                _ => panic!("a carrying envelope"),
            }
        };
        scene.state.client_legs.hold(
            link_id,
            crate::client_channel::ClientLeg::Carry {
                dest: scene.bob_dest.hash,
                envelopes: vec![envelope],
                unnamed: false,
            },
        );
        super::client_channel::on_upgraded(
            link_id,
            Clock::real(),
            &scene.out,
            &scene.sink,
            &mut scene.state,
        )
        .await;
        let assembled = scene.assemble_at_b(link_id, b_key);
        assert_eq!(assembled.len(), 1);
        assert_eq!(scene.open_at_b(&assembled[0]).0, second);
        assert_eq!(scene.metrics.snapshot().pair_carry_sent_node, 1);
    }

    /// TASK-170 §3.0: the sync leg pushes this node's own bundle onto the
    /// storage node once per prekey; the next sync to the same node pushes
    /// nothing, a new prekey goes again. B's end stands in for the node's.
    /// TASK-827: the push waits for the node's yes to the list request, and
    /// only the node's proof marks it held, on disk, so a rebuild of the
    /// same epoch (an app start) pushes nothing either.
    #[tokio::test]
    async fn a_sync_leg_pushes_the_own_bundle_once_per_part_b() {
        let mut scene = Scene::new();
        let first = scene.message(b"first");
        scene.send(&first).await;
        let lr = scene.out.take();
        let (link_id, b_key) = scene.prove_at_a(&lr).await;
        assert_eq!(scene.assemble_at_b(link_id, b_key).len(), 1, "the carry");

        let mut own_prekeys = OfflinePrekeyStore::new(Clock::real().unix_secs());
        let own =
            crate::bundle_relay::OwnCached::build(&scene.alice, &scene.alice_dest, &own_prekeys);
        scene.state.bundles.bundle_relay.own = Some(own.clone());
        let node = scene.bob_dest.hash;
        // A sync leg up to the node's yes: the list request, then what the
        // yes does with the push (`advance_sync_response`).
        async fn sync_and_yes(scene: &mut Scene, link_id: [u8; 16], node: [u8; ADDRESS_LEN]) {
            scene.state.propagation.sync_links.clear();
            scene.state.client_legs.hold(
                link_id,
                crate::client_channel::ClientLeg::Sync {
                    my_dest: scene.alice_dest.hash,
                    node,
                    response_wait: std::time::Duration::from_secs(30),
                    unnamed: false,
                },
            );
            super::client_channel::on_upgraded(
                link_id,
                Clock::real(),
                &scene.out,
                &scene.sink,
                &mut scene.state,
            )
            .await;
            super::client_channel::push_owed_bundle(
                link_id,
                &scene.out,
                &scene.sink,
                &mut scene.state,
            )
            .await;
        }

        scene.state.propagation.sync_links.clear();
        scene.state.client_legs.hold(
            link_id,
            crate::client_channel::ClientLeg::Sync {
                my_dest: scene.alice_dest.hash,
                node,
                response_wait: std::time::Duration::from_secs(30),
                unnamed: false,
            },
        );
        super::client_channel::on_upgraded(
            link_id,
            Clock::real(),
            &scene.out,
            &scene.sink,
            &mut scene.state,
        )
        .await;
        assert!(
            scene.assemble_at_b(link_id, b_key).is_empty(),
            "the push waits for the node's yes"
        );
        assert_eq!(
            scene.state.bundles.bundle_relay.sync_link,
            Some(link_id),
            "the node is asked on this Link"
        );
        super::client_channel::push_owed_bundle(link_id, &scene.out, &scene.sink, &mut scene.state)
            .await;
        assert_eq!(scene.assemble_at_b(link_id, b_key), vec![own.wire.clone()]);
        assert!(super::client_channel::on_own_bundle_proved(
            &own.push_token(&node),
            &mut scene.state
        ));
        assert_eq!(
            scene
                .state
                .store
                .own_bundle_pushed(&node)
                .unwrap()
                .map(|mark| mark.spk),
            Some(own.spk())
        );

        sync_and_yes(&mut scene, link_id, node).await;
        assert!(
            scene.assemble_at_b(link_id, b_key).is_empty(),
            "the node holds this prekey"
        );

        scene.state.bundles.bundle_relay.own = Some(crate::bundle_relay::OwnCached::build(
            &scene.alice,
            &scene.alice_dest,
            &own_prekeys,
        ));
        sync_and_yes(&mut scene, link_id, node).await;
        assert!(
            scene.assemble_at_b(link_id, b_key).is_empty(),
            "a rebuild of the same epoch, as at an app start"
        );

        own_prekeys.rotate_if_due(Clock::real().unix_secs() + PREKEY_ROTATION_PERIOD_SECS);
        let rotated =
            crate::bundle_relay::OwnCached::build(&scene.alice, &scene.alice_dest, &own_prekeys);
        scene.state.bundles.bundle_relay.own = Some(rotated.clone());
        sync_and_yes(&mut scene, link_id, node).await;
        assert_eq!(scene.assemble_at_b(link_id, b_key), vec![rotated.wire]);
    }

    /// A carry leg whose Link to the node never became post-quantum counts
    /// its envelopes lost.
    #[tokio::test]
    async fn a_carry_leg_that_fails_its_upgrade_counts_its_envelopes_lost() {
        let mut scene = Scene::new();
        let link_id = [0x5C; 16];
        scene.state.client_legs.hold(
            link_id,
            crate::client_channel::ClientLeg::Carry {
                dest: scene.bob_dest.hash,
                envelopes: vec![vec![1], vec![2]],
                unnamed: false,
            },
        );
        super::client_channel::note_failure(
            link_id,
            crate::link::pq::LinkPqFailure::Timeout,
            &scene.sink,
            &mut scene.state,
        );
        assert!(scene.state.client_legs.is_empty());
        assert_eq!(scene.metrics.snapshot().pair_carry_lost, 2);
    }

    /// TASK-170 §7.1: no prekey fit to carry a pair ⇒ the send waits; the
    /// drive pulls B's part B once, and the bind releases the send into the
    /// direct leg.
    #[tokio::test]
    async fn a_send_without_a_fit_prekey_waits_for_part_b() {
        let mut scene = Scene::new();
        scene.hold_prekey(HeldPrekey::None);
        let wire = scene.message(b"waits");
        assert_eq!(scene.send_outcome(&wire).await, OpportunisticSend::Held);
        assert!(scene.out.take().is_empty(), "nothing classic on the wire");
        scene.drive_wait(tokio::time::Instant::now()).await;
        let [lr] = &scene.out.take()[..] else {
            panic!("one LR, the pull")
        };
        let Some(IncomingPacket::LinkRequest(lr)) = try_parse_packet(lr) else {
            panic!("an LR")
        };
        assert_eq!(lr.destination_hash, scene.bob_dest.hash);
        let [pull] = &scene
            .state
            .bundles
            .bundle_pulls
            .values()
            .collect::<Vec<_>>()[..]
        else {
            panic!("one pull")
        };
        assert_eq!(
            (pull.peer, pull.want),
            (scene.bob_dest.hash, PqBundleWant::Prekey)
        );
        scene.drive_wait(tokio::time::Instant::now()).await;
        assert!(scene.out.take().is_empty(), "one pull at a time");

        scene.hold_prekey(HeldPrekey::Live);
        assert!(
            super::release_bundle_wait(
                scene.bob_dest.hash,
                &scene.alice,
                &scene.out,
                &scene.sink,
                Clock::real().unix_ms_i64(),
                &mut scene.state,
            )
            .await
        );
        let lr = scene.out.take();
        let (link_id, b_key) = scene.prove_at_a(&lr).await;
        let assembled = scene.assemble_at_b(link_id, b_key);
        assert_eq!(assembled.len(), 1);
        assert_eq!(scene.open_at_b(&assembled[0]).0, wire);
        let m = scene.metrics.snapshot();
        assert_eq!((m.needs_bundle_queued, m.needs_bundle_released), (1, 1));
        assert!(scene.state.pairs.wait.is_empty());
    }

    /// §8, step 6: a record of epoch 0 carries no pair, and there is no
    /// classic envelope to fall back on — the send waits for part B.
    #[tokio::test]
    async fn an_epoch_zero_record_waits_for_the_bundle() {
        let mut scene = Scene::new();
        scene.hold_prekey(HeldPrekey::EpochZero);
        let wire = scene.message(b"waits");
        assert_eq!(scene.send_outcome(&wire).await, OpportunisticSend::Held);
        assert!(scene.out.take().is_empty(), "nothing on the wire");
        assert_eq!(scene.metrics.snapshot().needs_bundle_queued, 1);
    }

    /// A peer that became sealable by another way is released by the drive.
    #[tokio::test]
    async fn the_drive_releases_a_peer_that_seals_now() {
        let mut scene = Scene::new();
        scene.hold_prekey(HeldPrekey::None);
        let wire = scene.message(b"waits");
        assert_eq!(scene.send_outcome(&wire).await, OpportunisticSend::Held);
        scene.hold_prekey(HeldPrekey::Live);
        scene.drive_wait(tokio::time::Instant::now()).await;
        assert_eq!(scene.metrics.snapshot().pair_carry_link_raised, 1);
        assert_eq!(scene.metrics.snapshot().needs_bundle_released, 1);
        assert!(scene.state.bundles.bundle_pulls.is_empty(), "no pull");
    }

    #[tokio::test]
    async fn a_waiting_send_is_dropped_past_its_term() {
        let mut scene = Scene::new();
        scene.hold_prekey(HeldPrekey::None);
        let wire = scene.message(b"waits");
        assert_eq!(scene.send_outcome(&wire).await, OpportunisticSend::Held);
        let later = tokio::time::Instant::now() + crate::pair::wait::NEEDS_BUNDLE_TTL;
        scene.drive_wait(later).await;
        assert!(scene.state.pairs.wait.is_empty());
        let m = scene.metrics.snapshot();
        assert_eq!(
            (m.needs_bundle_dropped_ttl, m.needs_bundle_released),
            (1, 0)
        );
    }

    /// The term runs from the pull's last progress; a pull that only
    /// (re)started is no progress.
    #[tokio::test(start_paused = true)]
    async fn only_a_pull_that_moves_extends_the_term() {
        use crate::pair::wait::NEEDS_BUNDLE_TTL;
        let mut scene = Scene::new();
        scene.hold_prekey(HeldPrekey::None);
        let start = tokio::time::Instant::now();
        let wire = scene.message(b"waits");
        assert_eq!(scene.send_outcome(&wire).await, OpportunisticSend::Held);
        tokio::time::advance(Duration::from_secs(60)).await;
        scene.drive_wait(tokio::time::Instant::now()).await;
        assert_eq!(
            scene.state.bundles.bundle_pulls.len(),
            1,
            "the pull started late"
        );
        scene.drive_wait(start + NEEDS_BUNDLE_TTL).await;
        assert!(scene.state.pairs.wait.is_empty(), "a start is no progress");

        let wire = scene.message(b"waits again");
        let start = tokio::time::Instant::now();
        assert_eq!(scene.send_outcome(&wire).await, OpportunisticSend::Held);
        let pull = scene
            .state
            .bundles
            .bundle_pulls
            .values_mut()
            .next()
            .expect("pull");
        pull.note_progress(start + NEEDS_BUNDLE_TTL / 2);
        scene.drive_wait(start + NEEDS_BUNDLE_TTL).await;
        assert!(
            scene.state.pairs.wait.holds(&scene.bob_dest.hash),
            "it moved"
        );
        assert_eq!(scene.metrics.snapshot().needs_bundle_dropped_ttl, 1);
    }

    /// TASK-220: B took A's group message, proved it, and cannot open it in
    /// MLS. Its NACK names the ciphertext; A resends the message once as a
    /// catch-up over the pair, and refuses a repeat and a name it never sent.
    #[tokio::test]
    async fn a_group_message_named_in_a_nack_goes_again_as_a_catch_up() {
        let mut scene = Scene::new();
        let gid = scene.group_with_bob();
        scene.send_group(&gid, b"lost").await;
        let lr = scene.out.take();
        let (link_id, b_key) = scene.prove_at_a(&lr).await;
        let [carried] = &scene.assemble_at_b(link_id, b_key)[..] else {
            panic!("one message")
        };
        let (wire, _) = scene.open_at_b(carried);
        let app = min_lxmf::parse(&wire)
            .expect("parse")
            .group_msg
            .expect("a live MLS message");
        let named = min_lxmf::GroupNack {
            group_id: gid.clone(),
            hashes: vec![min_lxmf::group_msg_hash(&app.ciphertext)],
        };

        scene.bob_nacks(&named).await;
        let [resent] = &scene.assemble_at_b(link_id, b_key)[..] else {
            panic!("one resend")
        };
        let (wire, _) = scene.open_at_b(resent);
        let parsed = min_lxmf::parse(&wire).expect("parse");
        assert!(parsed.group_msg.is_none(), "not MLS again");
        let catchup = parsed.group_catchup.expect("a catch-up");
        assert_eq!(catchup.group_id, gid);
        let bodies: Vec<&[u8]> = catchup.messages.iter().map(|m| &m.body[..]).collect();
        assert_eq!(bodies, [&b"lost"[..]]);
        let m = scene.metrics.snapshot();
        assert_eq!((m.group_nack_resent, m.group_nack_refused), (1, 0));

        scene.bob_nacks(&named).await;
        let unknown = min_lxmf::GroupNack {
            group_id: gid.clone(),
            hashes: vec![[0x5A; min_lxmf::GROUP_MSG_HASH_LEN]],
        };
        scene.bob_nacks(&unknown).await;
        assert!(
            scene.assemble_at_b(link_id, b_key).is_empty(),
            "a repeat and an unknown name send nothing"
        );
        let m = scene.metrics.snapshot();
        assert_eq!((m.group_nack_resent, m.group_nack_refused), (1, 2));
    }

    /// §5 step 5: a member who waits for its part B gets the plaintext, not
    /// the MLS ciphertext, and its messages go as one catch-up on release.
    #[tokio::test]
    async fn a_group_message_waits_as_plaintext_and_goes_as_a_catch_up() {
        let mut scene = Scene::new();
        let gid = scene.group_with_bob();
        scene.hold_prekey(HeldPrekey::None);
        scene.send_group(&gid, b"one").await;
        scene.send_group(&gid, b"two").await;
        assert!(scene.out.take().is_empty(), "nothing on the wire");
        scene.hold_prekey(HeldPrekey::Live);
        assert!(scene.release().await);
        let lr = scene.out.take();
        let (link_id, b_key) = scene.prove_at_a(&lr).await;
        let [carried] = &scene.assemble_at_b(link_id, b_key)[..] else {
            panic!("one catch-up")
        };
        let (wire, _) = scene.open_at_b(carried);
        let parsed = min_lxmf::parse(&wire).expect("parse");
        assert!(parsed.group_msg.is_none(), "no MLS ciphertext");
        let catchup = parsed.group_catchup.expect("a catch-up");
        assert_eq!(catchup.group_id, gid);
        let bodies: Vec<&[u8]> = catchup.messages.iter().map(|m| &m.body[..]).collect();
        assert_eq!(bodies, [&b"one"[..], &b"two"[..]]);
        assert!(catchup.messages[0].msg_ts_ms <= catchup.messages[1].msg_ts_ms);
        let m = scene.metrics.snapshot();
        assert_eq!((m.needs_bundle_queued, m.needs_bundle_released), (2, 2));
    }

    /// §5 step 5 (UNCONFIRMED in the spec): a live message at the send's
    /// cap — ciphertext of at most `MAX_GROUP_MSG_BYTES` — fits one catch-up.
    #[tokio::test]
    async fn a_live_message_at_the_cap_fits_one_catch_up() {
        let mut scene = Scene::new();
        let gid = scene.group_with_bob();
        let session = scene.state.group_registry.session_mut(&gid).expect("group");
        let mut encrypt = |len: usize| {
            let framed = crate::group::app::frame_live(1, &vec![0x5A; len]);
            session.encrypt(&framed).expect("encrypt").len()
        };
        let cap = min_lxmf::MAX_GROUP_MSG_BYTES as usize;
        // The overhead grows with the length (varint prefixes): search.
        let (mut fits, mut over) = (0, cap);
        while over - fits > 1 {
            let mid = (fits + over) / 2;
            if encrypt(mid) <= cap {
                fits = mid;
            } else {
                over = mid;
            }
        }
        let longest = fits;
        assert!(
            longest > cap / 2,
            "scene: the search found the cap, {longest}"
        );
        let catchup = min_lxmf::GroupCatchup {
            group_id: gid.clone(),
            messages: vec![min_lxmf::CatchupMessage {
                msg_ts_ms: 1,
                body: vec![0x5A; longest],
            }],
        };
        assert_eq!(
            crate::group::app::catchup_batches(gid.len(), &[longest]).len(),
            1
        );
        min_lxmf::build_group_catchup(&scene.alice, scene.bob_dest.hash, 1.0, &catchup)
            .expect("one catch-up holds it");
    }

    /// `KP-REQ-RETRY-DUPLICATES-IN-BUNDLE-WAIT`: the kp_req retry to a peer
    /// whose part B is still pulled queues one kp_req, not one per tick, and
    /// the bind releases that one.
    #[tokio::test(start_paused = true)]
    async fn a_kp_req_retried_while_part_b_is_pulled_waits_once() {
        const TICKS: usize = 5;
        let mut scene = Scene::new();
        let clock = Clock::virtual_paused(Clock::real().unix_ms());
        scene
            .state
            .group_registry
            .create_group(
                &scene.alice,
                &[scene.bob_dest.hash],
                &mut scene.state.store,
                clock.unix_ms_i64(),
            )
            .expect("create_group");
        scene.state.paths.path_table.seed(
            scene.bob_dest.hash,
            min_path::PathEntry {
                public_identity: scene.bob.public(),
                hops: 1,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        scene.hold_prekey(HeldPrekey::None);
        for _ in 0..TICKS {
            tokio::time::advance(KP_REQ_RETRY_INTERVAL).await;
            super::ticks::on_kp_req_retry(
                clock,
                &scene.alice,
                &scene.out,
                &scene.sink,
                &mut scene.state,
            )
            .await;
        }
        let m = scene.metrics.snapshot();
        assert_eq!(
            m.needs_bundle_queued, 1,
            "one kp_req waits, not one per tick"
        );

        scene.hold_prekey(HeldPrekey::Live);
        assert!(scene.release().await);
        assert_eq!(scene.metrics.snapshot().needs_bundle_released, 1);
    }

    /// §5 step 5: Bob is not a leaf of Alice's tree at release ⇒ dropped by
    /// name, nothing sent.
    #[tokio::test]
    async fn a_waiting_group_message_to_a_non_member_is_dropped() {
        let mut scene = Scene::new();
        let gid = scene.invite_bob();
        scene.wait_group_app(&gid, b"late");
        scene.hold_prekey(HeldPrekey::Live);
        assert!(scene.release().await);
        assert!(scene.out.take().is_empty(), "nothing sent");
        let m = scene.metrics.snapshot();
        assert_eq!(
            (m.needs_bundle_dropped_member, m.needs_bundle_released),
            (1, 0)
        );
        assert!(scene.state.pairs.wait.is_empty());
    }

    /// §5 step 5: the group is gone from Alice at release ⇒ dropped by name.
    #[tokio::test]
    async fn a_waiting_group_message_of_a_group_gone_is_dropped() {
        let mut scene = Scene::new();
        scene.wait_group_app(&[0xE1; 32], b"late");
        scene.hold_prekey(HeldPrekey::Live);
        assert!(scene.release().await);
        assert!(scene.out.take().is_empty(), "nothing sent");
        let m = scene.metrics.snapshot();
        assert_eq!(
            (m.needs_bundle_dropped_group, m.needs_bundle_released),
            (1, 0)
        );
    }

    /// §7.3: a message under the confirmed pair waits for its proof; B's
    /// proof takes it out, a proof signed by another does not.
    #[tokio::test]
    async fn a_send_under_the_pair_waits_for_its_proof() {
        let mut scene = Scene::new();
        scene.confirm_pair();
        let wire = scene.message(b"proved");
        scene.send(&wire).await;
        let [frame] = &scene.out.take()[..] else {
            panic!("one packet")
        };
        let bob = scene.bob_dest.hash;
        assert_eq!(scene.state.pairs.proofs.unproven(&bob), 1);
        scene.prove(frame, &PrivateIdentity::generate());
        assert_eq!(scene.state.pairs.proofs.unproven(&bob), 1, "not B's");
        let bob_id = std::mem::replace(&mut scene.bob, PrivateIdentity::generate());
        scene.prove(frame, &bob_id);
        assert_eq!(scene.state.pairs.proofs.unproven(&bob), 0);
    }

    /// §7.3: a cut under the pair is one entry, proved by its data parts —
    /// a part rebuilt from parity sends no proof.
    #[tokio::test]
    async fn a_cut_under_the_pair_is_proved_by_its_data_parts() {
        let mut scene = Scene::new();
        scene.confirm_pair();
        let wire =
            min_lxmf::build_mls_commit(&scene.alice, scene.bob_dest.hash, 1.0, &[0x5A; 3000])
                .expect("fits the cap");
        scene.send(&wire).await;
        let frames = scene.out.take();
        assert!(frames.len() >= 3, "cut with parity: {}", frames.len());
        let bob = scene.bob_dest.hash;
        assert_eq!(scene.state.pairs.proofs.unproven(&bob), 1, "one message");
        let bob_id = std::mem::replace(&mut scene.bob, PrivateIdentity::generate());
        let (parity, data) = frames.split_last().expect("parts");
        scene.prove(parity, &bob_id);
        for part in &data[..data.len() - 2] {
            scene.prove(part, &bob_id);
        }
        assert_eq!(scene.state.pairs.proofs.unproven(&bob), 1, "one short");
        scene.prove(&data[data.len() - 1], &bob_id);
        assert_eq!(scene.state.pairs.proofs.unproven(&bob), 0);
    }

    /// §7.3: a group message under the pair keeps its plaintext for a
    /// resend; nothing else under the pair does yet.
    #[tokio::test]
    async fn a_group_message_under_the_pair_keeps_its_plaintext() {
        let mut scene = Scene::new();
        let gid = scene.group_with_bob();
        scene.confirm_pair();
        scene.send_group(&gid, b"hi").await;
        assert_eq!(scene.out.take().len(), 1, "one packet");
        assert_eq!(scene.state.pairs.proofs.unproven(&scene.bob_dest.hash), 1);
        assert_eq!(scene.state.pairs.proofs.bytes(), 2);
        assert_eq!(scene.metrics.snapshot().pair_unproven_bytes, 2);
    }

    /// TASK-812: a message that comes as a single packet keeps the arrival
    /// of that packet — in its inbox row and in `LxmfReceived`. The receive
    /// dispatch sets the arrival (`recv.rs`); here it is set as it would.
    #[tokio::test]
    async fn a_single_packet_message_records_its_arrival() {
        let mut scene = Scene::new();
        // A knows B's key, so B's signature verifies and the row is written.
        scene.state.paths.path_table.seed(
            scene.bob_dest.hash,
            min_path::PathEntry {
                public_identity: scene.bob.public(),
                hops: 1,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        let label = [7; ADDRESS_LEN];
        let arrival = super::state::arrival_of(&TransportAddr::Ble(label), 2);
        scene.state.arrival = Some(arrival);
        scene.bob_says(b"over two relays").await;
        let rows = scene.state.store.inbox_list(10).expect("inbox");
        let row = rows
            .iter()
            .find(|r| r.content == b"over two relays")
            .expect("the row of the message");
        let expected = Some(min_store::inbox::Arrival {
            link: min_store::inbox::ArrivalLink::Ble,
            hops: 2,
            mail_node: false,
        });
        assert_eq!(row.arrival, expected, "the row");
        let event = std::iter::from_fn(|| scene._events.try_recv().ok()).find_map(|ev| match ev {
            NodeEvent::LxmfReceived { arrival, .. } => Some(arrival),
            _ => None,
        });
        assert_eq!(event, Some(expected), "the event");
    }

    /// TASK-821 K4: a recorded arrival is a journal line as well — the link,
    /// the hops and whether a mail node handed the message over — which the
    /// stand reads instead of the sealed row. Before the message, no such
    /// line: the capture is live and the line belongs to this message.
    #[tokio::test]
    async fn a_recorded_arrival_writes_its_journal_line() {
        use tracing::instrument::WithSubscriber;

        #[derive(Clone, Default)]
        struct LogCapture(std::sync::Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for LogCapture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut scene = Scene::new();
        scene.state.paths.path_table.seed(
            scene.bob_dest.hash,
            min_path::PathEntry {
                public_identity: scene.bob.public(),
                hops: 1,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        let wifi = TransportAddr::Udp {
            addr: std::net::Ipv6Addr::LOCALHOST,
            scope_id: 3,
        };
        scene.state.arrival = Some(super::state::arrival_of(&wifi, 1));
        let capture = LogCapture::default();
        let sink = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish();
        async {
            tracing::info!("before the message");
            scene.bob_says(b"over one relay").await;
        }
        .with_subscriber(subscriber)
        .await;
        let text = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("received link="))
            .collect();
        assert!(
            text.contains("before the message"),
            "the capture is live: {text}"
        );
        assert_eq!(lines.len(), 1, "one line for one message: {text}");
        assert!(
            lines[0].ends_with("received link=WIFI hops=1 mail_node=false"),
            "{}",
            lines[0]
        );
    }

    /// TASK-478: the wait is taken by the distance the path table holds for the address
    /// the packets go to.
    #[tokio::test]
    async fn a_neighbours_dead_pair_is_judged_sooner() {
        use crate::pair::proof::PAIR_PROOF_WAIT_NEAR;
        for (hops, dead) in [(1, 1), (9, 0)] {
            let mut scene = Scene::new();
            scene.group_message_under_the_pair().await;
            let bob = scene.bob_dest.hash;
            let dest = scene.state.rendezvous.wire_address(&bob).unwrap_or(bob);
            scene.state.paths.path_table.seed(
                dest,
                min_path::PathEntry {
                    public_identity: scene.bob.public(),
                    hops,
                    app_data: Vec::new(),
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
            scene.bob_says(b"still here").await;
            let life = tokio::time::Instant::now();
            scene.judge(life + PAIR_PROOF_WAIT_NEAR).await;
            assert_eq!(scene.metrics.snapshot().pair_dead, dead, "hops {hops}");
        }
    }

    /// §7.3, acceptance (b): B lost the pair and shows signs of life — the message
    /// goes unproven, the pair is dropped, and the group message goes again
    /// as a catch-up under a new seed. B's ack starts the backoff over.
    #[tokio::test]
    async fn a_dead_pair_resends_a_group_message_as_a_catch_up() {
        use crate::pair::proof::PAIR_PROOF_WAIT;
        let mut scene = Scene::new();
        let gid = scene.group_message_under_the_pair().await;
        let bob = scene.bob_dest.hash;
        scene.bob_says(b"still here").await;
        // The wait runs from B's first sign of life.
        let life = tokio::time::Instant::now();
        scene.judge(life + PAIR_PROOF_WAIT).await;
        let m = scene.metrics.snapshot();
        assert_eq!((m.pair_dead, m.pair_resent), (1, 1));
        let now = Clock::real().unix_secs();
        assert!(
            scene
                .state
                .pairs
                .registry
                .outbound_confirmed(&bob, now)
                .is_none(),
            "the dead pair is dropped"
        );
        let lr = scene.out.take();
        let (link_id, b_key) = scene.prove_at_a(&lr).await;
        let [carried] = &scene.assemble_at_b(link_id, b_key)[..] else {
            panic!("one catch-up")
        };
        let (wire, id) = scene.open_at_b(carried);
        assert_ne!(
            id,
            min_crypto::pair_envelope::pair_id(&[0x5E; 32]),
            "a new seed"
        );
        let catchup = min_lxmf::parse(&wire)
            .expect("parse")
            .group_catchup
            .expect("a catch-up");
        assert_eq!(catchup.group_id, gid);
        let bodies: Vec<&[u8]> = catchup.messages.iter().map(|m| &m.body[..]).collect();
        assert_eq!(bodies, [&b"hi"[..]]);
        assert!(scene.state.pairs.proofs.backs_off(&bob));
        scene.bob_acks().await;
        assert!(
            !scene.state.pairs.proofs.backs_off(&bob),
            "the ack resets it"
        );
    }

    /// TASK-231, acceptance (b) at the node: B lost the pair *and* the Link
    /// the resend rode — it restarted. The resend goes unacked while B shows
    /// life: it goes again, on a new Link rather than the one B forgot, and
    /// a second miss on the same SPK makes it stale.
    #[tokio::test]
    async fn a_resend_lost_on_a_forgotten_link_goes_again_on_a_new_one() {
        use crate::pair::proof::PAIR_PROOF_WAIT;
        let mut scene = Scene::new();
        scene.group_message_under_the_pair().await;
        let bob = scene.bob_dest.hash;
        scene.bob_says(b"still here").await;
        // The wait runs from B's first sign of life.
        let life = tokio::time::Instant::now();
        scene.judge(life + PAIR_PROOF_WAIT).await;
        assert_eq!(scene.metrics.snapshot().pair_resent, 1);
        let lr = scene.out.take();
        let (link_id, _b_key) = scene.prove_at_a(&lr).await;
        assert!(!scene.out.take().is_empty(), "the resend rode the Link");
        // B restarted: it holds neither the Link nor the pair, so nothing
        // of that Resource comes back.
        assert_eq!(scene.state.pairs.carry.open_link(&bob), Some(link_id));
        assert_eq!(scene.state.pairs.proofs.transfers(&bob), 1);

        scene.bob_says(b"still here").await;
        scene.judge(life + PAIR_PROOF_WAIT * 3).await;
        let m = scene.metrics.snapshot();
        assert_eq!((m.pair_resent, m.pair_spk_stale), (2, 0), "goes again");
        assert_ne!(
            scene.state.pairs.carry.open_link(&bob),
            Some(link_id),
            "not on the Link B forgot"
        );
        let frames = scene.out.take();
        let [frame] = &frames[..] else {
            panic!("one frame: {}", frames.len())
        };
        assert!(
            matches!(
                try_parse_packet(frame),
                Some(IncomingPacket::LinkRequest(_))
            ),
            "a new Link is raised"
        );

        scene.bob_says(b"still here").await;
        scene.judge(life + PAIR_PROOF_WAIT * 8).await;
        assert_eq!(
            scene.metrics.snapshot().pair_spk_stale,
            1,
            "the second miss on one SPK"
        );
    }

    /// TASK-231: the dead verdict distrusts every Link A held to B, not only
    /// the carry's own — the ratchet's Link to B is gone too when B
    /// restarted. The resend raises a new Link instead of riding it.
    #[tokio::test]
    async fn a_resend_after_a_dead_pair_does_not_ride_a_held_link() {
        use super::group_meta_resource_push::{established_sender, link_session_with};
        use crate::pair::proof::PAIR_PROOF_WAIT;
        let mut scene = Scene::new();
        scene.group_message_under_the_pair().await;
        let held = [0x4Du8; 16];
        let key = [0x2Bu8; 64];
        scene.state.ratchet_registry = established_sender(
            &scene.alice,
            scene.alice_dest.hash,
            scene.alice.public().sign_pub_bytes(),
            &scene.bob,
            scene.bob_dest.hash,
            scene.bob.public().sign_pub_bytes(),
            held,
            key,
        );
        scene.state.link_registry =
            link_session_with(held, key, crate::link::state::LinkPq::default());
        scene.bob_says(b"still here").await;
        // The wait runs from B's first sign of life.
        let life = tokio::time::Instant::now();
        scene.judge(life + PAIR_PROOF_WAIT).await;
        assert_eq!(scene.metrics.snapshot().pair_resent, 1);
        let frames = scene.out.take();
        let [frame] = &frames[..] else {
            panic!("one frame: {}", frames.len())
        };
        assert!(
            matches!(
                try_parse_packet(frame),
                Some(IncomingPacket::LinkRequest(_))
            ),
            "a new Link is raised, not a Resource on the held one"
        );
    }

    /// §7.3, acceptance (b'): B offline — no sign of life, no verdict; the
    /// pair stays and so does the message.
    #[tokio::test]
    async fn an_offline_peer_keeps_its_pair() {
        use crate::pair::proof::PAIR_PROOF_WAIT;
        let mut scene = Scene::new();
        scene.group_message_under_the_pair().await;
        let bob = scene.bob_dest.hash;
        scene
            .judge(tokio::time::Instant::now() + PAIR_PROOF_WAIT * 4)
            .await;
        let m = scene.metrics.snapshot();
        assert_eq!((m.pair_dead, m.pair_resent), (0, 0));
        let now = Clock::real().unix_secs();
        assert!(scene
            .state
            .pairs
            .registry
            .outbound_confirmed(&bob, now)
            .is_some());
        assert_eq!(scene.state.pairs.proofs.unproven(&bob), 1);
        assert!(scene.out.take().is_empty());
    }

    /// §7.3: an announce of B is life only with a stamp past those A saw
    /// before the send; the one A saw already is not.
    #[tokio::test]
    async fn a_fresh_announce_is_life_and_a_seen_one_is_not() {
        use crate::pair::proof::PAIR_PROOF_WAIT;
        let mut scene = Scene::new();
        // One clock read: a stamp taken twice can cross a second.
        let now = Clock::real().unix_secs();
        scene.bob_announces(now - 100, 0x01).await;
        scene.group_message_under_the_pair().await;
        scene.bob_announces(now - 100, 0x02).await;
        scene
            .judge(tokio::time::Instant::now() + PAIR_PROOF_WAIT * 4)
            .await;
        assert_eq!(scene.metrics.snapshot().pair_dead, 0, "a stamp seen");
        scene.bob_announces(now - 50, 0x03).await;
        // The wait runs from B's first sign of life.
        let life = tokio::time::Instant::now();
        scene.judge(life + PAIR_PROOF_WAIT).await;
        assert_eq!(scene.metrics.snapshot().pair_dead, 1, "a fresh stamp");
    }

    /// TASK-343: B's one announce heard twice (UDP and TCP) is one
    /// `AnnounceReceived` and one card credited to B, not two.
    #[tokio::test]
    async fn an_announce_heard_twice_is_received_once() {
        let mut scene = Scene::new();
        let now = Clock::real().unix_secs();
        scene.bob_announces(now - 10, 0x01).await;
        scene.bob_announces(now - 10, 0x01).await;
        let mut received = 0;
        while let Ok(ev) = scene._events.try_recv() {
            if matches!(ev, NodeEvent::AnnounceReceived { .. }) {
                received += 1;
            }
        }
        assert_eq!(received, 1, "a copy is not a second announce");
        let charged = scene
            .state
            .announce
            .announce_per_source_rl
            .originator_charges(&scene.bob_dest.hash);
        assert_eq!(charged, 1, "a copy is not a second card");
        // A new announce of B, the same second: news again.
        scene.bob_announces(now - 10, 0x02).await;
        let fresh = std::iter::from_fn(|| scene._events.try_recv().ok())
            .filter(|ev| matches!(ev, NodeEvent::AnnounceReceived { .. }))
            .count();
        assert_eq!(fresh, 1, "another blob is another announce");
    }

    /// TASK-423: when B's card reaches A through a node first, B's own copy
    /// arriving second is passed up too — Nearby lists a peer only by his
    /// own card. It is still one card credited to B; the other order stays
    /// one `AnnounceReceived` (TASK-343).
    #[tokio::test]
    async fn b_s_own_copy_after_a_relayed_one_is_received() {
        let hops_received = |scene: &mut Scene| -> Vec<u8> {
            std::iter::from_fn(|| scene._events.try_recv().ok())
                .filter_map(|ev| match ev {
                    NodeEvent::AnnounceReceived { hops, .. } => Some(hops),
                    _ => None,
                })
                .collect()
        };
        let now = Clock::real().unix_secs();

        let mut scene = Scene::new();
        scene.bob_announce_copy(now - 10, 0x01, 1, true).await;
        scene.bob_announce_copy(now - 10, 0x01, 0, false).await;
        assert_eq!(
            hops_received(&mut scene),
            vec![1, 0],
            "relayed first, then B's own"
        );
        let charged = scene
            .state
            .announce
            .announce_per_source_rl
            .originator_charges(&scene.bob_dest.hash);
        assert_eq!(charged, 1, "B's own copy is not a second card");

        // Control: B's own copy first, the relayed one is a plain copy.
        let mut scene = Scene::new();
        scene.bob_announce_copy(now - 10, 0x01, 0, false).await;
        scene.bob_announce_copy(now - 10, 0x01, 1, true).await;
        assert_eq!(
            hops_received(&mut scene),
            vec![0],
            "B's own first, the relayed copy is no news"
        );
    }

    /// TASK-423: what `AnnounceReceived` events A passes up, by their hops.
    fn announce_hops_received(scene: &mut Scene) -> Vec<u8> {
        std::iter::from_fn(|| scene._events.try_recv().ok())
            .filter_map(|ev| match ev {
                NodeEvent::AnnounceReceived { hops, .. } => Some(hops),
                _ => None,
            })
            .collect()
    }

    /// TASK-423: a copy at `hops` 0 marked relayed is not B's own.
    #[tokio::test]
    async fn a_hops_zero_copy_under_a_relay_id_is_not_b_s_own() {
        let now = Clock::real().unix_secs();
        let mut scene = Scene::new();
        scene.bob_announce_copy(now - 10, 0x01, 1, true).await;
        scene.bob_announce_copy(now - 10, 0x01, 0, true).await;
        assert_eq!(announce_hops_received(&mut scene), vec![1]);
    }

    /// TASK-423: B's own copy goes up once per announce; a replay of it is a
    /// plain copy.
    #[tokio::test]
    async fn b_s_own_copy_replayed_goes_up_once() {
        let now = Clock::real().unix_secs();
        let mut scene = Scene::new();
        scene.bob_announce_copy(now - 10, 0x01, 1, true).await;
        for _ in 0..3 {
            scene.bob_announce_copy(now - 10, 0x01, 0, false).await;
        }
        assert_eq!(announce_hops_received(&mut scene), vec![1, 0]);
    }

    /// TASK-423, control of the once-per-announce rule: a new card of B,
    /// relayed first again, is news again.
    #[tokio::test]
    async fn a_new_card_of_b_after_his_own_copy_went_up_is_news() {
        let now = Clock::real().unix_secs();
        let mut scene = Scene::new();
        scene.bob_announce_copy(now - 10, 0x01, 1, true).await;
        scene.bob_announce_copy(now - 10, 0x01, 0, false).await;
        scene.bob_announce_copy(now - 5, 0x02, 1, true).await;
        scene.bob_announce_copy(now - 5, 0x02, 0, false).await;
        assert_eq!(announce_hops_received(&mut scene), vec![1, 0, 1, 0]);
    }

    /// §7.3: a frame on an upgraded Link that proved B is life; on a
    /// classic Link nothing names B.
    #[tokio::test]
    async fn a_frame_on_b_s_upgraded_link_is_life() {
        use crate::pair::proof::PAIR_PROOF_WAIT;
        for upgraded in [false, true] {
            let mut scene = Scene::new();
            scene.group_message_under_the_pair().await;
            scene.bob_frame_on_link(upgraded).await;
            // The wait runs from B's first sign of life.
            let life = tokio::time::Instant::now();
            scene.judge(life + PAIR_PROOF_WAIT).await;
            assert_eq!(
                scene.metrics.snapshot().pair_dead,
                u64::from(upgraded),
                "upgraded: {upgraded}"
            );
        }
    }

    /// §7.3: a resend for a group A no longer holds is dropped by name, and
    /// counts apart from the bundle wait's drops.
    #[tokio::test]
    async fn a_resend_for_a_group_gone_is_dropped() {
        use crate::pair::proof::PAIR_PROOF_WAIT;
        let mut scene = Scene::new();
        scene.group_message_under_the_pair().await;
        scene.bob_says(b"still here").await;
        let life = tokio::time::Instant::now();
        scene.state.group_registry = crate::group::session::GroupRegistry::new();
        scene.judge(life + PAIR_PROOF_WAIT).await;
        let m = scene.metrics.snapshot();
        assert_eq!(
            (
                m.pair_dead,
                m.pair_resent,
                m.pair_resend_dropped_group,
                m.needs_bundle_dropped_group
            ),
            (1, 0, 1, 0)
        );
        assert!(scene.out.take().is_empty(), "nothing sent");
    }

    /// §7.3 dead SPK, acceptance (m) at the node: two transfers on B's SPK
    /// go unacked while B shows life. The SPK is stale: their messages and
    /// the next one wait, part B is pulled from B, and B's part B releases
    /// all three as one catch-up.
    #[tokio::test]
    async fn a_dead_spk_makes_sends_wait_for_part_b_from_b() {
        use crate::pair::proof::PAIR_PROOF_WAIT;
        let mut scene = Scene::new();
        let gid = scene.group_with_bob();
        let bob = scene.bob_dest.hash;
        scene.send_group(&gid, b"one").await;
        scene.send_group(&gid, b"two").await;
        assert_eq!(scene.state.pairs.proofs.transfers(&bob), 2);
        let lr = scene.out.take();
        let (link_id, b_key) = scene.prove_at_a(&lr).await;
        assert_eq!(scene.assemble_at_b(link_id, b_key).len(), 2, "carried");
        scene.bob_says(b"still here").await;
        let life = tokio::time::Instant::now();
        scene.judge(life + PAIR_PROOF_WAIT).await;
        assert_eq!(scene.metrics.snapshot().pair_spk_stale, 1);
        assert_eq!(scene.state.pairs.proofs.transfers(&bob), 0);

        scene.send_group(&gid, b"three").await;
        assert!(scene.out.take().is_empty(), "nothing on the stale SPK");
        assert_eq!(scene.metrics.snapshot().needs_bundle_queued, 3);
        scene.drive_wait(tokio::time::Instant::now()).await;
        let [pull] = &scene
            .state
            .bundles
            .bundle_pulls
            .values()
            .collect::<Vec<_>>()[..]
        else {
            panic!("one pull")
        };
        assert_eq!((pull.peer, pull.want), (bob, PqBundleWant::Prekey));
        scene.out.take();

        super::note_part_b_from_owner(bob, &mut scene.state);
        assert!(scene.release().await, "B's part B makes the SPK fit");
        let [carried] = &scene.assemble_at_b(link_id, b_key)[..] else {
            panic!("one catch-up")
        };
        let catchup = min_lxmf::parse(&scene.open_at_b(carried).0)
            .expect("parse")
            .group_catchup
            .expect("a catch-up");
        let bodies: Vec<&[u8]> = catchup.messages.iter().map(|m| &m.body[..]).collect();
        assert_eq!(bodies, [&b"one"[..], &b"two"[..], &b"three"[..]]);
    }

    /// §7.3 dead SPK, acceptance (b'): B offline — no sign of life, the SPK
    /// stays fit and the next message goes on it.
    #[tokio::test]
    async fn an_offline_peer_keeps_its_spk() {
        use crate::pair::proof::PAIR_PROOF_WAIT;
        let mut scene = Scene::new();
        let gid = scene.group_with_bob();
        let bob = scene.bob_dest.hash;
        scene.send_group(&gid, b"one").await;
        scene.send_group(&gid, b"two").await;
        scene
            .judge(tokio::time::Instant::now() + PAIR_PROOF_WAIT * 4)
            .await;
        scene.send_group(&gid, b"three").await;
        let m = scene.metrics.snapshot();
        assert_eq!((m.pair_spk_stale, m.needs_bundle_queued), (0, 0));
        assert_eq!(scene.state.pairs.proofs.transfers(&bob), 3);
    }

    /// TASK-170 §7.1: the owner's relay of a channel post goes through the
    /// funnel. Under the pair it keeps its wire to resend (§7.3).
    #[tokio::test]
    async fn a_relayed_post_under_the_pair_keeps_its_wire() {
        let mut scene = Scene::new();
        scene.confirm_pair();
        let wire = scene.message(b"post");
        scene.relay(&wire).await;
        let [frame] = &scene.out.take()[..] else {
            panic!("one packet")
        };
        let token = DataPacket::from_bytes(frame).expect("Data").encrypted_token;
        assert!(
            min_crypto::pair_envelope::open(&scene.bob, &token, |_| Some(zeroize::Zeroizing::new(
                [0x5E; min_crypto::pair_envelope::PAIR_SEED_LEN]
            )))
            .is_ok(),
            "sealed under the confirmed pair"
        );
        assert_eq!(scene.state.pairs.proofs.unproven(&scene.bob_dest.hash), 1);
        assert_eq!(scene.state.pairs.proofs.bytes(), wire.len());
    }

    /// TASK-170 §7.1: a relayed post to a member with no part B waits for it.
    #[tokio::test]
    async fn a_relayed_post_without_part_b_waits() {
        let mut scene = Scene::new();
        scene.hold_prekey(HeldPrekey::None);
        let wire = scene.message(b"post");
        scene.relay(&wire).await;
        assert!(scene.out.take().is_empty(), "nothing classic on the wire");
        assert_eq!(scene.metrics.snapshot().needs_bundle_queued, 1);
    }

    /// The one packet A sent under the pair: sealed under it, and
    /// its message kept as a resend payload.
    fn assert_one_kept_packet(scene: &Scene) {
        let [frame] = &scene.out.take()[..] else {
            panic!("one packet")
        };
        let token = DataPacket::from_bytes(frame).expect("Data").encrypted_token;
        assert!(
            min_crypto::pair_envelope::open(&scene.bob, &token, |_| Some(zeroize::Zeroizing::new(
                [0x5E; min_crypto::pair_envelope::PAIR_SEED_LEN]
            )))
            .is_ok(),
            "sealed under the confirmed pair"
        );
        assert_eq!(scene.state.pairs.proofs.unproven(&scene.bob_dest.hash), 1);
        assert!(scene.state.pairs.proofs.bytes() > 0, "the resend payload");
    }

    /// TASK-170 §7.1: an edit goes under the pair and keeps its message.
    #[tokio::test]
    async fn an_edit_under_the_pair_keeps_its_wire() {
        let mut scene = Scene::new();
        scene.confirm_pair();
        scene.seed_bob_path();
        scene
            .command(NodeCommand::SendEdit {
                send_id: "edit".into(),
                recipient_hash: scene.bob_dest.hash,
                target_ts_f64: 1.0,
                new_content: "fixed".into(),
            })
            .await;
        assert_one_kept_packet(&scene);
    }

    /// TASK-170 §7.1: a delete to a peer with no part B waits for it.
    #[tokio::test]
    async fn a_delete_without_part_b_waits() {
        let mut scene = Scene::new();
        scene.hold_prekey(HeldPrekey::None);
        scene.seed_bob_path();
        scene
            .command(delete_for(&scene, ChatMessage::SentAt(1.0), true))
            .await;
        assert!(scene.out.take().is_empty(), "nothing classic on the wire");
        assert_eq!(scene.metrics.snapshot().needs_bundle_queued, 1);
    }

    fn delete_for(scene: &Scene, target: ChatMessage, for_everyone: bool) -> NodeCommand {
        NodeCommand::DeleteMessage {
            peer_hash: scene.bob_dest.hash,
            target,
            for_everyone,
        }
    }

    /// A's own message to B, as the send path leaves it.
    fn sent_to_bob(scene: &Scene, send_id: &str, text: &str, ts: f64) -> i64 {
        scene
            .state
            .store
            .outbox_insert_full(min_store::outbox::OutboxInsertFull {
                send_id,
                dest_hash: scene.bob_dest.hash,
                payload: &[],
                payload_kind: min_store::outbox::PayloadKind::Empty,
                title: None,
                content: text.as_bytes(),
                now_ms: 1_000,
                expires_at_ms: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp_f64: Some(ts),
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                file_id: None,
                voice: false,
            })
            .expect("outbox row")
    }

    /// TASK-417: "delete for everyone" erases A's copy at once and asks B
    /// under the pair, naming the message by its stamp; the request row
    /// stays in the outbox for the tick, out of every history.
    #[tokio::test]
    async fn a_delete_for_everyone_erases_and_asks_under_the_pair() {
        let mut scene = Scene::new();
        scene.confirm_pair();
        scene.seed_bob_path();
        sent_to_bob(&scene, "m1", "regret", 7.0);
        assert_eq!(
            scene.state.store.outbox_list(10).unwrap().len(),
            1,
            "control"
        );

        scene
            .command(delete_for(&scene, ChatMessage::SentAt(7.0), true))
            .await;

        assert!(
            scene.state.store.outbox_list(10).unwrap().is_empty(),
            "erased"
        );
        assert_one_kept_packet(&scene);
        let request = min_store::erase::DeleteRequestDue {
            peer: scene.bob_dest.hash,
            mine: true,
            lxmf_ts: 7.0,
        };
        let row = scene
            .state
            .store
            .outbox_get_by_send_id(&request.send_id())
            .unwrap()
            .expect("the request row");
        let wire = min_lxmf::parse(&row.payload).expect("a signed LXMF");
        assert!(min_lxmf::verify(&wire, &scene.alice.public(), &row.payload).is_ok());
        assert_eq!(wire.delete_target_ts, Some(7.0));
        assert_eq!(wire.delete_received_ts, None);
        assert!(scene
            .state
            .store
            .delete_requests_due(10)
            .unwrap()
            .is_empty());
    }

    /// TASK-417: deleting B's message for everyone asks B to delete its own.
    #[tokio::test]
    async fn deleting_the_peers_message_for_everyone_names_it_as_theirs() {
        let mut scene = Scene::new();
        scene.confirm_pair();
        scene.seed_bob_path();
        scene
            .command(delete_for(&scene, ChatMessage::ReceivedAt(8.0), true))
            .await;
        assert_one_kept_packet(&scene);
        let request = min_store::erase::DeleteRequestDue {
            peer: scene.bob_dest.hash,
            mine: false,
            lxmf_ts: 8.0,
        };
        let row = scene
            .state
            .store
            .outbox_get_by_send_id(&request.send_id())
            .unwrap()
            .expect("the request row");
        let wire = min_lxmf::parse(&row.payload).expect("a signed LXMF");
        assert_eq!(wire.delete_received_ts, Some(8.0));
        assert_eq!(wire.delete_target_ts, None);
    }

    /// TASK-417: "delete for me" sends nothing.
    #[tokio::test]
    async fn a_delete_for_me_sends_nothing() {
        let mut scene = Scene::new();
        scene.confirm_pair();
        scene.seed_bob_path();
        sent_to_bob(&scene, "m2", "mine", 9.0);
        scene
            .command(delete_for(&scene, ChatMessage::SentAt(9.0), false))
            .await;
        assert!(
            scene.state.store.outbox_list(10).unwrap().is_empty(),
            "erased"
        );
        assert!(scene.out.take().is_empty(), "nothing on the wire");
        assert!(scene
            .state
            .store
            .delete_requests_due(10)
            .unwrap()
            .is_empty());
    }

    /// TASK-417: a send still waiting for its session goes with its row,
    /// whichever way the UI names it. Another queued send stays.
    #[tokio::test]
    async fn deleting_a_queued_send_drops_it() {
        let mut scene = Scene::new();
        let queued = |send_id: &str, outbox_id: i64, wire_ts: f64| PendingSecureSend {
            send_id: send_id.into(),
            outbox_id,
            title: Vec::new(),
            content: b"queued".to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            attach: OutAttach::none(),
            enqueued_at: tokio::time::Instant::now(),
            wire_ts,
        };
        let a = sent_to_bob(&scene, "q1", "first", 11.0);
        let b = sent_to_bob(&scene, "q2", "second", 12.0);
        let c = sent_to_bob(&scene, "q3", "third", 13.0);
        scene.state.delivery.pending_secure_send.insert(
            scene.bob_dest.hash,
            vec![
                queued("q1", a, 11.0),
                queued("q2", b, 12.0),
                queued("q3", c, 13.0),
            ],
        );

        scene
            .command(delete_for(&scene, ChatMessage::SentId("q1".into()), false))
            .await;
        scene
            .command(delete_for(&scene, ChatMessage::SentAt(13.0), false))
            .await;

        let left: Vec<&str> = scene.state.delivery.pending_secure_send[&scene.bob_dest.hash]
            .iter()
            .map(|q| q.send_id.as_str())
            .collect();
        assert_eq!(left, ["q2"]);
        assert_eq!(scene.state.store.outbox_list(10).unwrap().len(), 1);
    }

    fn roster_leave(scene: &Scene) -> NodeCommand {
        NodeCommand::SendRosterLeave {
            owner_hash: scene.bob_dest.hash,
            roster_id_hex: "11".repeat(16),
        }
    }

    /// TASK-170 §7.1: a leave goes to the owner under the pair and keeps
    /// its message.
    #[tokio::test]
    async fn a_roster_leave_under_the_pair_keeps_its_wire() {
        let mut scene = Scene::new();
        scene.confirm_pair();
        scene.seed_bob_path();
        scene.command(roster_leave(&scene)).await;
        assert_one_kept_packet(&scene);
    }

    /// TASK-170 §7.1: a leave to an owner with no part B waits for it.
    #[tokio::test]
    async fn a_roster_leave_without_part_b_waits() {
        let mut scene = Scene::new();
        scene.hold_prekey(HeldPrekey::None);
        scene.seed_bob_path();
        scene.command(roster_leave(&scene)).await;
        assert!(scene.out.take().is_empty(), "nothing classic on the wire");
        assert_eq!(scene.metrics.snapshot().needs_bundle_queued, 1);
    }

    const CHANNEL: &str = "22222222222222222222222222222222";

    fn post(scene: &Scene, send_id: &str) -> NodeCommand {
        NodeCommand::SendLxmf {
            send_id: send_id.into(),
            recipient_hash: scene.bob_dest.hash,
            title: Vec::new(),
            content: b"post".to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: Some(CHANNEL.into()),
            rel_from_hex: None,
        }
    }

    fn post_row(scene: &Scene, send_id: &str) -> min_store::outbox::OutboxEntry {
        scene
            .state
            .store
            .outbox_get_by_send_id(send_id)
            .expect("read")
            .expect("the row")
    }

    /// B's proof of `frame`, signed by B.
    fn bob_proves(scene: &mut Scene, frame: &[u8]) {
        let bob = std::mem::replace(&mut scene.bob, PrivateIdentity::generate());
        scene.prove(frame, &bob);
        scene.bob = bob;
    }

    /// TASK-170 §7.1: the author's channel post goes under the pair, its row
    /// keeps the signed LXMF, and B's proof of the pair packet marks it
    /// delivered.
    #[tokio::test]
    async fn a_channel_post_under_the_pair_is_delivered_by_its_proof() {
        use min_store::outbox::{PayloadKind, Status};
        let mut scene = Scene::new();
        scene.confirm_pair();
        scene.seed_bob_path();
        scene.command(post(&scene, "post")).await;
        let [frame] = &scene.out.take()[..] else {
            panic!("one packet")
        };
        let token = DataPacket::from_bytes(frame).expect("Data").encrypted_token;
        assert!(
            min_crypto::pair_envelope::open(&scene.bob, &token, |_| Some(zeroize::Zeroizing::new(
                [0x5E; min_crypto::pair_envelope::PAIR_SEED_LEN]
            )))
            .is_ok(),
            "sealed under the confirmed pair"
        );
        let row = post_row(&scene, "post");
        assert_eq!(row.payload_kind, PayloadKind::SignedLxmf);
        let lxmf = min_lxmf::parse(&row.payload).expect("the signed LXMF");
        assert_eq!(lxmf.channel_id.as_deref(), Some(CHANNEL));
        assert_eq!(row.status, Status::InFlight);
        bob_proves(&mut scene, frame);
        assert_eq!(post_row(&scene, "post").status, Status::DeliveredPacket);
    }

    /// TASK-170 §7.1: a post to a member with no part B waits for it; its
    /// row stays in flight with the signed LXMF, so a restart sends it again.
    #[tokio::test]
    async fn a_channel_post_without_part_b_waits_and_keeps_its_row() {
        use min_store::outbox::{PayloadKind, Status};
        let mut scene = Scene::new();
        scene.hold_prekey(HeldPrekey::None);
        scene.seed_bob_path();
        scene.command(post(&scene, "post")).await;
        assert!(scene.out.take().is_empty(), "nothing classic on the wire");
        assert_eq!(scene.metrics.snapshot().needs_bundle_queued, 1);
        let row = post_row(&scene, "post");
        assert_eq!(row.payload_kind, PayloadKind::SignedLxmf);
        assert_eq!(row.status, Status::InFlight);
    }

    /// TASK-170 §7.1: a post the bundle wait cannot take fails.
    #[tokio::test]
    async fn a_channel_post_the_bundle_wait_drops_fails() {
        use min_store::outbox::Status;
        let mut scene = Scene::new();
        scene.hold_prekey(HeldPrekey::None);
        scene.seed_bob_path();
        for n in 0..crate::pair::wait::NEEDS_BUNDLE_PER_PEER_MSGS {
            let wire = scene.message(format!("{n}").as_bytes());
            assert_eq!(scene.send_outcome(&wire).await, OpportunisticSend::Held);
        }
        scene.command(post(&scene, "post")).await;
        assert_eq!(post_row(&scene, "post").status, Status::Dead);
    }

    /// TASK-170 §7.1: after a restart the post's row goes through the funnel
    /// again on the outbox tick — the startup replay leaves it pending, since
    /// the pairs are not at hand there.
    #[tokio::test]
    async fn a_post_row_replays_through_the_funnel() {
        use min_store::outbox::{OutboxInsertFull, PayloadKind, Status};
        let mut scene = Scene::new();
        scene.confirm_pair();
        scene.seed_bob_path();
        let now_ms = Clock::real().unix_ms_i64();
        let signed = min_lxmf::build_channel_post(
            &scene.alice,
            scene.bob_dest.hash,
            Clock::real().unix_secs_f64(),
            b"post",
            CHANNEL,
        );
        scene
            .state
            .store
            .outbox_insert_full(OutboxInsertFull {
                send_id: "post",
                dest_hash: scene.bob_dest.hash,
                payload: &signed,
                payload_kind: PayloadKind::SignedLxmf,
                title: None,
                content: b"post",
                now_ms,
                expires_at_ms: None,
                reply_to: None,
                reply_quote: None,
                lxmf_timestamp_f64: None,
                image_bytes: None,
                image_type: None,
                file_name: None,
                file_bytes: None,
                file_id: None,
                voice: false,
            })
            .expect("insert");
        let mut steps = super::prepare_replay(&mut scene.state.store, now_ms);
        let Some((_, step @ super::OutboxRowStep::Seal(_))) = steps.pop() else {
            panic!("one row to seal")
        };
        assert!(steps.is_empty());
        super::dispatch_outbox_row(step, &scene.sink);
        assert!(
            scene.out.take().is_empty(),
            "the startup replay sends nothing"
        );
        assert_eq!(post_row(&scene, "post").status, Status::Pending);
        let config = Config::default();
        super::ticks::on_outbox_tick(
            Clock::real(),
            &config,
            super::DeliveryPolicy::from_config(&config.outbox),
            &Arc::clone(&scene.alice),
            &scene.alice_dest,
            &scene.out,
            &scene.sink,
            &mut scene.state,
        )
        .await;
        let frames = scene.out.take();
        let [frame] = &frames[..] else {
            panic!("one packet, and no Link to B")
        };
        assert_eq!(post_row(&scene, "post").status, Status::InFlight);
        bob_proves(&mut scene, frame);
        assert_eq!(post_row(&scene, "post").status, Status::DeliveredPacket);
    }

    /// TASK-188 path 3, TASK-170 §7.1: a post to a member with no path keeps
    /// its channel while the path resolves, and then goes through the
    /// funnel.
    #[tokio::test]
    async fn a_channel_post_to_a_peer_with_no_path_keeps_its_channel() {
        use min_store::outbox::{PayloadKind, Status};
        let mut scene = Scene::new();
        scene.confirm_pair();
        scene.command(post(&scene, "post")).await;
        assert_eq!(scene.out.take().len(), 1, "the path request");
        let row = post_row(&scene, "post");
        assert_eq!(row.payload_kind, PayloadKind::SignedLxmf);
        assert_eq!(row.status, Status::Pending);
        let lxmf = min_lxmf::parse(&row.payload).expect("the signed LXMF");
        assert_eq!(lxmf.channel_id.as_deref(), Some(CHANNEL));

        scene.seed_bob_path();
        let resolve = scene
            .state
            .paths
            .pending_path
            .remove(&scene.bob_dest.hash)
            .expect("the post waits for its path");
        for waiter in resolve.waiters {
            super::resume_pending_send(
                Clock::real(),
                waiter,
                resolve.attempt,
                scene.bob_dest.hash,
                &scene.bob.public(),
                &scene.alice,
                &scene.out,
                &scene.sink,
                &mut scene.state,
            )
            .await;
        }
        let [frame] = &scene.out.take()[..] else {
            panic!("one packet")
        };
        let token = DataPacket::from_bytes(frame).expect("Data").encrypted_token;
        assert!(
            min_crypto::pair_envelope::open(&scene.bob, &token, |_| Some(zeroize::Zeroizing::new(
                [0x5E; min_crypto::pair_envelope::PAIR_SEED_LEN]
            )))
            .is_ok(),
            "sealed under the confirmed pair"
        );
        assert_eq!(
            post_row(&scene, "post").payload,
            row.payload,
            "the same post"
        );
        bob_proves(&mut scene, frame);
        assert_eq!(post_row(&scene, "post").status, Status::DeliveredPacket);
    }

    /// TASK-188 path 2: the delivery tick gives a post's row no offline leg,
    /// which would send it as a 1-1 body without its channel.
    #[tokio::test]
    async fn the_delivery_tick_gives_a_post_no_offline_leg() {
        let mut scene = Scene::new();
        scene.confirm_pair();
        scene.seed_bob_path();
        scene.command(post(&scene, "post")).await;
        assert_eq!(scene.out.take().len(), 1);
        let mut config = Config::default();
        config.outbox.offline_handoff_after_attempts = 0;
        super::ticks::on_outbox_tick(
            Clock::real(),
            &config,
            super::DeliveryPolicy::from_config(&config.outbox),
            &Arc::clone(&scene.alice),
            &scene.alice_dest,
            &scene.out,
            &scene.sink,
            &mut scene.state,
        )
        .await;
        assert!(scene.out.take().is_empty(), "nothing more on the wire");
        assert_eq!(post_row(&scene, "post").waiting_peer_since_ms, None);
    }

    #[tokio::test]
    async fn a_send_past_the_peer_cap_is_dropped() {
        let mut scene = Scene::new();
        scene.hold_prekey(HeldPrekey::None);
        for n in 0..crate::pair::wait::NEEDS_BUNDLE_PER_PEER_MSGS {
            let wire = scene.message(format!("{n}").as_bytes());
            assert_eq!(scene.send_outcome(&wire).await, OpportunisticSend::Held);
        }
        let wire = scene.message(b"one too many");
        assert_eq!(scene.send_outcome(&wire).await, OpportunisticSend::Dropped);
        assert_eq!(scene.metrics.snapshot().needs_bundle_dropped_cap, 1);
    }
}

/// TASK-170 §3.0 step 4b: a storage node takes its clients' own bundles off
/// their sync Links and serves them from its cache to anyone with a Link.
mod bundle_relay_node_tests {
    use super::delivery_tick_establish_tests::minimal_state;
    use super::*;
    use crate::bundle_relay::OwnCached;
    use min_ratchet::pq_bundle::{PqBundleCached, PqBundleWant};
    use min_ratchet::prekey_rotation::OfflinePrekeyStore;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Capture(Mutex<Vec<Vec<u8>>>);
    impl Capture {
        fn take(&self) -> Vec<Vec<u8>> {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }
    impl Transport for Capture {
        async fn broadcast(&self, bytes: Vec<u8>) -> usize {
            self.0.lock().unwrap().push(bytes);
            1
        }
        async fn broadcast_except(&self, _e: TransportAddr, bytes: Vec<u8>) -> usize {
            self.broadcast(bytes).await
        }
        async fn send_to(&self, _a: TransportAddr, bytes: Vec<u8>) -> std::io::Result<()> {
            self.broadcast(bytes).await;
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    const SYNC_LINK: [u8; 16] = [0x51; 16];
    const ASK_LINK: [u8; 16] = [0x52; 16];
    const KEY: [u8; 64] = [0x7E; 64];

    struct Node {
        me: Arc<PrivateIdentity>,
        dest: Destination,
        config: crate::config::Config,
        own_prekeys: OfflinePrekeyStore,
        state: NodeLoopState,
        out: Capture,
        metrics: Arc<Metrics>,
        sink: Option<EventSink>,
        _events: mpsc::Receiver<NodeEvent>,
    }

    fn identity() -> (PrivateIdentity, Destination) {
        let me = PrivateIdentity::generate();
        let dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        (me, dest)
    }

    fn now_s() -> u64 {
        Clock::real().unix_secs()
    }

    impl Node {
        fn new(propagation: bool) -> Self {
            let (me, dest) = identity();
            let mut config = crate::config::Config::default();
            config.propagation.enabled = propagation;
            let (tx, events) = mpsc::channel::<NodeEvent>(256);
            let metrics = Arc::new(Metrics::default());
            Self {
                me: Arc::new(me),
                state: minimal_state(dest.hash),
                dest,
                config,
                own_prekeys: OfflinePrekeyStore::new(now_s()),
                out: Capture::default(),
                sink: Some(EventSink::test(tx).with_metrics(Arc::clone(&metrics))),
                metrics,
                _events: events,
            }
        }

        /// A Link to this node, of `target`, upgraded to `peer` or classic.
        fn link(
            &mut self,
            link_id: [u8; 16],
            target: crate::link::state::LinkTargetKind,
            peer: Option<(&PrivateIdentity, [u8; ADDRESS_LEN])>,
        ) {
            self.link_as(
                link_id,
                target,
                peer,
                crate::link::state::LinkRole::Responder,
            );
        }

        /// A Link of this node in `role`.
        fn link_as(
            &mut self,
            link_id: [u8; 16],
            target: crate::link::state::LinkTargetKind,
            peer: Option<(&PrivateIdentity, [u8; ADDRESS_LEN])>,
            role: crate::link::state::LinkRole,
        ) {
            let mut pq = crate::link::state::LinkPq::default();
            if let Some((identity, address)) = peer {
                pq.security = crate::link::state::LinkSecurity::Upgraded(Box::new(
                    min_ratchet::link_upgrade::VerifiedPeer {
                        address,
                        identity: identity.public(),
                    },
                ));
            }
            let now = std::time::Instant::now();
            let evicted = self
                .state
                .link_registry
                .insert(crate::link::state::LinkSession {
                    established_hops: None,
                    link_id,
                    derived_key: Zeroizing::new(KEY),
                    role,
                    target_kind: target,
                    state: crate::link::state::LinkState::Active,
                    activated_at: now,
                    last_inbound: now,
                    last_keepalive_sent: None,
                    awaiting_reply_since: None,
                    verified_identity: None,
                    rtt: Some(0.05),
                    responder_lp_wire: None,
                    source: None,
                    pq,
                    mtu: min_packet::RNS_MTU,
                });
            assert!(evicted.is_none(), "scene: room for the Link");
            self.state.resources.resource_links.insert(
                link_id,
                ResourceLinkContext::new(KEY, link_id, role, min_packet::RNS_MTU),
            );
        }

        /// The far end of `link_id` and this node run Resource frames to
        /// their end, starting with `to_node` and what this node already
        /// sent; what the far end assembled.
        async fn pump(
            &mut self,
            link_id: [u8; 16],
            far: &mut ResourceLinkContext,
            mut to_node: Vec<(u8, Vec<u8>)>,
        ) -> Vec<Vec<u8>> {
            let (legacy_dk, _) =
                min_ratchet::pqxdh::derive_static_mlkem_from_seed(&self.me.mlkem_derivation_seed());
            let gate = crate::propagation::PropagationGate::from_config(&self.config.propagation);
            let mut assembled = Vec::new();
            for _round in 0..256 {
                for (ctx, payload) in to_node.drain(..) {
                    super::recv_resource::on_resource_data(
                        DataPacket::new_for_link(link_id, payload, ctx),
                        link_id,
                        Clock::real(),
                        &self.config,
                        &self.me,
                        &None,
                        &legacy_dk,
                        &self.own_prekeys,
                        &gate,
                        &self.out,
                        &self.sink,
                        &mut self.state,
                    )
                    .await;
                }
                let to_far = self.out.take();
                if to_far.is_empty() {
                    break;
                }
                for frame in to_far {
                    // What is not Data on this Link — a pull this node
                    // started elsewhere — is not the far end's.
                    let Ok(pkt) = DataPacket::from_bytes(&frame) else {
                        continue;
                    };
                    if pkt.target != min_packet::DataTarget::Link(link_id) {
                        continue;
                    }
                    let out = far.on_link_packet(pkt.context, &pkt.encrypted_token, 1.0);
                    assembled.extend(out.completed_lxmf);
                    to_node.extend(out.sends);
                }
            }
            assembled
        }

        /// The far end of the sync Link pushes `wire` onto this node.
        async fn take_push(&mut self, wire: &[u8]) {
            let mut far = ResourceLinkContext::new(
                KEY,
                SYNC_LINK,
                crate::events::LinkRole::Initiator,
                min_packet::RNS_MTU,
            );
            let adv = far
                .start_send_untracked(wire, &random4(), &random4())
                .expect("start")
                .expect("an ADV");
            self.pump(SYNC_LINK, &mut far, vec![adv]).await;
        }

        /// A stranger asks this node for the cache answer about `wanted`;
        /// what it assembled.
        async fn ask(&mut self, wanted: &[u8; ADDRESS_LEN]) -> Vec<Vec<u8>> {
            self.ask_on(ASK_LINK, wanted).await
        }

        /// [`Self::ask`] on `link_id`.
        async fn ask_on(&mut self, link_id: [u8; 16], wanted: &[u8; ADDRESS_LEN]) -> Vec<Vec<u8>> {
            let request = crate::pq_bundle_session::seal_split_request(
                wanted,
                PqBundleWant::Cached,
                &crate::pq_bundle_session::new_pull_challenge(),
                &link_id,
                crate::link::state::LinkRole::Initiator,
                &KEY,
            );
            let data =
                DataPacket::new_for_link(link_id, request, min_packet::CONTEXT_PQ_BUNDLE_REQ);
            let gate = crate::propagation::PropagationGate::from_config(&self.config.propagation);
            super::recv_data::on_link_data(
                data,
                TransportAddr::Tcp("127.0.0.1:1".parse().unwrap()),
                Clock::real(),
                &self.config,
                &self.me,
                &self.dest,
                &None,
                &mut self.own_prekeys,
                &gate,
                &self.out,
                &self.sink,
                &mut self.state,
            )
            .await;
            let mut far = ResourceLinkContext::new(
                KEY,
                link_id,
                crate::events::LinkRole::Initiator,
                min_packet::RNS_MTU,
            );
            self.pump(link_id, &mut far, Vec::new()).await
        }
    }

    impl Node {
        /// This node takes `frame` if it is Data on `link_id`; whether it was.
        async fn deliver(&mut self, link_id: [u8; 16], frame: &[u8]) -> bool {
            let Ok(pkt) = DataPacket::from_bytes(frame) else {
                return false;
            };
            if pkt.target != min_packet::DataTarget::Link(link_id) {
                return false;
            }
            let gate = crate::propagation::PropagationGate::from_config(&self.config.propagation);
            if is_resource_context(pkt.context) {
                let (legacy_dk, _) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(
                    &self.me.mlkem_derivation_seed(),
                );
                super::recv_resource::on_resource_data(
                    pkt,
                    link_id,
                    Clock::real(),
                    &self.config,
                    &self.me,
                    &None,
                    &legacy_dk,
                    &self.own_prekeys,
                    &gate,
                    &self.out,
                    &self.sink,
                    &mut self.state,
                )
                .await;
            } else {
                super::recv_data::on_link_data(
                    pkt,
                    TransportAddr::Tcp("127.0.0.1:1".parse().unwrap()),
                    Clock::real(),
                    &self.config,
                    &self.me,
                    &self.dest,
                    &None,
                    &mut self.own_prekeys,
                    &gate,
                    &self.out,
                    &self.sink,
                    &mut self.state,
                )
                .await;
            }
            true
        }
    }

    impl Node {
        /// The held sends' tick at `now`.
        async fn tick_blocked(&mut self, now: tokio::time::Instant) {
            super::drive_blocked_sends(
                &self.me,
                &self.out,
                &self.sink,
                Clock::real().unix_ms_i64(),
                now,
                &mut self.state,
            )
            .await;
        }

        /// The held messages' tick at `now`.
        async fn tick_held(&mut self, now: tokio::time::Instant) {
            super::drive_held_inbound(
                Clock::real(),
                &self.me,
                &self.out,
                &self.sink,
                false,
                now,
                &mut self.state,
            )
            .await;
        }
    }

    impl Node {
        /// The wait's tick at `now`.
        async fn tick(&mut self, now: tokio::time::Instant) {
            super::drive_bundle_wait(
                &self.me,
                &self.out,
                &self.sink,
                Clock::real().unix_ms_i64(),
                now,
                &mut self.state,
            )
            .await;
        }

        /// The path-retry tick, as the node loop runs it.
        async fn path_retry(&mut self) {
            super::path_retry::on_path_retry(
                Clock::real(),
                &self.config,
                &Arc::clone(&self.me),
                &self.dest,
                &self.out,
                &self.sink,
                &PathfinderConfig::default(),
                &mut self.state,
            )
            .await;
        }
    }

    /// TASK-866 (the stand, 2026-12-24): a peer that lost the pair sent a file
    /// and nothing else. Its Resource frames on the proved Link are its sign
    /// of life, so the mark it left unproven ends the pair. A classical Link
    /// proves nobody, and silence judges nothing.
    #[tokio::test]
    async fn resource_frames_on_a_proved_link_are_a_sign_of_life() {
        let delivery = crate::link::state::LinkTargetKind::Delivery;
        let (peer, peer_dest) = identity();
        for (proved, sends, want) in [(true, true, 1), (true, false, 0), (false, true, 0)] {
            let mut node = Node::new(false);
            node.link(
                SYNC_LINK,
                delivery,
                proved.then_some((&peer, peer_dest.hash)),
            );
            let sent_at = tokio::time::Instant::now();
            node.state
                .pairs
                .proofs
                .record_service(peer_dest.hash, sent_at);
            if sends {
                node.take_push(&[0x5A; 2_000]).await;
            }
            let dead = node.state.pairs.proofs.verdict(
                tokio::time::Instant::now() + crate::pair::proof::PAIR_PROOF_WAIT,
                |_| crate::pair::proof::PAIR_PROOF_WAIT,
            );
            assert_eq!(dead.len(), want, "proved {proved}, sends {sends}");
        }
    }

    /// TASK-866: a copy of a Resource frame taken before the mark went — over
    /// a second interface, or replayed — says nothing of the peer now.
    #[tokio::test]
    async fn a_repeated_resource_frame_is_no_sign_of_life() {
        let (peer, peer_dest) = identity();
        let mut node = Node::new(false);
        node.link(
            SYNC_LINK,
            crate::link::state::LinkTargetKind::Delivery,
            Some((&peer, peer_dest.hash)),
        );
        let mut far = ResourceLinkContext::new(
            KEY,
            SYNC_LINK,
            crate::events::LinkRole::Initiator,
            min_packet::RNS_MTU,
        );
        let (ctx, payload) = far
            .start_send_untracked(&[0x5A; 2_000], &random4(), &random4())
            .expect("start")
            .expect("an ADV");
        let frame = DataPacket::new_for_link(SYNC_LINK, payload, ctx).to_bytes();
        let dead_after = |node: &mut Node| {
            let due = tokio::time::Instant::now() + crate::pair::proof::PAIR_PROOF_WAIT;
            node.state
                .pairs
                .proofs
                .verdict(due, |_| crate::pair::proof::PAIR_PROOF_WAIT)
                .len()
        };
        assert!(node.deliver(SYNC_LINK, &frame).await, "scene: a frame");
        node.state
            .pairs
            .proofs
            .record_service(peer_dest.hash, tokio::time::Instant::now());
        assert!(node.deliver(SYNC_LINK, &frame).await, "scene: its copy");
        assert_eq!(dead_after(&mut node), 0, "a copy is no life");
        node.take_push(&[0x5B; 2_000]).await;
        assert_eq!(dead_after(&mut node), 1, "control: a new frame is");
    }

    /// `a` and `b` run what they send each other on `link_id` to its end;
    /// what either sent elsewhere.
    async fn exchange(a: &mut Node, b: &mut Node, link_id: [u8; 16]) -> Vec<Vec<u8>> {
        let mut elsewhere = Vec::new();
        for _round in 0..256 {
            let from_a = a.out.take();
            let from_b = b.out.take();
            if from_a.is_empty() && from_b.is_empty() {
                break;
            }
            for frame in from_a {
                if !b.deliver(link_id, &frame).await {
                    elsewhere.push(frame);
                }
            }
            for frame in from_b {
                if !a.deliver(link_id, &frame).await {
                    elsewhere.push(frame);
                }
            }
        }
        elsewhere
    }

    /// A client's own bundle, as its sync leg pushes it.
    fn own_bundle(me: &PrivateIdentity, dest: &Destination) -> Vec<u8> {
        OwnCached::build(me, dest, &OfflinePrekeyStore::new(now_s())).wire
    }

    #[tokio::test]
    async fn a_storage_node_keeps_its_clients_push_and_serves_it_to_a_stranger() {
        let mut node = Node::new(true);
        let (client, client_dest) = identity();
        node.link(
            SYNC_LINK,
            crate::link::state::LinkTargetKind::Propagation,
            Some((&client, client_dest.hash)),
        );
        node.link(ASK_LINK, crate::link::state::LinkTargetKind::Delivery, None);
        let pushed = own_bundle(&client, &client_dest);
        node.take_push(&pushed).await;
        assert!(
            node.state
                .store
                .bundle_cache_get_pushed(&client_dest.hash, now_s())
                .unwrap()
                .is_some(),
            "the push is kept as the client's"
        );

        let served = node.ask(&client_dest.hash).await;
        assert_eq!(served, vec![pushed], "the stranger gets the client's push");
        PqBundleCached::from_bytes(&served[0])
            .unwrap()
            .verify(&client_dest.hash)
            .expect("a bundle of the client");
        let (_, stranger) = identity();
        assert!(
            node.ask(&stranger.hash).await.is_empty(),
            "no answer about an address that pushed nothing"
        );
    }

    /// The push is the bundle of the address the sync Link proved, and only
    /// a sync Link carries one; otherwise nothing is kept.
    #[tokio::test]
    async fn a_push_not_of_the_proved_client_or_off_a_sync_link_is_not_kept() {
        let (client, client_dest) = identity();
        let (other, other_dest) = identity();
        for (target, bundle_of, case) in [
            (
                crate::link::state::LinkTargetKind::Propagation,
                (&other, &other_dest),
                "another address's bundle",
            ),
            (
                crate::link::state::LinkTargetKind::Delivery,
                (&client, &client_dest),
                "a delivery Link",
            ),
        ] {
            let mut node = Node::new(true);
            node.link(SYNC_LINK, target, Some((&client, client_dest.hash)));
            node.take_push(&own_bundle(bundle_of.0, bundle_of.1)).await;
            for dest in [client_dest.hash, other_dest.hash] {
                assert!(
                    node.state
                        .store
                        .bundle_cache_get(&dest, now_s())
                        .unwrap()
                        .is_none(),
                    "{case}: nothing kept"
                );
            }
        }
    }

    /// A node that stores nothing for others keeps no push and serves no
    /// client's bundle, even one its table holds.
    #[tokio::test]
    async fn a_node_without_propagation_keeps_no_push_and_serves_no_client() {
        let mut node = Node::new(false);
        let (client, client_dest) = identity();
        node.link(
            SYNC_LINK,
            crate::link::state::LinkTargetKind::Propagation,
            Some((&client, client_dest.hash)),
        );
        node.link(ASK_LINK, crate::link::state::LinkTargetKind::Delivery, None);
        let pushed = own_bundle(&client, &client_dest);
        node.take_push(&pushed).await;
        assert!(node
            .state
            .store
            .bundle_cache_get(&client_dest.hash, now_s())
            .unwrap()
            .is_none());

        crate::bundle_relay::take_client_push(
            &pushed,
            &client_dest.hash,
            &node.state.store,
            now_s(),
        )
        .expect("scene: the table holds the client's push");
        assert!(node.ask(&client_dest.hash).await.is_empty());
    }

    fn message(from: &PrivateIdentity, to: &Destination) -> crate::pair::wait::WaitPayload {
        let wire = min_lxmf::build(from, to.hash, Clock::real().unix_secs_f64(), b"hello");
        crate::pair::wait::WaitPayload::Wire(Arc::from(wire))
    }

    /// TASK-594: a sync raised under a throwaway identity names none of the
    /// contacts whose bundles wait, then or on a later tick: the set repeats
    /// from visit to visit and would tie the unnamed visits together. The
    /// named arm asks, so the arm without asking is not a scene that never
    /// reached the question.
    #[tokio::test]
    async fn an_unnamed_sync_names_no_waiting_contact_to_the_storage_node() {
        for unnamed in [false, true] {
            let mut alice = Node::new(false);
            let (_bob, bob_dest) = identity();
            alice.link_as(
                SYNC_LINK,
                crate::link::state::LinkTargetKind::Propagation,
                None,
                crate::link::state::LinkRole::Initiator,
            );
            let now = tokio::time::Instant::now();
            let alice_me = Arc::clone(&alice.me);
            alice
                .state
                .pairs
                .wait
                .push(bob_dest.hash, message(&alice_me, &bob_dest), now)
                .expect("scene: the send waits");
            // A contact met through a card: Alice has mailboxes to walk, so
            // the unnamed sync stays on its Link as in the app.
            alice
                .state
                .rendezvous
                .set(bob_dest.hash, zeroize::Zeroizing::new([7u8; 32]));
            super::client_channel::start_sync(
                SYNC_LINK,
                alice.dest.hash,
                [0x22; ADDRESS_LEN],
                unnamed,
                std::time::Duration::from_secs(30),
                Clock::real(),
                &alice.out,
                &alice.sink,
                &mut alice.state,
            )
            .await;
            alice.tick(now).await;
            assert_eq!(
                alice.metrics.snapshot().bundle_cached_asked,
                u64::from(!unnamed),
                "unnamed = {unnamed}"
            );
            assert_eq!(
                alice.metrics.snapshot().prop_sync_unnamed,
                u64::from(unnamed),
                "unnamed = {unnamed}: the arm ran its branch"
            );
        }
    }

    /// §3.0 order item 2: a peer that waits for its bundle with no path is
    /// asked of the storage node over the sync Link, and the answer binds it
    /// and releases its wait. A peer with a path, whose direct pull runs,
    /// is not asked, and the node is not asked twice within the window.
    #[tokio::test]
    async fn a_waiting_peer_without_a_path_is_asked_of_the_storage_node_and_released() {
        let mut pn = Node::new(true);
        let mut alice = Node::new(false);
        let (bob, bob_dest) = identity();
        let (carol, carol_dest) = identity();
        crate::bundle_relay::take_client_push(
            &own_bundle(&bob, &bob_dest),
            &bob_dest.hash,
            &pn.state.store,
            now_s(),
        )
        .expect("scene: B pushed its bundle onto the node");
        let alice_me = Arc::clone(&alice.me);
        pn.link(
            SYNC_LINK,
            crate::link::state::LinkTargetKind::Propagation,
            Some((&alice_me, alice.dest.hash)),
        );
        alice.link_as(
            SYNC_LINK,
            crate::link::state::LinkTargetKind::Propagation,
            None,
            crate::link::state::LinkRole::Initiator,
        );
        alice.state.bundles.bundle_relay.sync_link = Some(SYNC_LINK);
        alice.state.paths.path_table.seed(
            carol_dest.hash,
            min_path::PathEntry {
                public_identity: carol.public(),
                hops: 1,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        let now = tokio::time::Instant::now();
        for to in [&bob_dest, &carol_dest] {
            alice
                .state
                .pairs
                .wait
                .push(to.hash, message(&alice_me, to), now)
                .expect("scene: the send waits");
        }

        alice.tick(now).await;
        assert_eq!(alice.metrics.snapshot().bundle_cached_asked, 1, "B only");
        exchange(&mut alice, &mut pn, SYNC_LINK).await;

        let snap = alice.metrics.snapshot();
        assert_eq!(snap.bundle_cached_bound, 1);
        assert!(!alice.state.pairs.wait.holds(&bob_dest.hash), "B released");
        assert_eq!(alice.state.pairs.proofs.unproven(&bob_dest.hash), 1);
        assert!(
            alice.state.pairs.proofs.bytes() > 0,
            "§7.3: the released send is kept for a dead pair to send again"
        );
        assert!(alice.state.pairs.wait.holds(&carol_dest.hash));
        let row = alice
            .state
            .store
            .known_dest_get(bob_dest.hash)
            .unwrap()
            .expect("B is known");
        assert!(row.is_pq_bound());
        assert!(row.prekey.is_some());
        let kept = alice
            .state
            .store
            .bundle_cache_get(&bob_dest.hash, now_s())
            .unwrap()
            .expect("§3.0: the bound answer is kept in the cache");
        assert_eq!(kept.valid_until, row.prekey.unwrap().valid_until);

        alice.tick(now + std::time::Duration::from_secs(1)).await;
        assert_eq!(
            alice.metrics.snapshot().bundle_cached_asked,
            1,
            "nobody asked again within the window"
        );
    }

    /// An answer binds only the question this node asked on that Link.
    #[tokio::test]
    async fn a_cache_answer_to_no_question_on_its_link_binds_nothing() {
        let mut alice = Node::new(false);
        let (bob, bob_dest) = identity();
        alice.link(
            SYNC_LINK,
            crate::link::state::LinkTargetKind::Propagation,
            None,
        );
        let alice_me = Arc::clone(&alice.me);
        let now = tokio::time::Instant::now();
        alice
            .state
            .pairs
            .wait
            .push(bob_dest.hash, message(&alice_me, &bob_dest), now)
            .unwrap();
        let answer = own_bundle(&bob, &bob_dest);
        alice.take_push(&answer).await;
        alice
            .state
            .bundles
            .bundle_relay
            .note_asked(bob_dest.hash, ASK_LINK, [1; 10], now);
        alice.take_push(&answer).await;
        assert!(alice
            .state
            .store
            .known_dest_get(bob_dest.hash)
            .unwrap()
            .is_none());
        assert!(alice.state.pairs.wait.holds(&bob_dest.hash));
        assert_eq!(alice.metrics.snapshot().bundle_cached_bound, 0);
    }

    /// §3.0: a part B refused past the future ceiling or as a rollback is
    /// counted, whichever source brought it.
    #[test]
    fn a_refused_part_b_is_counted_by_its_reason() {
        use crate::pq_bundle_session::BundleBindError;
        let node = Node::new(false);
        for refused in [
            BundleBindError::Future {
                valid_until: 2,
                ceiling: 1,
            },
            BundleBindError::Rollback { held: 2, got: 1 },
            BundleBindError::Store("x".into()),
        ] {
            super::bundle_relay::note_bind_refused(&node.sink, &refused);
        }
        let snap = node.metrics.snapshot();
        assert_eq!(
            (snap.bundle_part_b_future, snap.bundle_part_b_rollback),
            (1, 1)
        );
    }

    /// §3.0 "what is kept": a direct pull binds part A and then part B of
    /// the owner on one Link, and the two make one bundle in the cache —
    /// what a phone later hands to a member of a shared group.
    #[tokio::test]
    async fn a_direct_pull_keeps_both_parts_as_one_bundle_in_the_cache() {
        const PULL_LINK: [u8; 16] = [0x55; 16];
        let mut alice = Node::new(false);
        alice.config.ratchet.pq_bundle_eager_prekey = true;
        let mut bob = Node::new(false);
        let bob_dest = bob.dest.hash;
        alice.link_as(
            PULL_LINK,
            crate::link::state::LinkTargetKind::Delivery,
            None,
            crate::link::state::LinkRole::Initiator,
        );
        bob.link(
            PULL_LINK,
            crate::link::state::LinkTargetKind::Delivery,
            None,
        );
        alice.state.paths.path_table.seed(
            bob_dest,
            min_path::PathEntry {
                public_identity: bob.me.public(),
                hops: 1,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        let challenge = [0x44; 10];
        let now = tokio::time::Instant::now();
        alice.state.bundles.bundle_pulls.insert(
            PULL_LINK,
            crate::pq_bundle_session::BundlePull {
                peer: bob_dest,
                want: PqBundleWant::Verify,
                created_at: now,
                phase: crate::pq_bundle_session::BundlePullPhase::AwaitingBundle {
                    req_wire: Vec::new(),
                    last_req_sent: now,
                    attempts: 0,
                },
                lr_wire: Vec::new(),
                challenge,
                last_lr_sent: now,
                last_progress: now,
                part_a: None,
            },
        );
        let request = crate::pq_bundle_session::seal_split_request(
            &bob_dest,
            PqBundleWant::Verify,
            &challenge,
            &PULL_LINK,
            crate::link::state::LinkRole::Initiator,
            &KEY,
        );
        let request =
            DataPacket::new_for_link(PULL_LINK, request, min_packet::CONTEXT_PQ_BUNDLE_REQ);
        assert!(bob.deliver(PULL_LINK, &request.to_bytes()).await);
        exchange(&mut alice, &mut bob, PULL_LINK).await;

        let prekey = alice
            .state
            .store
            .known_dest_get(bob_dest)
            .unwrap()
            .and_then(|row| row.prekey)
            .expect("scene: both parts bound");
        let kept = alice
            .state
            .store
            .bundle_cache_get(&bob_dest, now_s())
            .unwrap()
            .expect("the pull is kept in the cache");
        assert_eq!(kept.valid_until, prekey.valid_until);
        let cached = PqBundleCached {
            core_pub: kept.core_pub,
            part_a: min_ratchet::pq_bundle::PqBundlePartA::from_bytes(&kept.part_a).unwrap(),
            part_b: min_ratchet::pq_bundle::PqBundlePartB::from_bytes(&kept.part_b).unwrap(),
        };
        cached
            .verify(&bob_dest)
            .expect("the kept row is B's bundle as a cache answer");
    }

    /// A group of `node` with `members` joined; the group id.
    fn group_of(node: &mut Node, members: &[(&PrivateIdentity, [u8; ADDRESS_LEN])]) -> Vec<u8> {
        let now = Clock::real().unix_ms_i64();
        let dests: Vec<_> = members.iter().map(|(_, dest)| *dest).collect();
        let gid = node
            .state
            .group_registry
            .create_group(&node.me, &dests, &mut node.state.store, now)
            .expect("create_group");
        for (member, dest) in members {
            let kp = crate::group::session::GroupRegistry::new()
                .handle_kp_request(member, node.dest.hash, now)
                .expect("kp_req");
            node.state
                .group_registry
                .handle_kp_response(*dest, &kp, &mut node.state.store)
                .expect("kp_resp")
                .expect("pending invite matched");
        }
        gid
    }

    /// `owner`'s bundle as this node verified and kept it.
    fn kept_bundle(node: &Node, owner: &PrivateIdentity, dest: &Destination) {
        let cached = PqBundleCached::from_bytes(&own_bundle(owner, dest)).unwrap();
        crate::bundle_relay::keep_bound(
            &node.state.store,
            &min_store::bundle_cache::CachedBundle {
                dest_hash: dest.hash,
                core_pub: cached.core_pub,
                part_a: cached.part_a.to_bytes(),
                part_b: cached.part_b.to_bytes(),
                valid_until: cached.verify(&dest.hash).unwrap().1.valid_until,
            },
            true,
            false,
            now_s(),
        )
        .expect("scene: the phone keeps the bundle");
    }

    /// §3.0 "who is given a foreign bundle": a phone hands a member's bundle
    /// to a member of the same group, identified on the Link, and to nobody
    /// else — not to a stranger, not over an unidentified Link, and not
    /// about someone outside its groups. Past the Link's answers it says
    /// "busy"; where it has no right it stays silent whatever the share.
    #[tokio::test]
    async fn a_phone_hands_a_members_bundle_only_to_a_member_of_the_same_group() {
        let mut phone = Node::new(false);
        phone.config.bundle_serve.member_answers_per_link = 1;
        let (carol, carol_dest) = identity();
        let (bob, bob_dest) = identity();
        let (dave, dave_dest) = identity();
        let (erin, erin_dest) = identity();
        group_of(
            &mut phone,
            &[
                (&carol, carol_dest.hash),
                (&bob, bob_dest.hash),
                (&dave, dave_dest.hash),
            ],
        );
        for (who, dest) in [(&bob, &bob_dest), (&dave, &dave_dest), (&erin, &erin_dest)] {
            kept_bundle(&phone, who, dest);
        }
        let (stranger, stranger_dest) = identity();
        const CAROL: [u8; 16] = [0x61; 16];
        const STRANGER: [u8; 16] = [0x62; 16];
        const ANON: [u8; 16] = [0x63; 16];
        const CAROL_AGAIN: [u8; 16] = [0x64; 16];
        let delivery = crate::link::state::LinkTargetKind::Delivery;
        phone.link(CAROL, delivery, Some((&carol, carol_dest.hash)));
        phone.link(STRANGER, delivery, Some((&stranger, stranger_dest.hash)));
        phone.link(ANON, delivery, None);
        phone.link(CAROL_AGAIN, delivery, Some((&carol, carol_dest.hash)));

        let [answer] = &phone.ask_on(CAROL, &bob_dest.hash).await[..] else {
            panic!("one answer to a member")
        };
        PqBundleCached::from_bytes(answer)
            .unwrap()
            .verify(&bob_dest.hash)
            .expect("B's bundle");
        assert!(phone.ask_on(STRANGER, &bob_dest.hash).await.is_empty());
        assert!(phone.ask_on(ANON, &bob_dest.hash).await.is_empty());
        assert!(
            phone.ask_on(CAROL_AGAIN, &erin_dest.hash).await.is_empty(),
            "kept, but not a member"
        );
        assert_eq!(phone.metrics.snapshot().bundle_busy_sent, 0);

        assert!(phone.ask_on(CAROL, &dave_dest.hash).await.is_empty());
        assert_eq!(
            phone.metrics.snapshot().bundle_busy_sent,
            1,
            "a member past the Link's answers is told busy"
        );
        assert!(phone.ask_on(STRANGER, &dave_dest.hash).await.is_empty());
        assert_eq!(
            phone.metrics.snapshot().bundle_busy_sent,
            1,
            "a stranger is not told busy"
        );
    }

    /// A path to `dest` at `hops`.
    fn seed_path(node: &mut Node, identity: &PrivateIdentity, dest: [u8; ADDRESS_LEN], hops: u8) {
        node.state.paths.path_table.seed(
            dest,
            min_path::PathEntry {
                public_identity: identity.public(),
                hops,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
    }

    impl Node {
        /// §3.0 order item 3 at `now`.
        async fn ask_members(&mut self, now: tokio::time::Instant) {
            super::bundle_relay::ask_members(
                now,
                Clock::real(),
                &self.dest,
                &self.out,
                &self.sink,
                &mut self.state,
            )
            .await;
        }

        /// The one bundle-pull leg in flight, taken with its Link.
        fn take_pull(&mut self) -> ([u8; 16], crate::client_channel::ClientLeg) {
            let links = self.state.client_legs.link_ids();
            let [link_id] = links[..] else {
                panic!("one leg in flight, got {}", links.len())
            };
            let leg = self.state.client_legs.take(&link_id).unwrap();
            assert!(matches!(
                leg,
                crate::client_channel::ClientLeg::BundlePull { .. }
            ));
            (link_id, leg)
        }
    }

    const MEMBER_LINK: [u8; 16] = [0x65; 16];

    /// The scene of §3.0 order item 3: alice waits for bob, who has no path;
    /// alice shares a group with bob, carol (one hop) and dave (two hops);
    /// carol's phone kept bob's bundle and shares a group with alice and bob.
    struct MemberScene {
        alice: Node,
        carol: Node,
        bob: PrivateIdentity,
        bob_dest: Destination,
        dave_dest: Destination,
    }

    fn member_scene() -> MemberScene {
        let mut alice = Node::new(false);
        let mut carol = Node::new(false);
        let (bob, bob_dest) = identity();
        let (dave, dave_dest) = identity();
        let alice_me = Arc::clone(&alice.me);
        let carol_me = Arc::clone(&carol.me);
        group_of(
            &mut alice,
            &[
                (&bob, bob_dest.hash),
                (&carol_me, carol.dest.hash),
                (&dave, dave_dest.hash),
            ],
        );
        group_of(
            &mut carol,
            &[(&alice_me, alice.dest.hash), (&bob, bob_dest.hash)],
        );
        kept_bundle(&carol, &bob, &bob_dest);
        seed_path(&mut alice, &carol_me, carol.dest.hash, 1);
        seed_path(&mut alice, &dave, dave_dest.hash, 2);
        alice
            .state
            .pairs
            .wait
            .push(
                bob_dest.hash,
                message(&alice_me, &bob_dest),
                tokio::time::Instant::now(),
            )
            .expect("scene: the send waits");
        MemberScene {
            alice,
            carol,
            bob,
            bob_dest,
            dave_dest,
        }
    }

    impl MemberScene {
        /// The leg alice raised runs on a Link to carol, upgraded both ways.
        async fn upgrade_to_carol(&mut self, leg: crate::client_channel::ClientLeg) {
            let carol_me = Arc::clone(&self.carol.me);
            let alice_me = Arc::clone(&self.alice.me);
            let delivery = crate::link::state::LinkTargetKind::Delivery;
            self.alice.link_as(
                MEMBER_LINK,
                delivery,
                Some((&carol_me, self.carol.dest.hash)),
                crate::link::state::LinkRole::Initiator,
            );
            self.carol.link(
                MEMBER_LINK,
                delivery,
                Some((&alice_me, self.alice.dest.hash)),
            );
            self.alice.state.client_legs.hold(MEMBER_LINK, leg);
            super::client_channel::on_upgraded(
                MEMBER_LINK,
                Clock::real(),
                &self.alice.out,
                &self.alice.sink,
                &mut self.alice.state,
            )
            .await;
        }
    }

    /// §3.0 order item 3: a peer without a path and without a storage node
    /// is asked of the nearest member of a shared group, over a post-quantum
    /// Link raised for it; the member's cache answer binds the peer and
    /// releases its wait, and nobody else is asked within the window.
    #[tokio::test]
    async fn a_waiting_peer_is_asked_of_the_nearest_member_of_a_shared_group_and_released() {
        let mut scene = member_scene();
        let now = tokio::time::Instant::now();
        scene.alice.ask_members(now).await;
        let carol_dest = scene.carol.dest.hash;
        assert!(
            scene.alice.state.client_legs.pulling_from(&carol_dest),
            "the nearest member"
        );
        let (_, leg) = scene.alice.take_pull();
        scene.alice.out.take();
        scene.upgrade_to_carol(leg).await;
        assert_eq!(scene.alice.metrics.snapshot().bundle_member_asked, 1);
        exchange(&mut scene.alice, &mut scene.carol, MEMBER_LINK).await;

        let bob = scene.bob_dest.hash;
        let snap = scene.alice.metrics.snapshot();
        assert_eq!(snap.bundle_cached_bound, 1);
        assert!(!scene.alice.state.pairs.wait.holds(&bob), "B released");
        assert!(scene
            .alice
            .state
            .store
            .known_dest_get(bob)
            .unwrap()
            .is_some_and(|row| row.is_pq_bound() && row.prekey.is_some()));
    }

    /// TASK-170 (e): a message held until its sender's bundle verifies it,
    /// and a send held until its peer's bundle seals it, are asked of a
    /// member of a shared group past the owner and the storage node, as a
    /// send under a pair is; the member's answer binds the peer and the
    /// held wait is released.
    #[tokio::test]
    async fn a_held_wait_is_asked_of_a_member_of_a_shared_group() {
        for waits in ["held message", "held send"] {
            let mut scene = member_scene();
            let bob = scene.bob_dest.hash;
            scene.alice.state.pairs.wait.take(&bob);
            let now = tokio::time::Instant::now();
            let alice_me = Arc::clone(&scene.alice.me);
            let at_s = Clock::real().unix_secs_f64();
            if waits == "held message" {
                let wire = min_lxmf::build(&scene.bob, scene.alice.dest.hash, at_s, b"hi");
                scene.alice.state.holds.awaiting_sender_bundle.hold(
                    bob,
                    wire,
                    now,
                    crate::held_inbound::SenderKnowledge::PathKnown,
                );
            } else {
                let wire = min_lxmf::build(&alice_me, bob, at_s, b"hi");
                scene
                    .alice
                    .state
                    .holds
                    .blocked_sends
                    .insert(bob, vec![wire]);
            }
            scene.alice.ask_members(now).await;
            assert!(
                !scene.alice.state.client_legs.link_ids().is_empty(),
                "{waits}: a member is asked"
            );
            let (_, leg) = scene.alice.take_pull();
            let crate::client_channel::ClientLeg::BundlePull { member, peers } = leg.clone() else {
                unreachable!()
            };
            assert_eq!(
                (member, peers),
                (scene.carol.dest.hash, vec![bob]),
                "{waits}"
            );
            scene.alice.out.take();
            scene.upgrade_to_carol(leg).await;
            exchange(&mut scene.alice, &mut scene.carol, MEMBER_LINK).await;
            assert_eq!(
                scene.alice.metrics.snapshot().bundle_cached_bound,
                1,
                "{waits}: bob bound from the member's cache"
            );
            scene.alice.tick_held(now).await;
            scene.alice.tick_blocked(now).await;
            assert_eq!(
                (
                    scene.alice.state.holds.awaiting_sender_bundle.len(),
                    scene.alice.state.holds.blocked_sends.len()
                ),
                (0, 0),
                "{waits}: released"
            );
        }
    }

    /// A leg that fails passes the peer to the next member at once; a member
    /// without a path, this node itself and a peer outside the groups are
    /// never asked.
    #[tokio::test]
    async fn a_failed_leg_passes_the_peer_to_the_next_member() {
        let mut scene = member_scene();
        let (stranger, stranger_dest) = identity();
        let alice_me = Arc::clone(&scene.alice.me);
        let now = tokio::time::Instant::now();
        scene
            .alice
            .state
            .pairs
            .wait
            .push(stranger_dest.hash, message(&alice_me, &stranger_dest), now)
            .unwrap();
        let _ = stranger;
        scene.alice.ask_members(now).await;
        let (link_id, leg) = scene.alice.take_pull();
        let crate::client_channel::ClientLeg::BundlePull { member, peers } = leg.clone() else {
            unreachable!()
        };
        assert_eq!(member, scene.carol.dest.hash);
        assert_eq!(peers, vec![scene.bob_dest.hash], "only the group's peer");
        scene.alice.state.client_legs.hold(link_id, leg);
        super::client_channel::note_failure(
            link_id,
            crate::link::pq::LinkPqFailure::Timeout,
            &scene.alice.sink,
            &mut scene.alice.state,
        );
        scene.alice.ask_members(now).await;
        let (_, leg) = scene.alice.take_pull();
        assert!(
            matches!(leg, crate::client_channel::ClientLeg::BundlePull { member, .. } if member == scene.dave_dest.hash),
            "the next member, at once"
        );
        scene.alice.ask_members(now).await;
        assert!(
            scene.alice.state.client_legs.is_empty(),
            "every member with a path was asked"
        );
    }

    /// The storage node goes first (§3.0 order): while its question can
    /// still be answered no member is asked; its silence past the pull term
    /// or its "busy" sends the peer on.
    #[tokio::test]
    async fn a_member_is_asked_only_once_the_storage_node_cannot_answer() {
        let mut scene = member_scene();
        let now = tokio::time::Instant::now();
        let bob = scene.bob_dest.hash;
        scene.alice.state.bundles.bundle_relay.sync_link = Some(SYNC_LINK);
        scene
            .alice
            .state
            .bundles
            .bundle_relay
            .note_asked(bob, SYNC_LINK, [1; 10], now);
        scene.alice.ask_members(now).await;
        assert!(
            scene.alice.state.client_legs.is_empty(),
            "the node may answer"
        );
        scene
            .alice
            .ask_members(now + crate::pq_bundle_session::PQ_BUNDLE_PULL_TTL)
            .await;
        assert!(
            scene
                .alice
                .state
                .client_legs
                .pulling_from(&scene.carol.dest.hash),
            "the node stayed silent"
        );

        let mut scene = member_scene();
        scene.alice.state.bundles.bundle_relay.sync_link = Some(SYNC_LINK);
        scene
            .alice
            .state
            .bundles
            .bundle_relay
            .note_asked(bob, SYNC_LINK, [1; 10], now);
        scene
            .alice
            .state
            .bundles
            .bundle_relay
            .note_busy_on_link(&SYNC_LINK, now + std::time::Duration::from_secs(60));
        scene.alice.ask_members(now).await;
        assert!(
            scene
                .alice
                .state
                .client_legs
                .pulling_from(&scene.carol.dest.hash),
            "the node is busy"
        );
    }

    /// §3.0: a member's "busy" is progress, not "no bundle": the wait makes
    /// progress and the next member is asked at once.
    #[tokio::test]
    async fn a_busy_member_passes_the_peer_to_the_next_member_at_once() {
        let mut scene = member_scene();
        scene.carol.config.bundle_serve.member_answers_per_link = 0;
        let now = tokio::time::Instant::now();
        scene.alice.ask_members(now).await;
        let (_, leg) = scene.alice.take_pull();
        scene.alice.out.take();
        scene.upgrade_to_carol(leg).await;
        exchange(&mut scene.alice, &mut scene.carol, MEMBER_LINK).await;
        let snap = scene.alice.metrics.snapshot();
        assert_eq!((snap.bundle_busy_heard, snap.bundle_cached_bound), (1, 0));
        assert!(scene.alice.state.pairs.wait.holds(&scene.bob_dest.hash));

        scene.alice.ask_members(now).await;
        assert!(
            scene
                .alice
                .state
                .client_legs
                .pulling_from(&scene.dave_dest.hash),
            "the next member, at once"
        );
    }

    /// A storage node that holds nothing stays silent; the peer is asked
    /// again only once the window has passed, not on every tick.
    #[tokio::test]
    async fn a_silent_storage_node_is_asked_again_only_after_the_window() {
        let mut alice = Node::new(false);
        let (_, bob_dest) = identity();
        alice.link_as(
            SYNC_LINK,
            crate::link::state::LinkTargetKind::Propagation,
            None,
            crate::link::state::LinkRole::Initiator,
        );
        alice.state.bundles.bundle_relay.sync_link = Some(SYNC_LINK);
        let alice_me = Arc::clone(&alice.me);
        let now = tokio::time::Instant::now();
        alice
            .state
            .pairs
            .wait
            .push(bob_dest.hash, message(&alice_me, &bob_dest), now)
            .unwrap();
        let window = crate::bundle_relay::CACHED_ASK_WINDOW;
        for (at, asked) in [
            (now, 1),
            (now + std::time::Duration::from_secs(1), 1),
            (now + window, 2),
        ] {
            alice.tick(at).await;
            assert_eq!(alice.metrics.snapshot().bundle_cached_asked, asked);
        }
    }

    /// §3.0 serve limits at the storage node: an asker past its share is
    /// told "busy" rather than met with silence, and for the asker that is
    /// progress of the wait and a time to ask again, not "no bundle".
    #[tokio::test]
    async fn a_storage_node_past_its_share_answers_busy_and_is_asked_again_when_it_said() {
        let mut pn = Node::new(true);
        pn.config.bundle_serve.client_bytes =
            min_ratchet::pq_bundle::PQ_BUNDLE_CACHED_WIRE_LEN as u64;
        let mut alice = Node::new(false);
        let alice_me = Arc::clone(&alice.me);
        let now = tokio::time::Instant::now();
        let peers: Vec<Destination> = (0..2)
            .map(|_| identity())
            .map(|(me, dest)| {
                crate::bundle_relay::take_client_push(
                    &own_bundle(&me, &dest),
                    &dest.hash,
                    &pn.state.store,
                    now_s(),
                )
                .expect("scene: the peer pushed its bundle onto the node");
                dest
            })
            .collect();
        pn.link(
            SYNC_LINK,
            crate::link::state::LinkTargetKind::Propagation,
            Some((&alice_me, alice.dest.hash)),
        );
        alice.link_as(
            SYNC_LINK,
            crate::link::state::LinkTargetKind::Propagation,
            None,
            crate::link::state::LinkRole::Initiator,
        );
        alice.state.bundles.bundle_relay.sync_link = Some(SYNC_LINK);
        for to in &peers {
            alice
                .state
                .pairs
                .wait
                .push(to.hash, message(&alice_me, to), now)
                .unwrap();
        }

        alice.tick(now).await;
        exchange(&mut alice, &mut pn, SYNC_LINK).await;
        assert_eq!(
            pn.metrics.snapshot().bundle_busy_sent,
            1,
            "one answer fits the share"
        );
        let snap = alice.metrics.snapshot();
        assert_eq!((snap.bundle_cached_bound, snap.bundle_busy_heard), (1, 1));
        let busy: Vec<_> = peers
            .iter()
            .filter(|to| alice.state.pairs.wait.holds(&to.hash))
            .collect();
        assert_eq!(busy.len(), 1, "the other one still waits");
        assert!(
            alice.state.pairs.wait.progress_at(&busy[0].hash) > Some(now),
            "busy is progress of its wait"
        );

        let retry = std::time::Duration::from_secs(crate::config::DEFAULT_BUNDLE_SERVE_WINDOW_SECS);
        alice
            .tick(now + retry - std::time::Duration::from_secs(5))
            .await;
        assert_eq!(
            alice.metrics.snapshot().bundle_cached_asked,
            2,
            "not before it said"
        );
        alice
            .tick(now + retry + std::time::Duration::from_secs(5))
            .await;
        assert_eq!(
            alice.metrics.snapshot().bundle_cached_asked,
            3,
            "asked again"
        );
    }

    /// §3.0: answers about the node's own address spend their own budget per
    /// previous hop; past it the asker is told "busy".
    #[tokio::test]
    async fn an_owner_past_its_own_budget_answers_busy() {
        let mut bob = Node::new(false);
        bob.config.bundle_serve.self_per_hop = 1;
        let other_link = [0x53; 16];
        bob.link(ASK_LINK, crate::link::state::LinkTargetKind::Delivery, None);
        bob.link(
            other_link,
            crate::link::state::LinkTargetKind::Delivery,
            None,
        );
        let bob_hash = bob.dest.hash;
        assert_eq!(bob.ask(&bob_hash).await.len(), 1, "the first is answered");
        assert!(bob.ask_on(other_link, &bob_hash).await.is_empty());
        assert_eq!(bob.metrics.snapshot().bundle_busy_sent, 1);

        // No right comes before the share: silence, not "busy".
        let (_, stranger) = identity();
        assert!(bob.ask_on(other_link, &stranger.hash).await.is_empty());
        assert_eq!(bob.metrics.snapshot().bundle_busy_sent, 1, "silence");

        // A "busy" request was not served, so the same Link may ask it
        // again in a new window.
        bob.state.bundles.bundle_serve = Default::default();
        assert_eq!(bob.ask_on(other_link, &bob_hash).await.len(), 1);
    }

    /// TASK-304 node1-4: an LP for a pull already awaiting its bundle is let
    /// through unverified (the pending half is spent), so it is no sign of
    /// life: anyone who heard the LR knows the `link_id`, and a forged LP kept
    /// a dead pull alive until its hard TTL.
    #[tokio::test]
    async fn an_unverified_lp_does_not_refresh_a_pull_awaiting_its_bundle() {
        const PULL_LINK: [u8; 16] = [0x56; 16];
        let mut alice = Node::new(false);
        let (_bob, bob_dest) = identity();
        let now = tokio::time::Instant::now();
        let silent_since = now
            .checked_sub(std::time::Duration::from_secs(5))
            .expect("scene: the clock is past five seconds");
        alice.state.bundles.bundle_pulls.insert(
            PULL_LINK,
            crate::pq_bundle_session::BundlePull {
                peer: bob_dest.hash,
                want: PqBundleWant::Verify,
                created_at: silent_since,
                phase: crate::pq_bundle_session::BundlePullPhase::AwaitingBundle {
                    req_wire: Vec::new(),
                    last_req_sent: silent_since,
                    attempts: 0,
                },
                lr_wire: Vec::new(),
                challenge: [0; 10],
                last_lr_sent: silent_since,
                last_progress: silent_since,
                part_a: None,
            },
        );
        let forged = min_packet::LinkProof {
            link_id: PULL_LINK,
            hops: 0,
            signature: [0; min_identity::ED25519_SIG_LEN],
            responder_x25519_pub: [9; 32],
            signalling: None,
            responder_mlkem_ct: None,
            responder_mldsa_sig: None,
        };
        super::recv_link_proof::on_link_proof(
            forged,
            TransportAddr::Tcp("127.0.0.1:1".parse().unwrap()),
            Clock::real(),
            &Arc::clone(&alice.me),
            &alice.dest,
            &alice.out,
            &alice.sink,
            &mut alice.state,
        )
        .await;

        let pull = alice
            .state
            .bundles
            .bundle_pulls
            .get(&PULL_LINK)
            .expect("control: the pull is kept");
        assert!(
            pull.last_progress == silent_since,
            "a forged LP counted as the peer's life"
        );
    }

    /// §3.0 at the asker: the owner's "busy" on this node's direct pull sends
    /// the wait on to the storage node at once; a "busy" on a Link of no pull
    /// or question is dropped.
    #[tokio::test]
    async fn an_owners_busy_sends_the_wait_to_the_storage_node() {
        const PULL_LINK: [u8; 16] = [0x54; 16];
        const STRAY_LINK: [u8; 16] = [0x55; 16];
        let mut alice = Node::new(false);
        let (bob, bob_dest) = identity();
        let alice_me = Arc::clone(&alice.me);
        for link in [SYNC_LINK, PULL_LINK, STRAY_LINK] {
            alice.link_as(
                link,
                crate::link::state::LinkTargetKind::Propagation,
                None,
                crate::link::state::LinkRole::Initiator,
            );
        }
        alice.state.bundles.bundle_relay.sync_link = Some(SYNC_LINK);
        alice.state.paths.path_table.seed(
            bob_dest.hash,
            min_path::PathEntry {
                public_identity: bob.public(),
                hops: 1,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        let now = tokio::time::Instant::now();
        alice
            .state
            .pairs
            .wait
            .push(bob_dest.hash, message(&alice_me, &bob_dest), now)
            .unwrap();
        alice.state.bundles.bundle_pulls.insert(
            PULL_LINK,
            crate::pq_bundle_session::BundlePull {
                peer: bob_dest.hash,
                want: PqBundleWant::Verify,
                created_at: now,
                phase: crate::pq_bundle_session::BundlePullPhase::AwaitingBundle {
                    req_wire: Vec::new(),
                    last_req_sent: now,
                    attempts: 0,
                },
                lr_wire: Vec::new(),
                challenge: [0; 10],
                last_lr_sent: now,
                last_progress: now,
                part_a: None,
            },
        );
        alice.tick(now).await;
        assert_eq!(
            alice.metrics.snapshot().bundle_cached_asked,
            0,
            "the direct pull runs"
        );

        let busy = |link_id: [u8; 16]| {
            let wire = min_crypto::seal_link(
                &KEY,
                &link_id,
                crate::link::state::LinkRole::Responder.tx_dir(),
                min_packet::CONTEXT_PQ_BUNDLE_REQ,
                0,
                &min_ratchet::pq_bundle::encode_bundle_busy(30),
            );
            DataPacket::new_for_link(link_id, wire, min_packet::CONTEXT_PQ_BUNDLE_REQ).to_bytes()
        };
        assert!(alice.deliver(STRAY_LINK, &busy(STRAY_LINK)).await);
        assert_eq!(
            alice.metrics.snapshot().bundle_busy_heard,
            0,
            "no pull there"
        );
        assert!(alice.deliver(PULL_LINK, &busy(PULL_LINK)).await);
        assert_eq!(alice.metrics.snapshot().bundle_busy_heard, 1);
        alice.tick(now + std::time::Duration::from_secs(1)).await;
        assert_eq!(
            alice.metrics.snapshot().bundle_cached_asked,
            1,
            "on to the storage node"
        );
    }
    /// TASK-170 (e): a message held until its sender's bundle verifies it,
    /// and a send held until its addressee's bundle seals it, wait on the
    /// storage node as a send under a pair does. Found at scale: 30 members
    /// invited behind one relay all pulled the owner's bundle directly, the
    /// owner's per-hop budget answered busy past 16, and the other 14 never
    /// asked the node that held the bundle. With the direct pull running
    /// the node is not asked; past the pull's stall it is, and its answer
    /// binds the peer.
    #[tokio::test]
    async fn a_held_wait_goes_to_the_storage_node_past_the_owners_pull() {
        for waits in ["held message", "held send"] {
            let mut pn = Node::new(true);
            let mut alice = Node::new(false);
            let (bob, bob_dest) = identity();
            crate::bundle_relay::take_client_push(
                &own_bundle(&bob, &bob_dest),
                &bob_dest.hash,
                &pn.state.store,
                now_s(),
            )
            .expect("scene: B pushed its bundle onto the node");
            let alice_me = Arc::clone(&alice.me);
            pn.link(
                SYNC_LINK,
                crate::link::state::LinkTargetKind::Propagation,
                Some((&alice_me, alice.dest.hash)),
            );
            alice.link_as(
                SYNC_LINK,
                crate::link::state::LinkTargetKind::Propagation,
                None,
                crate::link::state::LinkRole::Initiator,
            );
            alice.state.bundles.bundle_relay.sync_link = Some(SYNC_LINK);
            alice.state.paths.path_table.seed(
                bob_dest.hash,
                min_path::PathEntry {
                    public_identity: PublicIdentity::from_bytes(&bob.public().to_bytes()).unwrap(),
                    hops: 1,
                    app_data: Vec::new(),
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
            let now = tokio::time::Instant::now();
            if waits == "held message" {
                let wire =
                    min_lxmf::build(&bob, alice.dest.hash, Clock::real().unix_secs_f64(), b"hi");
                assert_eq!(
                    alice.state.holds.awaiting_sender_bundle.hold(
                        bob_dest.hash,
                        wire,
                        now,
                        crate::held_inbound::SenderKnowledge::PathKnown,
                    ),
                    crate::held_inbound::HoldOutcome::Held,
                    "scene: B's message waits for B's bundle"
                );
            } else {
                let wire = min_lxmf::build(
                    &alice_me,
                    bob_dest.hash,
                    Clock::real().unix_secs_f64(),
                    b"hi",
                );
                alice
                    .state
                    .holds
                    .blocked_sends
                    .insert(bob_dest.hash, vec![wire]);
            }

            alice.tick_held(now).await;
            alice.tick_blocked(now).await;
            alice.tick(now).await;
            let snap = alice.metrics.snapshot();
            assert_eq!(
                snap.pq_bundle_pull_started, 1,
                "{waits}: the owner is pulled"
            );
            assert_eq!(
                snap.bundle_cached_asked, 0,
                "{waits}: the direct pull has its time"
            );
            alice
                .tick(now + crate::pq_bundle_session::PQ_BUNDLE_PULL_TTL)
                .await;
            assert_eq!(
                alice.metrics.snapshot().bundle_cached_asked,
                1,
                "{waits}: past the pull's stall, on to the storage node"
            );
            exchange(&mut alice, &mut pn, SYNC_LINK).await;

            assert_eq!(alice.metrics.snapshot().bundle_cached_bound, 1, "{waits}");
            let row = alice
                .state
                .store
                .known_dest_get(bob_dest.hash)
                .unwrap()
                .expect("B is known");
            assert!(row.is_pq_bound(), "{waits}: B's bundle is bound");
        }
    }
    /// TASK-170 (e): the owner's "busy" holds every retry loop of a direct
    /// pull — the send wait's, the held message's and the held sends' —
    /// off the owner until the time it named. Found at scale: 30 members
    /// restarted pulls of each other's bundles as each pull died, up to 405
    /// pulls per member in 600 s, 1477 of 1705 of them from the held sends'
    /// loop, and each owner answered busy about 255 times.
    #[tokio::test(start_paused = true)]
    async fn an_owners_busy_holds_the_direct_pull_until_the_time_it_named() {
        for waits in ["send", "held message", "held send"] {
            let mut alice = Node::new(false);
            let (bob, bob_dest) = identity();
            alice.state.paths.path_table.seed(
                bob_dest.hash,
                min_path::PathEntry {
                    public_identity: PublicIdentity::from_bytes(&bob.public().to_bytes()).unwrap(),
                    hops: 1,
                    app_data: Vec::new(),
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
            let now = tokio::time::Instant::now();
            let alice_me = Arc::clone(&alice.me);
            match waits {
                "send" => alice
                    .state
                    .pairs
                    .wait
                    .push(bob_dest.hash, message(&alice_me, &bob_dest), now)
                    .unwrap(),
                "held message" => {
                    let wire = min_lxmf::build(
                        &bob,
                        alice.dest.hash,
                        Clock::real().unix_secs_f64(),
                        b"hi",
                    );
                    alice.state.holds.awaiting_sender_bundle.hold(
                        bob_dest.hash,
                        wire,
                        now,
                        crate::held_inbound::SenderKnowledge::PathKnown,
                    );
                }
                _ => {
                    let wire = min_lxmf::build(
                        &alice_me,
                        bob_dest.hash,
                        Clock::real().unix_secs_f64(),
                        b"hi",
                    );
                    alice
                        .state
                        .holds
                        .blocked_sends
                        .insert(bob_dest.hash, vec![wire]);
                }
            }
            let until = now + std::time::Duration::from_secs(60);
            alice
                .state
                .bundles
                .bundle_relay
                .note_owner_busy(bob_dest.hash, now, until);
            let started = |alice: &Node| alice.metrics.snapshot().pq_bundle_pull_started;
            let wakes = |alice: &Node, at| {
                super::blocked_send_needs_pull(
                    &alice.state.holds.blocked_sends,
                    &alice.state.bundles.bundle_pulls,
                    &alice.state.bundles.bundle_relay,
                    at,
                )
            };

            assert!(!wakes(&alice, now), "{waits}: nothing to pull while busy");
            alice.tick(now).await;
            alice.tick_held(now).await;
            alice.tick_blocked(now).await;
            assert_eq!(started(&alice), 0, "{waits}: busy until {until:?}");
            tokio::time::advance(until.saturating_duration_since(tokio::time::Instant::now()))
                .await;
            alice.tick(until).await;
            alice.tick_held(until).await;
            alice.tick_blocked(until).await;
            assert_eq!(started(&alice), 1, "{waits}: the owner is asked again");
        }
    }

    /// TASK-170 (e): the owner's "busy" holds a one-shot pull too — the one
    /// an inbound message, a handshake, a command, a Link upgrade or a send's
    /// prekey top-up starts — as it holds the retry loops: every direct pull
    /// starts in `initiate_bundle_pull`.
    #[tokio::test(start_paused = true)]
    async fn a_one_shot_pull_waits_out_the_owners_busy() {
        let mut alice = Node::new(false);
        let (bob, bob_dest) = identity();
        let now = tokio::time::Instant::now();
        let until = now + std::time::Duration::from_secs(60);
        alice
            .state
            .bundles
            .bundle_relay
            .note_owner_busy(bob_dest.hash, now, until);
        for (at, started) in [(now, 0), (until, 1)] {
            tokio::time::advance(at.saturating_duration_since(tokio::time::Instant::now())).await;
            super::initiate_bundle_pull(
                bob_dest.hash,
                PublicIdentity::from_bytes(&bob.public().to_bytes()).unwrap(),
                PqBundleWant::Verify,
                super::IntentNoted(PullIntent::ToVerify),
                &alice.out,
                &alice.state.bundles.bundle_relay,
                &mut alice.state.bundles.bundle_pulls,
                &mut alice.state.rendezvous,
                &alice.sink,
            )
            .await;
            assert_eq!(
                alice.metrics.snapshot().pq_bundle_pull_started,
                started,
                "busy until {until:?}, asked at {at:?}"
            );
        }
    }

    /// TASK-170 (e): a pull the owner answered "busy" stops repeating its
    /// request on that Link. The repeat is for a request lost on the way;
    /// a "busy" proves it arrived, and each repeat would ask the owner again
    /// before the time it named.
    #[tokio::test(start_paused = true)]
    async fn an_answered_busy_stops_the_pull_request_retransmit() {
        let mut alice = Node::new(false);
        let (_bob, bob_dest) = identity();
        let now = tokio::time::Instant::now();
        let challenge = crate::pq_bundle_session::new_pull_challenge();
        let request = crate::pq_bundle_session::seal_split_request(
            &bob_dest.hash,
            PqBundleWant::Verify,
            &challenge,
            &ASK_LINK,
            crate::link::state::LinkRole::Initiator,
            &KEY,
        );
        alice.state.bundles.bundle_pulls.insert(
            ASK_LINK,
            BundlePull {
                peer: bob_dest.hash,
                want: PqBundleWant::Verify,
                created_at: now,
                phase: BundlePullPhase::AwaitingBundle {
                    req_wire: request,
                    last_req_sent: now,
                    attempts: 0,
                },
                lr_wire: Vec::new(),
                challenge,
                last_lr_sent: now,
                last_progress: now,
                part_a: None,
            },
        );
        super::bundle_relay::take_busy(ASK_LINK, 60, now, &alice.sink, &mut alice.state);
        let mut requests = 0;
        for at_s in [1, 3, 7] {
            tokio::time::advance(
                (now + std::time::Duration::from_secs(at_s))
                    .saturating_duration_since(tokio::time::Instant::now()),
            )
            .await;
            alice.path_retry().await;
            requests += alice
                .out
                .take()
                .iter()
                .filter_map(|frame| DataPacket::from_bytes(frame).ok())
                .filter(|pkt| {
                    pkt.target == min_packet::DataTarget::Link(ASK_LINK)
                        && pkt.context == min_packet::CONTEXT_PQ_BUNDLE_REQ
                })
                .count();
        }
        assert_eq!(requests, 0, "no request repeated to a busy owner");
    }

    /// TASK-170 (e): a message that comes as a Link Resource from a sender
    /// whose bundle this node lacks starts the pull of that bundle, as a
    /// single packet does — also when it is too big to hold, so the copy is
    /// lost but the sender's resend verifies. Found by scene (p) under load:
    /// B, back from a restart that lost A's binding, refused A's 60 000 B
    /// messages 24 times and never pulled A's bundle; the co-member pre-pull
    /// this change removed used to hide it. A sender that said "busy" is not
    /// asked until the time it named.
    ///
    /// TASK-365: the Link here carries the message for someone else (a
    /// carrier's upgrade proved the carrier, not Alice). On a Link whose
    /// upgrade proved Alice herself the message is hers by that proof: it is
    /// taken at once, neither held nor followed by a pull.
    #[tokio::test]
    async fn a_resource_from_a_sender_without_its_bundle_pulls_the_bundle() {
        let too_big = crate::held_inbound::MAX_HELD_WIRE + 1;
        // (body, busy, Link proved Alice) => (held, refused for size, pulls, shown)
        for ((body_len, busy, proved_alice), want) in [
            ((64, false, false), (1, 0, 1, 0)),
            ((too_big, false, false), (0, 1, 1, 0)),
            ((too_big, true, false), (0, 1, 0, 0)),
            ((64, false, true), (0, 0, 0, 1)),
        ] {
            let mut bob = Node::new(false);
            let (alice, alice_dest) = identity();
            let (carrier, carrier_dest) = identity();
            bob.state.paths.path_table.seed(
                alice_dest.hash,
                min_path::PathEntry {
                    public_identity: PublicIdentity::from_bytes(&alice.public().to_bytes())
                        .unwrap(),
                    hops: 1,
                    app_data: Vec::new(),
                    last_seen: std::time::Instant::now(),
                    announce_wire: None,
                },
            );
            // TASK-281: a plain LXMF Resource is taken only on an upgraded
            // Link, the one an honest sender pushes it on.
            let proved = if proved_alice {
                (&alice, alice_dest.hash)
            } else {
                (&carrier, carrier_dest.hash)
            };
            bob.link(
                ASK_LINK,
                crate::link::state::LinkTargetKind::Delivery,
                Some(proved),
            );
            if busy {
                let now = tokio::time::Instant::now();
                let until = now + std::time::Duration::from_secs(60);
                bob.state
                    .bundles
                    .bundle_relay
                    .note_owner_busy(alice_dest.hash, now, until);
            }
            let wire = min_lxmf::build(
                &alice,
                bob.dest.hash,
                Clock::real().unix_secs_f64(),
                &vec![0x42; body_len],
            );
            let mut far = ResourceLinkContext::new(
                KEY,
                ASK_LINK,
                crate::events::LinkRole::Initiator,
                min_packet::RNS_MTU,
            );
            let adv = far
                .start_send_untracked(&wire, &random4(), &random4())
                .expect("start")
                .expect("an ADV");
            bob.pump(ASK_LINK, &mut far, vec![adv]).await;
            let m = bob.metrics.snapshot();
            let mut shown = 0;
            while let Ok(event) = bob._events.try_recv() {
                if matches!(
                    event,
                    NodeEvent::LxmfReceived { verified: true, source_hash, .. }
                        if source_hash == alice_dest.hash
                ) {
                    shown += 1;
                }
            }
            assert_eq!(
                (
                    bob.state.holds.awaiting_sender_bundle.len(),
                    m.held_inbound_refused_size,
                    m.pq_bundle_pull_started,
                    shown
                ),
                want,
                "{body_len} B, busy {busy}, proved Alice {proved_alice}: \
                 held, refused for its size, bundle pulls, shown verified"
            );
        }
    }

    /// TASK-170 (e): the kp_req retry pulls an invitee's bundle every
    /// `KP_REQ_RETRY_INTERVAL` while it is missing, so it too waits out the
    /// owner's "busy" before asking again.
    #[tokio::test(start_paused = true)]
    async fn an_invitees_busy_holds_the_kp_req_pull_until_the_time_it_named() {
        let mut alice = Node::new(false);
        let (bob, bob_dest) = identity();
        alice.state.paths.path_table.seed(
            bob_dest.hash,
            min_path::PathEntry {
                public_identity: PublicIdentity::from_bytes(&bob.public().to_bytes()).unwrap(),
                hops: 1,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
        let clock = Clock::virtual_paused(1_000_000);
        let alice_me = Arc::clone(&alice.me);
        alice
            .state
            .group_registry
            .create_group(
                &alice_me,
                &[bob_dest.hash],
                &mut alice.state.store,
                clock.unix_ms_i64(),
            )
            .expect("scene: A invites B");
        let now = tokio::time::Instant::now();
        let busy = std::time::Duration::from_secs(60);
        alice
            .state
            .bundles
            .bundle_relay
            .note_owner_busy(bob_dest.hash, now, now + busy);
        let started = |alice: &Node| alice.metrics.snapshot().pq_bundle_pull_started;

        tokio::time::advance(super::KP_REQ_RETRY_INTERVAL).await;
        super::on_kp_req_retry(clock, &alice_me, &alice.out, &alice.sink, &mut alice.state).await;
        assert_eq!(started(&alice), 0, "B said busy for {busy:?}");
        tokio::time::advance(busy).await;
        super::on_kp_req_retry(clock, &alice_me, &alice.out, &alice.sink, &mut alice.state).await;
        assert_eq!(started(&alice), 1, "B is asked again");
    }

    /// TASK-370: a WELCOME that went as a Resource and came back proved is
    /// delivered — the handshake retransmit must not send it again. Before the
    /// fix only the peer's decrypt or delivery ACK cleared it, so a body that
    /// left later than the retransmit tick let a second WELCOME onto the air
    /// (`res_serialize_contention`, 18 of 20 runs with TASK-369's window).
    /// TASK-772: on the paused clock, so the duplicate RESPONSE can arrive
    /// past the WELCOME's retransmit window — one inside it crossed the
    /// WELCOME and is not answered.
    #[tokio::test(start_paused = true)]
    async fn a_welcome_proved_by_its_resource_is_not_retransmitted() {
        use crate::ratchet_session::{RatchetAction, RatchetRegistry, HS_RETRANSMIT_BASE};
        use min_crypto::wrapper::flags::F_MLS_HANDSHAKE;
        const CHAT_LINK: [u8; 16] = [0x53; 16];

        let mut alice = Node::new(false);
        let alice_me = Arc::clone(&alice.me);
        let alice_dest = alice.dest.hash;
        let alice_pub = alice_me.public().sign_pub_bytes();
        let (bob_me, bob_dest) = identity();
        let bob_dest = bob_dest.hash;
        let bob_pub = bob_me.public().sign_pub_bytes();
        alice.link_as(
            CHAT_LINK,
            crate::link::state::LinkTargetKind::Delivery,
            Some((&bob_me, bob_dest)),
            crate::link::state::LinkRole::Initiator,
        );
        let mut bob = RatchetRegistry::new(bob_dest);
        let mut bob_store = min_store::Store::open_in_memory().unwrap();
        let send_plain = |acts: &[RatchetAction]| match &acts[0] {
            RatchetAction::SendOnLink {
                wrapper_flags,
                plain,
                ..
            } => (*wrapper_flags, plain.clone()),
            other => panic!("expected a stage to send, got {other:?}"),
        };

        let registry = &mut alice.state.ratchet_registry;
        registry.set_clock(Clock::virtual_paused(0));
        let now = || tokio::time::Instant::now().into_std();
        registry.start_initiator(bob_dest, &alice_me).unwrap();
        let (_, bundle) = send_plain(
            &registry
                .on_link_established_as_initiator(bob_dest, CHAT_LINK)
                .unwrap(),
        );
        let wire = wrap_for_ratchet(
            &bundle,
            &CHAT_LINK,
            min_crypto::LINK_DIR_INITIATOR,
            F_MLS_HANDSHAKE,
            &KEY,
        );
        let (_, response) = send_plain(
            &bob.on_link_message(
                CHAT_LINK,
                KEY,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(alice_dest),
                &bob_me,
                move |d: &[u8; ADDRESS_LEN]| (*d == alice_dest).then_some(alice_pub),
                &mut bob_store,
            )
            .unwrap(),
        );
        let wire = wrap_for_ratchet(
            &response,
            &CHAT_LINK,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &KEY,
        );
        let (flags, welcome) = send_plain(
            &alice
                .state
                .ratchet_registry
                .on_link_message(
                    CHAT_LINK,
                    KEY,
                    min_crypto::LINK_DIR_RESPONDER,
                    &wire,
                    Some(bob_dest),
                    &alice_me,
                    move |d: &[u8; ADDRESS_LEN]| (*d == bob_dest).then_some(bob_pub),
                    &mut alice.state.store,
                )
                .unwrap(),
        );
        assert!(
            super::ratchet_link::oversized_handshake_stage(flags, &welcome),
            "scene: the WELCOME goes as a Resource"
        );
        // A proof of some other stage on this Link leaves the WELCOME armed.
        alice
            .state
            .ratchet_registry
            .on_stage_resource_proved(CHAT_LINK, &[0; 32]);
        assert_eq!(
            alice
                .state
                .ratchet_registry
                .tick_retransmits(now() + HS_RETRANSMIT_BASE * 2)
                .len(),
            1,
            "a foreign proof silenced the WELCOME"
        );

        super::ratchet_link::send_ratchet_stage(
            &alice.out,
            &mut alice.state.resources.resource_links,
            CHAT_LINK,
            min_crypto::LINK_DIR_INITIATOR,
            flags,
            &welcome,
            &KEY,
        )
        .await;
        let mut bob_end = ResourceLinkContext::new(
            KEY,
            CHAT_LINK,
            crate::link::state::LinkRole::Responder,
            min_packet::RNS_MTU,
        );
        let assembled = alice.pump(CHAT_LINK, &mut bob_end, Vec::new()).await;
        assert_eq!(
            assembled.len(),
            1,
            "Bob assembled the WELCOME and proved it"
        );

        // A duplicate RESPONSE still says Bob has no WELCOME: re-send it,
        // once past the window of the retransmit the tick above sent.
        tokio::time::advance(HS_RETRANSMIT_BASE * 4).await;
        let wire = wrap_for_ratchet(
            &response,
            &CHAT_LINK,
            min_crypto::LINK_DIR_RESPONDER,
            F_MLS_HANDSHAKE,
            &KEY,
        );
        let (_, again) = send_plain(
            &alice
                .state
                .ratchet_registry
                .on_link_message(
                    CHAT_LINK,
                    KEY,
                    min_crypto::LINK_DIR_RESPONDER,
                    &wire,
                    Some(bob_dest),
                    &alice_me,
                    move |d: &[u8; ADDRESS_LEN]| (*d == bob_dest).then_some(bob_pub),
                    &mut alice.state.store,
                )
                .unwrap(),
        );
        assert_eq!(again, welcome, "a duplicate RESPONSE re-sends the WELCOME");

        let later = now() + HS_RETRANSMIT_BASE * 8;
        assert!(
            alice
                .state
                .ratchet_registry
                .tick_retransmits(later)
                .is_empty(),
            "a WELCOME its Resource proved went out again"
        );
    }
}

/// TASK-167 row E: a store that does not open says which file, as a field
/// the caller can read, not only as text.
#[test]
fn open_store_error_names_the_path() {
    let dir = std::env::temp_dir();
    let Err(err) = open_store(&dir, [0u8; 32]) else {
        panic!("a directory is not a database");
    };
    assert_eq!(err.path, dir);
}

/// TASK-213: the hex in an LXMF field comes from the network. A 32- or
/// 128-byte string whose two-char window splits a multi-byte char is
/// refused, not a panic on a non-boundary slice.
#[test]
fn hex_fields_with_a_multibyte_char_are_refused_not_a_panic() {
    let roster = format!("aé{}", "0".repeat(29));
    assert_eq!(roster.len(), 32);
    assert_eq!(super::parse_roster_id_hex_node(&roster), None);
    let member = format!("aé{}", "0".repeat(125));
    assert_eq!(member.len(), 128);
    assert_eq!(super::parse_member_identity_hex(&member), None);
}

/// TASK-213: `NodeCommand` derives `Debug`, and `DekUnlock` carries the
/// store key; printing the command must not print the key.
#[test]
fn dek_unlock_debug_does_not_print_the_key() {
    let shown = format!(
        "{:?}",
        NodeCommand::DekUnlock {
            dek: [0xAB; 32].into()
        }
    );
    assert!(!shown.contains("171"), "DEK bytes in Debug: {shown}");
    assert!(shown.contains("DekUnlock"));
}

/// TASK-223: a signed LXMF starts with its recipient's address. For a
/// recipient whose address begins `C0 03` or `C0 04`, the first two bytes
/// alone read as an offline envelope, and every message delivered as a
/// Resource was dropped as an envelope that failed to open.
#[test]
fn an_lxmf_to_an_address_that_looks_like_an_envelope_is_not_one() {
    use super::recv_resource::is_offline_envelope_to;
    let mut me = [0x5A; ADDRESS_LEN];
    me[0] = min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX;
    for version in [3, 4] {
        me[1] = version;
        let mut lxmf = me.to_vec();
        lxmf.extend_from_slice(&[0x11; 80]);
        assert!(
            !is_offline_envelope_to(&lxmf, &me),
            "an LXMF to {} read as an envelope",
            hex::encode(me)
        );
        // An envelope to the same node is still one: `0xC0 ‖ ver ‖ dest`.
        let mut envelope = vec![
            min_crypto::propagation::PROPAGATION_ENVELOPE_PREFIX,
            version,
        ];
        envelope.extend_from_slice(&me);
        envelope.extend_from_slice(&[0x22; 80]);
        assert!(is_offline_envelope_to(&envelope, &me));
    }
}

#[cfg(test)]
mod offline_envelope_replay_tests {
    //! TASK-292: an offline envelope delivered over a Resource does not come
    //! back once its inbox row is gone. While the row lives a copy is caught
    //! by the row itself, so only "delivered, row deleted, same bytes again"
    //! tells the guard apart from its absence.
    use super::recv_resource::{open_offline_envelope_once, EnvelopeOpen};
    use crate::clock::Clock;
    use crate::handlers::{build_self_announce, ingest_link_lxmf};
    use crate::pair::intake::split_opened;
    use min_identity::{Destination, PrivateIdentity};
    use min_path::PathTable;
    use min_ratchet::prekey_rotation::{LegacyEpochZero, OfflinePrekeyStore};

    struct Scene {
        store: min_store::Store,
        bob: PrivateIdentity,
        bob_dk: min_ratchet::pqxdh::OfflineDecapKey,
        bob_prekeys: OfflinePrekeyStore,
        alice_dest: [u8; min_identity::ADDRESS_LEN],
        table: PathTable,
        envelope: Vec<u8>,
    }

    fn scene() -> Scene {
        let bob = PrivateIdentity::generate();
        let alice = PrivateIdentity::generate();
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let mut table = PathTable::new();
        table.record(
            &build_self_announce(&alice, b"alice", &alice_lxmf, Clock::real()),
            alice.public(),
        );
        let (bob_dk, bob_ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&bob.mlkem_derivation_seed());
        let lxmf = min_lxmf::build_with_fields(&alice, bob_dest, 1700.0, b"once", None, None);
        // Sealed ONCE: the captured copy is these bytes, not a re-seal.
        let envelope = min_ratchet::offline_envelope::seal_offline_envelope(
            &bob_dest,
            &bob.public().encryption_pub_bytes(),
            &bob_ek,
            &lxmf,
        )
        .unwrap();
        Scene {
            store: min_store::Store::open_in_memory().unwrap(),
            bob,
            bob_dk,
            bob_prekeys: OfflinePrekeyStore::new(Clock::real().unix_secs()),
            alice_dest: alice_lxmf.hash,
            table,
            envelope,
        }
    }

    impl Scene {
        /// The receiving half of the Resource branch: open once, then ingest.
        fn deliver(&self) -> bool {
            let legacy = LegacyEpochZero {
                me: &self.bob,
                mlkem_dk: &self.bob_dk,
            };
            let now = Clock::real().unix_secs();
            match open_offline_envelope_once(
                &self.bob_prekeys,
                legacy,
                &self.envelope,
                &self.store,
                now,
            ) {
                EnvelopeOpen::Opened(opened, _) => {
                    let (lxmf, _) = split_opened(opened).unwrap();
                    ingest_link_lxmf(
                        Clock::real(),
                        &lxmf,
                        &self.table,
                        Some(&self.store),
                        &self.bob,
                        false,
                        None,
                    );
                    true
                }
                EnvelopeOpen::Seen(_) => false,
                EnvelopeOpen::Failed(e) => panic!("the envelope must open: {e}"),
            }
        }

        fn inbox_len(&self) -> usize {
            self.store.inbox_list(100).unwrap().len()
        }
    }

    fn assert_no_resurrection(delete: impl FnOnce(&mut Scene)) {
        let mut sc = scene();
        assert!(sc.deliver(), "setup: the first copy opens");
        assert_eq!(sc.inbox_len(), 1, "setup: the message must arrive");
        delete(&mut sc);
        assert_eq!(sc.inbox_len(), 0, "setup: the row must be deleted");

        assert!(!sc.deliver(), "a copy of an opened envelope is dropped");
        assert_eq!(sc.inbox_len(), 0, "the message must not come back");
    }

    #[test]
    fn a_replay_after_the_ttl_purge_does_not_resurrect() {
        assert_no_resurrection(|sc| {
            let id = sc.store.inbox_list(100).unwrap()[0].id;
            sc.store.inbox_set_expires(id, Some(1)).unwrap();
            assert_eq!(sc.store.purge_expired(2).unwrap(), 1);
        });
    }

    #[test]
    fn a_replay_after_forget_contact_does_not_resurrect() {
        assert_no_resurrection(|sc| {
            sc.store.forget_contact(&sc.alice_dest).unwrap();
        });
    }

    /// The record lives as long as the network may hand the envelope back,
    /// not less: a purge one second short of that keeps it.
    #[test]
    fn the_record_outlives_the_network_memory_of_the_envelope() {
        let sc = scene();
        let now = Clock::real().unix_secs();
        assert!(sc.deliver());
        let seen_secs = (crate::propagation::SEEN_TTL_MS / 1000) as u64;
        sc.store
            .pair_seen_purge_expired(now + seen_secs - 1)
            .unwrap();
        assert!(!sc.deliver(), "still remembered within SEEN_TTL");
    }

    /// TASK-618: a mailbox envelope downloaded again — its `MailboxDone`
    /// lost with the Link — is a copy already delivered, and still gives its
    /// mailbox and delete key, so the copy is what has the node erase it.
    /// Without them the recipient would take the same envelope at every
    /// sync until the node expires it.
    #[test]
    fn a_mailbox_envelope_seen_again_still_gives_its_delete_key() {
        let sc = scene();
        let mailbox = [0x7Au8; min_identity::ADDRESS_LEN];
        let (_, bob_ek) =
            min_ratchet::pqxdh::derive_static_mlkem_from_seed(&sc.bob.mlkem_derivation_seed());
        let envelope = min_ratchet::offline_envelope::seal_mailbox_envelope(
            &mailbox,
            &sc.bob.public().encryption_pub_bytes(),
            &bob_ek,
            b"boxed",
            false,
        )
        .unwrap();
        let open = || {
            open_offline_envelope_once(
                &sc.bob_prekeys,
                LegacyEpochZero {
                    me: &sc.bob,
                    mlkem_dk: &sc.bob_dk,
                },
                &envelope,
                &sc.store,
                Clock::real().unix_secs(),
            )
        };
        let EnvelopeOpen::Opened(first, _) = open() else {
            panic!("the first copy opens");
        };
        let key = first
            .delete_key
            .expect("a mailbox envelope has a delete key");
        let EnvelopeOpen::Seen(again) = open() else {
            panic!("the second copy is one seen before");
        };
        assert_eq!(again, Some((mailbox, key)));
        let EnvelopeOpen::Seen(addressed) = ({
            assert!(sc.deliver(), "setup: the addressed envelope opens");
            open_offline_envelope_once(
                &sc.bob_prekeys,
                LegacyEpochZero {
                    me: &sc.bob,
                    mlkem_dk: &sc.bob_dk,
                },
                &sc.envelope,
                &sc.store,
                Clock::real().unix_secs(),
            )
        }) else {
            panic!("the addressed copy is one seen before");
        };
        assert_eq!(addressed, None, "an addressed envelope has no delete key");
    }

    /// The store refused the message: the record goes, and the retry lands.
    #[test]
    fn a_forgotten_record_lets_the_retry_land() {
        let sc = scene();
        let legacy = LegacyEpochZero {
            me: &sc.bob,
            mlkem_dk: &sc.bob_dk,
        };
        let EnvelopeOpen::Opened(_, eph) = open_offline_envelope_once(
            &sc.bob_prekeys,
            legacy,
            &sc.envelope,
            &sc.store,
            Clock::real().unix_secs(),
        ) else {
            panic!("the first copy opens");
        };
        sc.store.pair_seen_forget(&eph).unwrap();
        assert!(sc.deliver(), "the retry opens again");
        assert_eq!(sc.inbox_len(), 1);
    }
}

#[cfg(test)]
mod member_delivery_tests {
    //! TASK-293: a member who also runs a propagation node announces two
    //! destinations under one key, and the Commit goes to `lxmf.delivery`
    //! whichever the table yields first.
    use super::member_delivery;
    use crate::clock::Clock;
    use crate::handlers::build_self_announce;
    use min_identity::{Destination, PrivateIdentity};
    use min_path::PathTable;

    #[test]
    fn a_member_with_a_propagation_node_is_reached_at_delivery() {
        let member = PrivateIdentity::generate();
        let delivery = Destination::single_input(&member.public(), "lxmf", &["delivery"]).unwrap();
        let propagation =
            Destination::single_input(&member.public(), "lxmf", &["propagation"]).unwrap();
        let cred = member.public().sign_pub_bytes().to_vec();
        // A fresh table is a fresh hash seed: 64 of them made the old
        // lookup pick propagation 27 times.
        for _ in 0..64 {
            let mut table = PathTable::new();
            for dest in [&propagation, &delivery] {
                table.record(
                    &build_self_announce(&member, b"m", dest, Clock::real()),
                    member.public(),
                );
            }
            assert_eq!(table.destinations().count(), 2, "setup: both announced");
            let (dest, identity) = member_delivery(&table, &cred).expect("the member resolves");
            assert_eq!(dest, delivery.hash, "the Commit goes to lxmf.delivery");
            assert_eq!(identity.sign_pub_bytes(), member.public().sign_pub_bytes());
        }
    }

    /// A member heard only as a propagation node is not reached there: the
    /// Commit waits for the delivery announce, as for a member with no path.
    #[test]
    fn a_propagation_entry_alone_is_not_taken() {
        let member = PrivateIdentity::generate();
        let propagation =
            Destination::single_input(&member.public(), "lxmf", &["propagation"]).unwrap();
        let mut table = PathTable::new();
        table.record(
            &build_self_announce(&member, b"m", &propagation, Clock::real()),
            member.public(),
        );
        let cred = member.public().sign_pub_bytes().to_vec();
        assert!(member_delivery(&table, &cred).is_none());
    }

    /// A disk seed has no announce: a bound identity names the address by
    /// recomputing it.
    #[test]
    fn a_seeded_bound_member_is_reached_at_delivery() {
        let member = PrivateIdentity::generate();
        let delivery = Destination::single_input(&member.public(), "lxmf", &["delivery"]).unwrap();
        let propagation =
            Destination::single_input(&member.public(), "lxmf", &["propagation"]).unwrap();
        let cred = member.public().sign_pub_bytes().to_vec();
        for _ in 0..64 {
            let mut table = PathTable::new();
            for dest in [propagation.hash, delivery.hash] {
                table.seed(
                    dest,
                    min_path::PathEntry {
                        public_identity: member.public(),
                        hops: 1,
                        app_data: Vec::new(),
                        last_seen: std::time::Instant::now(),
                        announce_wire: None,
                    },
                );
            }
            let (dest, _) = member_delivery(&table, &cred).expect("the member resolves");
            assert_eq!(dest, delivery.hash);
        }
    }

    #[test]
    fn a_member_without_an_announce_is_not_resolved() {
        let member = PrivateIdentity::generate();
        let cred = member.public().sign_pub_bytes().to_vec();
        assert!(member_delivery(&PathTable::new(), &cred).is_none());
    }
}

/// TASK-299: a secure-session body the store refused is neither acknowledged
/// nor shown. The ACK told the sender it was delivered while nothing kept it.
/// The control arm acknowledges and shows the same body on a store that writes.
#[cfg(test)]
mod secure_body_ack_tests {
    use super::EventSink;
    use crate::clock::Clock;
    use crate::events::NodeEvent;
    use min_identity::{Destination, PrivateIdentity};
    use min_transport::{Transport, TransportAddr, TransportEvent};
    use tokio::sync::mpsc;

    pub(super) struct SilentTransport;
    impl Transport for SilentTransport {
        async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
            0
        }
        async fn broadcast_except(&self, _e: TransportAddr, _bytes: Vec<u8>) -> usize {
            0
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    /// Feeds Alice's signed body to Bob's secure-path ingest on `store`,
    /// `times` times over: per feed, whether it was kept, the queued ACKs and
    /// the events that went up.
    async fn ingest_on(
        store: min_store::Store,
        times: usize,
    ) -> Vec<(bool, usize, Vec<NodeEvent>)> {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let raw = min_lxmf::build_with_fields(&alice, bob_lxmf.hash, 1.0, b"refused", None, None);
        let mut state = super::delivery_tick_establish_tests::minimal_state(bob_lxmf.hash);
        state.store = store;
        state.paths.path_table.record(
            &min_packet::AnnouncePacket {
                destination_hash: alice_lxmf.hash,
                public_key: alice.public().to_bytes(),
                name_hash: [0u8; 10],
                random_hash: [0u8; 10],
                signature: [0u8; 64],
                app_data: Vec::new(),
                hops: 0,
                relayed: false,
                is_path_response: false,
            },
            alice.public(),
        );
        let (tx, mut rx) = mpsc::channel::<NodeEvent>(16);
        let sink = Some(EventSink::test(tx));
        let mut feeds = Vec::new();
        for _ in 0..times {
            let mut acks = Vec::new();
            let kept = crate::node::app_recv::ingest_secure_app_body(
                Clock::real(),
                &raw,
                alice_lxmf.hash,
                None,
                &bob,
                &SilentTransport,
                &sink,
                &mut acks,
                &mut state,
            )
            .await;
            let mut events = Vec::new();
            while let Ok(ev) = rx.try_recv() {
                events.push(ev);
            }
            feeds.push((kept, acks.len(), events));
        }
        feeds
    }

    fn shown(events: &[NodeEvent]) -> bool {
        events
            .iter()
            .any(|ev| matches!(ev, NodeEvent::LxmfReceived { .. }))
    }

    #[tokio::test]
    async fn a_secure_body_the_store_refused_is_not_acknowledged() {
        let (kept, acks, events) = ingest_on(min_store::Store::open_in_memory().unwrap(), 1)
            .await
            .remove(0);
        assert!(kept, "control: a stored body is reported kept");
        assert_eq!(acks, 1, "control: a stored body is acknowledged");
        assert!(shown(&events), "control: a stored body goes up");

        let (store, path) = crate::handlers::read_only_store("refused-secure");
        let (kept, acks, events) = ingest_on(store, 1).await.remove(0);
        let _ = std::fs::remove_file(&path);
        assert!(
            !kept,
            "TASK-314: a refused body is reported, so its proof is withheld"
        );
        assert_eq!(acks, 0, "a body nothing kept was acknowledged");
        assert!(!shown(&events), "a body nothing kept went up live");
    }

    /// TASK-314 AC #3: a body already in the inbox is kept, so a retry of
    /// one whose proof was lost is acknowledged rather than refused forever.
    #[tokio::test]
    async fn a_body_already_stored_is_kept_and_acknowledged_again() {
        let feeds = ingest_on(min_store::Store::open_in_memory().unwrap(), 2).await;
        let (kept, acks, events) = &feeds[0];
        assert!(
            *kept && *acks == 1 && shown(events),
            "control: the first feed is stored"
        );
        let (kept, acks, events) = &feeds[1];
        assert!(*kept, "a duplicate of a stored body was reported refused");
        assert_eq!(
            *acks, 1,
            "a duplicate of a stored body was not acknowledged"
        );
        assert!(!shown(events), "a duplicate went up live a second time");
    }
}

/// TASK-274: a command the app waits on and that fails in the node answers
/// with `CommandRefused`, not with a `warn!` line only.
mod command_refusals {
    use super::*;
    use crate::clock::Clock;
    use crate::events::RefusedCommand;
    use min_identity::{Destination, PrivateIdentity};
    use min_transport::{Transport, TransportAddr, TransportEvent};

    struct NullTransport;
    impl Transport for NullTransport {
        async fn broadcast(&self, _b: Vec<u8>) -> usize {
            0
        }
        async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
            0
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    /// Runs `command` through the production arm and returns the reliable
    /// events it emitted.
    async fn run(
        me: &PrivateIdentity,
        state: &mut NodeLoopState,
        command: NodeCommand,
    ) -> Vec<NodeEvent> {
        let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let (events_tx, _events_rx) = mpsc::channel::<NodeEvent>(64);
        let (receipts_tx, mut receipts_rx) = mpsc::unbounded_channel::<NodeEvent>();
        let sink = Some(EventSink::new(events_tx, receipts_tx));
        handle_command(
            Clock::real(),
            command,
            me,
            &my_lxmf_dest,
            &NullTransport,
            &sink,
            &PathfinderConfig::default(),
            state,
        )
        .await;
        let mut seen = Vec::new();
        while let Ok(ev) = receipts_rx.try_recv() {
            seen.push(ev);
        }
        seen
    }

    fn refusals(events: &[NodeEvent]) -> Vec<RefusedCommand> {
        events
            .iter()
            .filter_map(|e| match e {
                NodeEvent::CommandRefused { command, .. } => Some(command.clone()),
                _ => None,
            })
            .collect()
    }

    fn scene() -> (PrivateIdentity, NodeLoopState) {
        let me = PrivateIdentity::generate();
        let my_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let state = super::queue_rebuild_refuses_multi_file::minimal_state(my_dest);
        (me, state)
    }

    #[tokio::test]
    async fn leave_group_on_a_locked_store_is_refused() {
        let (me, mut state) = scene();
        let gid = state
            .group_registry
            .create_group(&me, &[], &mut state.store, 1_000)
            .expect("create_group");
        state.store.lock();
        let events = run(
            &me,
            &mut state,
            NodeCommand::LeaveGroup {
                group_id: gid.clone(),
            },
        )
        .await;
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, NodeEvent::GroupLeft { .. })),
            "execution proof: the leave did not go through on a locked store",
        );
        assert_eq!(
            refusals(&events),
            vec![RefusedCommand::LeaveGroup { group_id: gid }]
        );
    }

    #[tokio::test]
    async fn an_invite_token_for_an_unknown_group_is_refused() {
        let (me, mut state) = scene();
        let gid = vec![0x42; 16];
        let events = run(
            &me,
            &mut state,
            NodeCommand::GenerateInviteToken {
                group_id: gid.clone(),
            },
        )
        .await;
        assert_eq!(
            refusals(&events),
            vec![RefusedCommand::GenerateInviteToken { group_id: gid }],
        );
    }

    #[tokio::test]
    async fn forget_contact_on_a_locked_store_is_refused() {
        let (me, mut state) = scene();
        state.store.lock();
        let peer_hash = [0x17; ADDRESS_LEN];
        let events = run(&me, &mut state, NodeCommand::ForgetContact { peer_hash }).await;
        assert_eq!(
            refusals(&events),
            vec![RefusedCommand::ForgetContact { peer_hash }]
        );
    }

    /// Control: a command that goes through emits no refusal.
    #[tokio::test]
    async fn a_leave_that_goes_through_is_not_refused() {
        let (me, mut state) = scene();
        let gid = state
            .group_registry
            .create_group(&me, &[], &mut state.store, 1_000)
            .expect("create_group");
        let events = run(&me, &mut state, NodeCommand::LeaveGroup { group_id: gid }).await;
        assert!(events
            .iter()
            .any(|e| matches!(e, NodeEvent::GroupLeft { .. })));
        assert!(refusals(&events).is_empty());
    }
}

/// TASK-365: the A4 gate keeps a `PendingResponder` whose Link upgrade
/// already proved the initiator. An announce that lands after M3 leaves a
/// core-only row; the gate used to read it as "unverified", drop the
/// responder and pull the bundle, and the initiator's next stage found no
/// `PendingResponder`. The classical arm is the control: the same scene on
/// a Link with no upgrade still drops it.
#[cfg(test)]
mod first_contact_a4_gate_tests {
    use super::secure_body_ack_tests::SilentTransport;
    use crate::clock::Clock;
    use crate::link::state::{LinkRole, LinkSecurity, LinkSession, LinkState, LinkTargetKind};
    use crate::pq_bundle_session::{pq_readiness, PqReadiness};
    use crate::ratchet_session::{wrap_for_ratchet, RatchetAction, RatchetRegistry};
    use min_identity::{Destination, PrivateIdentity, PublicIdentity};
    use zeroize::Zeroizing;

    const LINK_ID: [u8; 16] = [0x65; 16];
    const LINK_KEY: [u8; 64] = [0x36; 64];

    /// Bob's state after Alice's BUNDLE_REQUEST on `security`, with only
    /// her announce's core in the path table: whether the gate dropped the
    /// responder, and whether the Link still maps to her.
    async fn gate_on(
        security: impl FnOnce(&PrivateIdentity, [u8; 24]) -> LinkSecurity,
    ) -> (bool, bool) {
        let alice = PrivateIdentity::generate();
        let bob = PrivateIdentity::generate();
        let alice_dest = Destination::single_input(&alice.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let bob_dest = Destination::single_input(&bob.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        let mut state = super::delivery_tick_establish_tests::minimal_state(bob_dest);
        let core = PublicIdentity::from_bytes(&alice.public().to_bytes()).unwrap();
        state.paths.path_table.record(
            &min_packet::AnnouncePacket {
                destination_hash: alice_dest,
                public_key: alice.public().to_bytes(),
                name_hash: [0u8; 10],
                random_hash: [0u8; 10],
                signature: [0u8; 64],
                app_data: Vec::new(),
                hops: 0,
                relayed: false,
                is_path_response: false,
            },
            core,
        );
        assert!(
            matches!(
                pq_readiness(&alice_dest, &state.paths.path_table, &state.store),
                PqReadiness::NeedsBundle(_)
            ),
            "scene: Bob knows only Alice's core"
        );
        let now = std::time::Instant::now();
        let mut session = LinkSession {
            established_hops: None,
            link_id: LINK_ID,
            derived_key: Zeroizing::new(LINK_KEY),
            role: LinkRole::Responder,
            target_kind: LinkTargetKind::Delivery,
            state: LinkState::Active,
            activated_at: now,
            last_inbound: now,
            last_keepalive_sent: None,
            awaiting_reply_since: None,
            verified_identity: None,
            rtt: None,
            responder_lp_wire: None,
            source: None,
            pq: Default::default(),
            mtu: min_packet::RNS_MTU,
        };
        session.pq.security = security(&alice, alice_dest);
        let _ = state.link_registry.insert(session);

        let mut initiator = RatchetRegistry::new(alice_dest);
        initiator.start_initiator(bob_dest, &alice).unwrap();
        let acts = initiator
            .on_link_established_as_initiator(bob_dest, LINK_ID)
            .unwrap();
        let RatchetAction::SendOnLink {
            wrapper_flags,
            plain,
            ..
        } = &acts[0]
        else {
            panic!("expected the BUNDLE_REQUEST")
        };
        let wire = wrap_for_ratchet(
            plain,
            &LINK_ID,
            min_crypto::LINK_DIR_INITIATOR,
            *wrapper_flags,
            &LINK_KEY,
        );
        let sign_pub = alice.public().sign_pub_bytes();
        state
            .ratchet_registry
            .on_link_message(
                LINK_ID,
                LINK_KEY,
                min_crypto::LINK_DIR_INITIATOR,
                &wire,
                Some(alice_dest),
                &bob,
                |d| (*d == alice_dest).then_some(sign_pub),
                &mut state.store,
            )
            .unwrap();
        assert_eq!(
            state.ratchet_registry.dest_for_link(&LINK_ID),
            Some(alice_dest),
            "scene: the BUNDLE_REQUEST made a PendingResponder for Alice"
        );

        let dropped = super::ratchet_link::announce_a4_gate(
            LINK_ID,
            Clock::real(),
            &SilentTransport,
            &None,
            &mut state,
        )
        .await;
        let mapped = state.ratchet_registry.dest_for_link(&LINK_ID) == Some(alice_dest);
        (dropped, mapped)
    }

    #[tokio::test]
    async fn an_upgraded_link_keeps_the_pending_responder() {
        let kept = gate_on(|alice, dest| {
            LinkSecurity::Upgraded(Box::new(min_ratchet::link_upgrade::VerifiedPeer {
                address: dest,
                identity: alice.public(),
            }))
        })
        .await;
        assert_eq!(kept, (false, true), "the upgrade's proof stands");
    }

    #[tokio::test]
    async fn a_classical_link_still_drops_it() {
        let dropped = gate_on(|_, _| LinkSecurity::Classical).await;
        assert_eq!(
            dropped,
            (true, false),
            "control: the gate fires without a proof"
        );
    }
}

/// TASK-436: the edits of one message travel by the pair channel and by the
/// storage node (TASK-432), so they arrive out of order, and an edit may
/// arrive before the message. Both paths end in
/// `emit_lxmf_or_apply_receipt`, which these tests drive.
mod edit_order_recv_tests {
    use super::*;
    use crate::LxmfOutcome;
    use min_store::inbox::InboxInsertFull;

    const MSG_TS: f64 = 1_700_000_000.0;

    fn delivery_hash(id: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
        Destination::single_input(&id.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash
    }

    struct Chat {
        me: PrivateIdentity,
        bob: PrivateIdentity,
        store: min_store::Store,
        sink: Option<EventSink>,
        events: mpsc::Receiver<NodeEvent>,
        clock: Clock,
    }

    impl Chat {
        /// The chat with Bob, his message `MSG_TS` not here yet. The wall clock
        /// moves on between receives, so the order of arrival is the order
        /// of this device's time.
        fn new() -> Self {
            let (tx, events) = mpsc::channel::<NodeEvent>(16);
            Self {
                me: PrivateIdentity::generate(),
                bob: PrivateIdentity::generate(),
                store: min_store::Store::open_in_memory().unwrap(),
                sink: Some(EventSink::test(tx)),
                events,
                clock: Clock::virtual_paused(1_700_000_000_000),
            }
        }

        fn to_me(&self) -> [u8; ADDRESS_LEN] {
            delivery_hash(&self.me)
        }

        async fn receive(&self, wire: &[u8]) {
            let parsed = min_lxmf::parse(wire).expect("parse");
            emit_lxmf_or_apply_receipt(
                self.clock,
                &self.sink,
                &self.store,
                &self.me,
                LxmfOutcome::from_parsed(parsed, true),
            );
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
        }

        /// Bob's edit of his message, stamped `edit_ts` by his clock.
        async fn edit(&self, edit_ts: f64, text: &str) {
            let wire = min_lxmf::build_edit_message(&self.bob, self.to_me(), edit_ts, MSG_TS, text);
            self.receive(&wire).await;
        }

        /// Bob's message arrives: stored as the receive path stores it,
        /// then handed on as the receive path hands it on.
        async fn message(&self) {
            let at = self.clock.unix_ms_i64();
            self.store
                .inbox_insert_full(InboxInsertFull {
                    from_hash: delivery_hash(&self.bob),
                    title: None,
                    content: b"original",
                    received_at_ms: at,
                    expires_at_ms: None,
                    reply_to: None,
                    reply_quote: None,
                    lxmf_timestamp_f64: Some(MSG_TS),
                    image_bytes: None,
                    image_type: None,
                    file_name: None,
                    file_bytes: None,
                    msg_hash: None,
                    file_id: None,
                    voice: false,
                    attachments_dropped: 0,
                })
                .unwrap()
                .expect("stored");
            let wire = min_lxmf::build(&self.bob, self.to_me(), MSG_TS, b"original");
            self.receive(&wire).await;
        }

        /// The text the chat shows for Bob's message after a reload.
        fn shown(&self) -> String {
            let row = self
                .store
                .inbox_list(10)
                .unwrap()
                .into_iter()
                .find(|e| e.lxmf_timestamp_f64 == Some(MSG_TS))
                .expect("the message is stored");
            String::from_utf8(row.edit_content.unwrap_or(row.content)).unwrap()
        }

        /// The text the live chat shows: the last edit it was told was
        /// applied (count > 0), else the received text.
        fn shown_live(&mut self) -> Option<String> {
            let mut text = None;
            while let Ok(ev) = self.events.try_recv() {
                match ev {
                    NodeEvent::LxmfReceived { content, .. } => {
                        text = Some(String::from_utf8(content).unwrap())
                    }
                    NodeEvent::EditApplied {
                        new_content, count, ..
                    } if count > 0 => text = Some(String::from_utf8(new_content).unwrap()),
                    _ => {}
                }
            }
            text
        }
    }

    /// Control: edits in the order they were made end on the later one.
    #[tokio::test(start_paused = true)]
    async fn edits_in_order_end_on_the_later() {
        let mut chat = Chat::new();
        chat.message().await;
        chat.edit(MSG_TS + 10.0, "first").await;
        chat.edit(MSG_TS + 11.0, "second").await;
        assert_eq!(chat.shown(), "second");
        assert_eq!(chat.shown_live().as_deref(), Some("second"));
    }

    /// AC#1: the later edit came first; the earlier one, arriving after
    /// it, does not undo it.
    #[tokio::test(start_paused = true)]
    async fn the_later_edit_wins_though_it_came_first() {
        let mut chat = Chat::new();
        chat.message().await;
        chat.edit(MSG_TS + 11.0, "second").await;
        chat.edit(MSG_TS + 10.0, "first").await;
        assert_eq!(chat.shown(), "second");
        assert_eq!(chat.shown_live().as_deref(), Some("second"));
    }

    /// AC#2: the edit outran its message; the message shows edited.
    #[tokio::test(start_paused = true)]
    async fn an_edit_before_its_message_shows_when_it_comes() {
        let mut chat = Chat::new();
        chat.edit(MSG_TS + 10.0, "edited").await;
        chat.message().await;
        assert_eq!(chat.shown(), "edited");
        assert_eq!(chat.shown_live().as_deref(), Some("edited"));
    }

    /// Both together: two edits ahead of the message, out of order.
    #[tokio::test(start_paused = true)]
    async fn early_edits_out_of_order_end_on_the_later() {
        let mut chat = Chat::new();
        chat.edit(MSG_TS + 11.0, "second").await;
        chat.edit(MSG_TS + 10.0, "first").await;
        chat.message().await;
        assert_eq!(chat.shown(), "second");
        assert_eq!(chat.shown_live().as_deref(), Some("second"));
    }
}

/// TASK-511: `LxmfReceived` names the receive time its inbox row is stored
/// under. The UI may get the event hours later (it is parked while the
/// Activity is stopped), and it used to stamp the bubble and the chat's
/// place with the hour it opened; the history shows the stored time.
mod received_at_event_tests {
    use super::{drain_inbound_spool_sync, emit_lxmf_or_apply_receipt, EventSink};
    use crate::clock::Clock;
    use crate::NodeEvent;
    use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
    use min_packet::AnnouncePacket;
    use min_path::PathTable;
    use tokio::sync::mpsc;

    const STORED_MS: u64 = 1_800_000_000_000;
    /// The event is handed on eight hours after the row was written.
    const LATER_MS: u64 = STORED_MS + 8 * 3_600_000;

    fn received_at(ev: &NodeEvent) -> i64 {
        match ev {
            NodeEvent::LxmfReceived { received_at_ms, .. } => *received_at_ms,
            other => panic!("expected LxmfReceived, got {other:?}"),
        }
    }

    /// Paused (TASK-529): `Clock::virtual_paused` counts from
    /// `tokio::time::Instant::now()`, which outside a paused runtime is the
    /// wall, so a loaded machine let milliseconds pass between the clock and
    /// the row (`1800000000001` against `1800000000000`).
    #[tokio::test(start_paused = true)]
    async fn lxmf_received_carries_the_stored_receive_time() {
        let alice = PrivateIdentity::generate();
        let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
        let bob = PrivateIdentity::generate();
        let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
        let mut table = PathTable::new();
        table.record(
            &AnnouncePacket::build(&alice, &alice_lxmf, crate::handlers::past_stamp(0x12), b""),
            alice.public(),
        );
        let store = min_store::Store::open_in_memory().unwrap();

        // A live receive: the row is written at STORED_MS, the event goes
        // out on a clock eight hours on, so only the row can name STORED_MS.
        let raw = min_lxmf::build_with_attachments(
            &alice,
            bob_lxmf.hash,
            1_750_000_000.5,
            b"live",
            None,
            None,
            None,
            &[],
        );
        let outcome = crate::handlers::ingest_link_lxmf(
            Clock::virtual_paused(STORED_MS),
            &raw,
            &table,
            Some(&store),
            &bob,
            true,
            None,
        )
        .expect("verified and stored");
        let (tx, mut rx) = mpsc::channel(8);
        let sink = Some(EventSink::test(tx));
        emit_lxmf_or_apply_receipt(
            Clock::virtual_paused(LATER_MS),
            &sink,
            &store,
            &bob,
            outcome,
        );
        let live = received_at(&rx.try_recv().expect("the event goes out"));
        let rows = store.inbox_list(10).unwrap();
        assert_eq!(rows.len(), 1, "the live message is stored");
        assert_eq!(rows[0].received_at_ms, STORED_MS as i64);
        assert_eq!(
            live, rows[0].received_at_ms,
            "live: the event names the row's time"
        );

        // The drain of a locked store's spool: the row keeps the time the
        // message came, and the event names that one too.
        let spooled_at = STORED_MS as i64 + 60_000;
        let rec = crate::spool::SpoolRecord {
            source_hash: [0x33; ADDRESS_LEN],
            title: None,
            content: b"spooled".to_vec(),
            received_at: spooled_at,
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            lxmf_timestamp: 1_750_000_100.5,
            image: None,
            file: None,
            msg_hash: Some([0x44; 16]),
            file_ref: None,
            voice: false,
            attachments_dropped: 0,
        };
        let sealed = crate::spool::seal_to_self(&bob, &rec).unwrap();
        store.spool_append(&sealed, rec.received_at).unwrap();
        let events = drain_inbound_spool_sync(&store, &bob);
        assert_eq!(events.len(), 1, "one spooled row, one event");
        let drained = store
            .inbox_list(10)
            .unwrap()
            .into_iter()
            .find(|r| r.content == b"spooled")
            .expect("the drained row is stored");
        assert_eq!(drained.received_at_ms, spooled_at);
        assert_eq!(
            received_at(&events[0]),
            spooled_at,
            "drain: the event names the row's time"
        );
    }
}

/// TASK-609 (plan §0.1 П10): an answer owed from our table goes to each
/// neighbour that asked, by `send_to`, and to nobody else.
mod owed_path_answer_tests {
    use super::delivery_tick_establish_tests::minimal_state;
    use super::*;
    use std::sync::Mutex;

    /// What left: `Some(addr)` for a `send_to`, `None` for a broadcast.
    #[derive(Default)]
    struct Addressed(Mutex<Vec<Option<TransportAddr>>>);
    impl Transport for Addressed {
        async fn broadcast(&self, _bytes: Vec<u8>) -> usize {
            self.0.lock().unwrap().push(None);
            3
        }
        async fn broadcast_except(&self, _e: TransportAddr, bytes: Vec<u8>) -> usize {
            self.broadcast(bytes).await
        }
        async fn send_to(&self, a: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
            self.0.lock().unwrap().push(Some(a));
            Ok(())
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    #[tokio::test]
    async fn a_table_answer_for_a_rendezvous_address_goes_to_each_asker() {
        let me = Arc::new(PrivateIdentity::generate());
        let my_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let mut state = minimal_state(my_dest.hash);
        let key = PrivateIdentity::generate();
        let addr = [0x42; ADDRESS_LEN];
        let answer = crate::handlers::build_rendezvous_path_response(
            &key,
            addr,
            my_dest.name_hash,
            Clock::real().unix_secs(),
        );
        state.paths.path_table.record(&answer, key.public());
        let askers = [
            TransportAddr::Tcp("127.0.0.1:1".parse().unwrap()),
            TransportAddr::Tcp("127.0.0.1:2".parse().unwrap()),
        ];
        state.paths.pending_path_answers.insert(
            addr,
            super::super::state::OwedPathAnswer {
                due: std::time::Instant::now(),
                askers: askers.to_vec(),
            },
        );
        let out = Addressed::default();
        let (tx, _rx) = mpsc::channel::<NodeEvent>(8);
        super::path_retry::on_path_retry(
            Clock::real(),
            &Config::default(),
            &me,
            &my_dest,
            &out,
            &Some(EventSink::test(tx)),
            &PathfinderConfig::default(),
            &mut state,
        )
        .await;
        let sent = out.0.lock().unwrap().clone();
        assert_eq!(
            sent,
            askers.iter().copied().map(Some).collect::<Vec<_>>(),
            "one copy to each asker, no broadcast"
        );
        assert!(
            state.paths.pending_path_answers.is_empty(),
            "the debt is paid"
        );
    }
}

/// TASK-650: a unicast relay toward a neighbour whose queue is full must not
/// hold the node loop. On BLE `send_to` waits for room up to
/// `SEND_ENQUEUE_TIMEOUT` (5 s), and the relay ran it inside `node_loop`,
/// so every relayed frame to a stalled BLE neighbour stopped the node,
/// TCP and Wi-Fi relay included.
#[cfg(test)]
mod relay_unicast_stall_tests {
    use super::queue1_blocked_send_drops::scene_state;
    use crate::relay::LinkSide;
    use min_packet::DataPacket;
    use min_path::PathTable;
    use min_transport::{IncomingPacket, InterfaceSet, Transport, TransportAddr, TransportEvent};
    use std::collections::HashMap;
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// The stall a full BLE queue gives `send_to` (`SEND_ENQUEUE_TIMEOUT`).
    const STALL: Duration = Duration::from_secs(5);

    /// A transport whose BLE neighbour's queue is full: `send_to` waits
    /// [`STALL`] and fails, `try_send_to` refuses at once, as the BLE handle
    /// does.
    #[derive(Default)]
    struct StalledBle {
        waited: AtomicUsize,
        refused: AtomicUsize,
    }

    impl Transport for StalledBle {
        async fn broadcast(&self, _b: Vec<u8>) -> usize {
            0
        }
        async fn broadcast_except(&self, _e: TransportAddr, _b: Vec<u8>) -> usize {
            0
        }
        async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> io::Result<()> {
            self.waited.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(STALL).await;
            Err(io::Error::new(io::ErrorKind::TimedOut, "queue stalled"))
        }
        async fn try_send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> io::Result<()> {
            self.refused.fetch_add(1, Ordering::SeqCst);
            Err(io::Error::new(io::ErrorKind::WouldBlock, "queue full"))
        }
        async fn recv(&mut self) -> Option<TransportEvent> {
            None
        }
    }

    /// TASK-650 AC#1.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_ble_neighbour_does_not_hold_up_relay() {
        let store = min_store::Store::open(":memory:", None).unwrap();
        let mut state = scene_state(
            HashMap::new(),
            HashMap::new(),
            PathTable::new(),
            store,
            HashMap::new(),
        );
        let link_id = [0x65; min_packet::LINK_ID_LEN];
        let tcp_side = TransportAddr::Tcp("127.0.0.1:4242".parse().unwrap());
        let ble_side = TransportAddr::Ble([0xB1; min_identity::ADDRESS_LEN]);
        let now = std::time::Instant::now();
        state
            .relay
            .link_paths
            .record(link_id, LinkSide::Initiator, tcp_side, now);
        state
            .relay
            .link_paths
            .record(link_id, LinkSide::Responder, ble_side, now);
        let packet = IncomingPacket::Data(DataPacket::new_for_link(link_id, vec![0xAB; 64], 0));

        let transport = StalledBle::default();
        let started = tokio::time::Instant::now();
        super::super::relay_forward::relay_packet(
            &transport,
            &None,
            tcp_side,
            &packet,
            InterfaceSet::ALL,
            now,
            &mut state,
        )
        .await;
        let took = started.elapsed();

        // The scene ran: the frame was handed to the BLE side one way or the other.
        assert_eq!(
            transport.waited.load(Ordering::SeqCst) + transport.refused.load(Ordering::SeqCst),
            1,
            "scene: the link-path relay must try the BLE neighbour once"
        );
        assert!(
            took < Duration::from_millis(100),
            "a relayed frame to a stalled BLE neighbour held the loop for {took:?}"
        );
    }
}
