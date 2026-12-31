// SPDX-License-Identifier: Apache-2.0
//! TASK-836: node tests of the owed service messages.

use super::*;
use crate::node::tests::queue_rebuild_refuses_multi_file::minimal_state;
use min_identity::{Destination, PrivateIdentity};
use min_packet::{DataPacket, ProofPacket};
use min_path::PathEntry;
use min_transport::{Transport, TransportAddr, TransportEvent};
use std::sync::{Arc, Mutex};

struct Capture(Arc<Mutex<Vec<Vec<u8>>>>);

impl Transport for Capture {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.0.lock().unwrap().push(bytes);
        1
    }
    async fn broadcast_except(&self, _e: TransportAddr, bytes: Vec<u8>) -> usize {
        self.0.lock().unwrap().push(bytes);
        1
    }
    async fn send_to(&self, _a: TransportAddr, _b: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<TransportEvent> {
        None
    }
}

/// A transport with no interface: every frame reaches nobody.
struct Nowhere;

impl Transport for Nowhere {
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

struct Scene {
    me: Arc<PrivateIdentity>,
    peer: PrivateIdentity,
    peer_dest: [u8; ADDRESS_LEN],
    state: NodeLoopState,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Scene {
    fn new() -> Self {
        let me = PrivateIdentity::generate();
        let my_lxmf = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
        let peer = PrivateIdentity::generate();
        let peer_dest = Destination::single_input(&peer.public(), "lxmf", &["delivery"])
            .unwrap()
            .hash;
        Self {
            me: Arc::new(me),
            peer,
            peer_dest,
            state: minimal_state(my_lxmf.hash),
            sent: Arc::default(),
        }
    }

    /// A path to the peer, and a confirmed pair with it, so a packet seals.
    fn give_path(&mut self) {
        use min_crypto::pair_envelope::{pair_ack, PAIR_SEED_LEN};
        let seed = [0x5E; PAIR_SEED_LEN];
        let now = Clock::real().unix_secs();
        self.state.pairs.registry.start_outbound(
            self.peer_dest,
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
        self.state.paths.path_table.seed(
            self.peer_dest,
            PathEntry {
                public_identity: self.peer.public(),
                hops: 0,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
    }

    async fn owe(&mut self, service: Service) -> bool {
        let transport = Capture(Arc::clone(&self.sent));
        owe(
            Clock::real(),
            &self.me,
            &transport,
            &None,
            &mut self.state,
            self.peer_dest,
            service,
        )
        .await
    }

    async fn tick(&mut self) {
        let transport = Capture(Arc::clone(&self.sent));
        on_tick(Clock::real(), &self.me, &transport, &None, &mut self.state).await;
    }

    async fn news(&mut self) {
        let transport = Capture(Arc::clone(&self.sent));
        let peer = self.peer_dest;
        on_news(
            Clock::real(),
            &self.me,
            &transport,
            &None,
            &mut self.state,
            peer,
        )
        .await;
    }

    /// The command the app sends when the user opens the lock.
    async fn unlock(&mut self, dek: [u8; 32]) {
        let config = crate::config::Config::default();
        let gate = crate::propagation::PropagationGate::from_config(&config.propagation);
        let (offline_dk, _) = min_ratchet::pqxdh::derive_static_mlkem_from_seed(&[7; 32]);
        let my_lxmf = Destination::single_input(&self.me.public(), "lxmf", &["delivery"]).unwrap();
        let env = LoopEnv {
            clock: Clock::real(),
            config: &config,
            delivery_policy: DeliveryPolicy::from_config(&config.outbox),
            identity_name: "test",
            me: &self.me,
            my_lxmf_dest: &my_lxmf,
            my_propagation_dest: &None,
            pathfinder_cfg: &PathfinderConfig::default(),
            legacy_offline_dk: &offline_dk,
            propagation_gate: &gate,
            events_tx: &None,
        };
        let command = NodeCommand::DekUnlock { dek: dek.into() };
        let transport = Capture(Arc::clone(&self.sent));
        crate::node::command::on_command(command, &env, &transport, &mut self.state).await;
    }

    /// Packets to the peer on the wire so far.
    fn packets(&self) -> Vec<DataPacket> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter_map(|f| DataPacket::from_bytes(f).ok())
            .filter(|p| p.target.as_single() == Some(&self.peer_dest))
            .collect()
    }

    fn rows(&self) -> usize {
        self.state
            .store
            .owed_service_ladders(&self.peer_dest)
            .unwrap()
            .len()
    }

    /// The peer proves every packet sent to it.
    fn prove_all(&mut self) {
        let wires: Vec<Vec<u8>> = self.sent.lock().unwrap().clone();
        for wire in wires {
            let Some(hash) = min_packet::compute_packet_hash(&wire) else {
                continue;
            };
            let proof = ProofPacket::build(hash, min_packet::ProofKind::Lxmf, &self.peer);
            super::super::recv::on_proof(proof, &None, &mut self.state);
        }
    }
}

#[test]
fn every_body_opens_as_it_was_sealed() {
    let cases = [
        Service::Read { read_to: 12.5 },
        Service::Heard { voice_ts: 7.25 },
        Service::Reaction {
            target_ts: 3.0,
            emoji: "🙂".to_string(),
        },
        Service::Reaction {
            target_ts: 3.0,
            emoji: String::new(),
        },
        Service::Screenshot,
        Service::ScreenPolicy {
            no_screenshot: true,
            no_forward: false,
        },
        Service::Avatar(vec![1, 2, 3]),
        Service::Downloaded([9; min_lxmf::FILE_REF_ID_LEN]),
        Service::DiagPair([5; min_lxmf::DIAG_PAIR_CODE_LEN]),
    ];
    for service in cases {
        let plain = service.encode(42.5);
        assert_eq!(Service::decode(&plain), Some((42.5, service)));
    }
}

#[test]
fn the_ladder_doubles_to_its_top() {
    let secs: Vec<u64> = (1..=9).map(|t| delay_after(t).as_secs()).collect();
    assert_eq!(secs, vec![30, 60, 120, 240, 480, 960, 1920, 3600, 3600]);
    assert!(!at_top(7));
    assert!(at_top(8));
    // Attempts in the first hour: at 0 and after each step that fits.
    let mut at = 0u64;
    let mut attempts = 1;
    for t in 1.. {
        at += delay_after(t).as_secs();
        if at >= 3600 {
            break;
        }
        attempts += 1;
    }
    assert_eq!(attempts, 7, "1 + 6 in the first hour");
}

/// AC#1 for the "downloaded" mark (a file pull would be needed in the sim):
/// with no path it waits, and goes on the tick once there is one.
#[tokio::test]
async fn owed_downloaded_mark_waits_for_a_path() {
    let mut scene = Scene::new();
    let file_id = [0x38; min_lxmf::FILE_REF_ID_LEN];
    assert!(!scene.owe(Service::Downloaded(file_id)).await, "no path");
    assert_eq!(scene.packets().len(), 0);
    assert_eq!(scene.rows(), 1, "the mark waits");
    scene.give_path();
    scene.tick().await;
    assert_eq!(scene.packets().len(), 1, "the path came: it went");
    scene.prove_all();
    assert_eq!(scene.rows(), 0, "the proof took it");
}

impl Scene {
    /// The path an announce gives: the peer's core keys only.
    fn core_only_path(&mut self) {
        let core =
            min_identity::PublicIdentity::from_bytes(&self.peer.public().to_bytes()).expect("core");
        assert!(
            !core.is_pq_bound(),
            "execution: the path holds the core only"
        );
        self.state.paths.path_table.seed(
            self.peer_dest,
            PathEntry {
                public_identity: core,
                hops: 0,
                app_data: Vec::new(),
                last_seen: std::time::Instant::now(),
                announce_wire: None,
            },
        );
    }
}

/// CC, the mechanism of the red sims: after a restart the peer's announce
/// gives a path holding the core only, while the bundle bound before lives
/// on disk. A row sealed to the path's identity was held for a bundle no
/// pull was started for, on every attempt.
#[tokio::test]
async fn a_core_only_path_seals_to_the_identity_bound_on_disk() {
    let mut scene = Scene::new();
    scene.give_path();
    scene.core_only_path();
    scene
        .state
        .store
        .known_dest_upsert(&min_store::known_dest::KnownDest {
            dest_hash: scene.peer_dest,
            identity_pub: scene.peer.public().hybrid_bytes().unwrap(),
            next_hop: None,
            hops: 0,
            last_seen_ms: 1_000,
            prekey: None,
        })
        .unwrap();
    assert!(scene.owe(Service::Screenshot).await, "a path");
    assert_eq!(scene.packets().len(), 1, "sealed to the bound identity");
    scene.prove_all();
    assert_eq!(scene.rows(), 0, "the proof took it");
}

/// CC: a peer whose bundle this node never bound gets a pull; the row
/// waits, its ladder steps so a failed pull is not repeated every tick.
#[tokio::test]
async fn a_peer_with_no_bundle_gets_a_pull_and_its_row_waits() {
    let mut scene = Scene::new();
    scene.give_path();
    scene.core_only_path();
    assert!(scene.owe(Service::Screenshot).await, "a path");
    assert_eq!(scene.packets().len(), 0, "nothing to seal to yet");
    assert_eq!(scene.state.bundles.bundle_pulls.len(), 1, "a pull started");
    let ladders = scene
        .state
        .store
        .owed_service_ladders(&scene.peer_dest)
        .unwrap();
    assert_eq!(ladders.len(), 1, "the row waits");
    assert_eq!((ladders[0].1.tries, ladders[0].1.sent), (1, false));
    scene.state.bundles.bundle_pulls.clear();
    scene.tick().await;
    assert!(
        scene.state.bundles.bundle_pulls.is_empty(),
        "inside its step the row asks for no pull again"
    );
}

/// CB pass 2 (c): 37 rows in one attempt, each proved, are all taken, and
/// a message's entry in the pair's `ProofWait` is not pushed out.
#[tokio::test]
async fn a_burst_of_service_packets_is_proved_whole_and_leaves_proof_wait_alone() {
    let mut scene = Scene::new();
    scene.state.pairs.proofs.record(
        scene.peer_dest,
        [0x77; 32],
        vec![[0x66; 16]],
        1,
        tokio::time::Instant::now(),
    );
    for i in 0..16 {
        scene
            .owe(Service::Reaction {
                target_ts: f64::from(i),
                emoji: "x".to_string(),
            })
            .await;
    }
    for _ in 0..8 {
        scene.owe(Service::Screenshot).await;
    }
    for i in 0..8u8 {
        scene
            .owe(Service::Downloaded([i; min_lxmf::FILE_REF_ID_LEN]))
            .await;
    }
    for i in 0..16 {
        scene
            .owe(Service::Heard {
                voice_ts: f64::from(i),
            })
            .await;
    }
    scene.owe(Service::Read { read_to: 1.0 }).await;
    scene
        .owe(Service::ScreenPolicy {
            no_screenshot: true,
            no_forward: true,
        })
        .await;
    scene.owe(Service::Avatar(vec![1; 32])).await;
    scene
        .owe(Service::DiagPair([3; min_lxmf::DIAG_PAIR_CODE_LEN]))
        .await;
    assert_eq!(scene.rows(), 16 + 8 + 8 + 16 + 4, "all owed");
    scene.give_path();
    let transport = Capture(Arc::clone(&scene.sent));
    let mut budget = usize::MAX;
    attempt(
        Clock::real(),
        &scene.me,
        &transport,
        &None,
        &mut scene.state,
        scene.peer_dest,
        Trigger::News,
        &mut budget,
    )
    .await;
    assert_eq!(
        scene.packets().len(),
        16 + 8 + 8 + 1 + 4,
        "one attempt: 37 packets, the heard marks in one"
    );
    assert_eq!(scene.state.delivery.owed.waiting(), 37);
    scene.prove_all();
    assert_eq!(scene.rows(), 0, "every proved row is taken");
    assert_eq!(
        scene.state.pairs.proofs.unproven(&scene.peer_dest),
        1,
        "the message's proof entry survives"
    );
}

/// CB-7 / pass 2 (a): a frame that reached no interface is not sent, and
/// it waits its step all the same, so the tick does not seal it again.
#[tokio::test]
async fn a_send_that_reached_nobody_is_not_sent_and_waits_its_step() {
    let mut scene = Scene::new();
    scene.give_path();
    let mut budget = usize::MAX;
    scene.owe(Service::Screenshot).await;
    scene.sent.lock().unwrap().clear();
    let id = scene
        .state
        .store
        .owed_service_ladders(&scene.peer_dest)
        .unwrap()[0]
        .0;
    scene
        .state
        .store
        .owed_service_set_ladder(id, OwedLadder::default())
        .unwrap();
    attempt(
        Clock::real(),
        &scene.me,
        &Nowhere,
        &None,
        &mut scene.state,
        scene.peer_dest,
        Trigger::Tick,
        &mut budget,
    )
    .await;
    let ladder = scene
        .state
        .store
        .owed_service_ladders(&scene.peer_dest)
        .unwrap()[0]
        .1;
    assert_eq!((ladder.tries, ladder.sent), (1, false), "not sent, stepped");
    assert!(
        ladder.next_at_ms > Clock::real().unix_ms_i64(),
        "it waits its step"
    );
    scene.tick().await;
    assert!(
        scene.packets().is_empty(),
        "the next tick, inside the step, sends nothing"
    );
}

/// A row that went waits for its ladder: the next tick does not send it
/// again, news does not either before its step, and a restart (the store
/// alone) keeps the step.
#[tokio::test]
async fn a_sent_row_waits_for_its_step() {
    let mut scene = Scene::new();
    scene.give_path();
    scene.owe(Service::Read { read_to: 5.0 }).await;
    assert_eq!(scene.packets().len(), 1);
    scene.tick().await;
    let transport = Capture(Arc::clone(&scene.sent));
    on_news(
        Clock::real(),
        &scene.me,
        &transport,
        &None,
        &mut scene.state,
        scene.peer_dest,
    )
    .await;
    assert_eq!(scene.packets().len(), 1, "not again before its step");
    let (_, ladder) = scene
        .state
        .store
        .owed_service_ladders(&scene.peer_dest)
        .unwrap()[0];
    assert_eq!(ladder.tries, 1);
    assert!(ladder.sent);
}

/// TASK-920: the avatar of a contact is held while the store is locked. A row
/// that went before and is held now steps its ladder; it stayed due, and the
/// contact was sought on every tick of a night.
#[tokio::test]
async fn a_held_row_that_went_steps_its_ladder() {
    let mut scene = Scene::new();
    scene.give_path();
    let secret = min_crypto::rendezvous::RendezvousSecret::from([0xA7; 32]);
    scene
        .state
        .store
        .rendezvous_set(&scene.peer_dest, &secret, 1)
        .unwrap();
    scene.state.rendezvous.load(&scene.state.store);
    assert!(
        scene.owe(Service::Avatar(vec![1, 2, 3])).await,
        "execution: a path"
    );
    let row = |scene: &Scene| {
        scene
            .state
            .store
            .owed_service_ladders(&scene.peer_dest)
            .unwrap()[0]
    };
    let (id, went) = row(&scene);
    assert!(went.sent, "control: an unlocked store lets it go");
    let frames = scene.sent.lock().unwrap().len();
    let due = OwedLadder {
        next_at_ms: 0,
        ..went
    };
    scene.state.store.owed_service_set_ladder(id, due).unwrap();
    scene.state.store.lock();
    scene.tick().await;
    assert_eq!(scene.sent.lock().unwrap().len(), frames, "held");
    let now_ms = Clock::real().unix_ms_i64();
    let (_, held) = row(&scene);
    assert_eq!(held.tries, went.tries + 1, "the hold is a step");
    assert!(held.next_at_ms > now_ms, "not due again at once");
    assert!(
        peers_to_seek(&scene.state.store, now_ms).is_empty(),
        "nobody is sought for a held row"
    );
}

/// TASK-924: the contact is there and only its photo is missing: an avatar
/// the locked store held goes at the unlock, not when the ladder comes round,
/// and once. Rows at the top of the ladder wait for news, and go too.
#[tokio::test]
async fn an_avatar_held_by_the_lock_goes_at_the_unlock() {
    for top in [false, true] {
        let mut scene = Scene::new();
        scene.give_path();
        let secret = min_crypto::rendezvous::RendezvousSecret::from([0xA7; 32]);
        let store = &mut scene.state.store;
        store.rendezvous_set(&scene.peer_dest, &secret, 1).unwrap();
        scene.state.rendezvous.load(&scene.state.store);
        assert!(scene.owe(Service::Avatar(vec![1, 2, 3])).await, "a path");
        let ladder = |scene: &Scene| {
            let rows = scene.state.store.owed_service_ladders(&scene.peer_dest);
            rows.unwrap()[0]
        };
        let sent = |scene: &Scene| scene.sent.lock().unwrap().len();
        let (id, went) = ladder(&scene);
        let due = OwedLadder {
            next_at_ms: 0,
            tries: if top { 20 } else { went.tries },
            ..went
        };
        scene.state.store.owed_service_set_ladder(id, due).unwrap();
        let dek = [0x24; 32];
        scene.state.store.lock();
        let frames = sent(&scene);
        for _ in 0..3 {
            scene.tick().await;
            scene.news().await;
        }
        assert_eq!(sent(&scene), frames, "held under the lock");
        scene.unlock(dek).await;
        assert_eq!(sent(&scene), frames + 1, "gone at the unlock");
        assert_eq!(ladder(&scene).1.tries, due.tries + 1, "one step, not four");
        scene.state.store.lock();
        scene.unlock(dek).await;
        scene.tick().await;
        assert_eq!(sent(&scene), frames + 1, "not again");
        let now_ms = Clock::real().unix_ms_i64();
        assert!(peers_to_seek(&scene.state.store, now_ms).is_empty());
    }
}

/// Pass 2 (d): a row at the ladder's top goes on news only, and no path is
/// asked for it.
#[tokio::test]
async fn a_row_at_the_top_goes_on_news_only() {
    let mut scene = Scene::new();
    scene.owe(Service::Read { read_to: 5.0 }).await;
    let id = scene
        .state
        .store
        .owed_service_ladders(&scene.peer_dest)
        .unwrap()[0]
        .0;
    scene
        .state
        .store
        .owed_service_set_ladder(
            id,
            OwedLadder {
                tries: 8,
                sent: true,
                next_at_ms: 0,
            },
        )
        .unwrap();
    assert!(
        peers_to_seek(&scene.state.store, i64::MAX).is_empty(),
        "not sought"
    );
    scene.give_path();
    scene.tick().await;
    assert_eq!(scene.packets().len(), 0, "not on the timer");
    let transport = Capture(Arc::clone(&scene.sent));
    on_news(
        Clock::real(),
        &scene.me,
        &transport,
        &None,
        &mut scene.state,
        scene.peer_dest,
    )
    .await;
    assert_eq!(scene.packets().len(), 1, "on news");
}

/// A row that never went is sought on a ladder too, and stops being sought
/// at its top.
#[tokio::test]
async fn an_unsent_row_is_sought_about_an_hour() {
    let mut scene = Scene::new();
    scene.owe(Service::Read { read_to: 5.0 }).await;
    let mut now_ms = 0i64;
    let mut asks = 0;
    for _ in 0..1_000 {
        if peers_to_seek(&scene.state.store, now_ms).is_empty() {
            now_ms += 60_000;
            if now_ms > 24 * 3_600_000 {
                break;
            }
            continue;
        }
        note_sought(&scene.state.store, &scene.peer_dest, now_ms);
        asks += 1;
    }
    assert_eq!(asks, 8, "the ladder's steps below the top, then never");
    scene.give_path();
    let transport = Capture(Arc::clone(&scene.sent));
    on_news(
        Clock::real(),
        &scene.me,
        &transport,
        &None,
        &mut scene.state,
        scene.peer_dest,
    )
    .await;
    assert_eq!(
        scene.packets().len(),
        1,
        "news still sends the row that never went"
    );
}

/// CB-8: a reaction to this node's own message waits while the message is
/// on its way, and goes once it is delivered.
#[tokio::test]
async fn a_reaction_waits_for_its_target() {
    let mut scene = Scene::new();
    scene.give_path();
    let id = scene
        .state
        .store
        .outbox_insert(scene.peer_dest, b"hello", 1_000)
        .unwrap();
    scene
        .state
        .store
        .outbox_set_lxmf_timestamp(id, 77.0)
        .unwrap();
    scene
        .owe(Service::Reaction {
            target_ts: 77.0,
            emoji: "x".to_string(),
        })
        .await;
    assert_eq!(scene.packets().len(), 0, "the target is on its way");
    scene.state.store.outbox_promote_to_in_flight(id).unwrap();
    scene
        .state
        .store
        .outbox_mark_delivered(id, min_store::outbox::ProofKind::Lxmf)
        .unwrap();
    scene.tick().await;
    assert_eq!(scene.packets().len(), 1, "delivered: the reaction goes");
}

/// The decision for a target handed to a storage node: the reaction waits
/// for the peer to fetch it, at most [`REACTION_TARGET_WAIT`].
#[test]
fn a_reaction_to_a_message_on_a_storage_node_waits_an_hour_at_most() {
    let store = min_store::Store::open_in_memory().unwrap();
    let peer = [4u8; ADDRESS_LEN];
    let id = store.outbox_insert(peer, b"hello", 1_000).unwrap();
    store.outbox_set_lxmf_timestamp(id, 77.0).unwrap();
    store.outbox_promote_to_in_flight(id).unwrap();
    assert!(store.outbox_mark_stored_on_node(id).unwrap());
    let stamp = 1_000.0;
    let wait = REACTION_TARGET_WAIT.as_millis() as i64;
    assert!(reaction_waits(
        &store,
        peer,
        77.0,
        stamp,
        1_000_000 + wait - 1
    ));
    assert!(!reaction_waits(&store, peer, 77.0, stamp, 1_000_000 + wait));
    assert!(
        !reaction_waits(&store, peer, 78.0, stamp, 0),
        "a peer's message"
    );
}

/// AC#3 at the receiver: a screenshot notice and a bug-report request apply
/// once per stamp, in either order.
#[test]
fn a_repeat_is_seen_and_an_older_stamp_is_not_a_repeat() {
    let store = min_store::Store::open_in_memory().unwrap();
    let me = PrivateIdentity::generate();
    let peer = [6u8; ADDRESS_LEN];
    assert!(first_seen(&store, &me, peer, Kind::Screenshot, 2.0));
    assert!(
        first_seen(&store, &me, peer, Kind::Screenshot, 1.0),
        "t2 then t1: two"
    );
    assert!(!first_seen(&store, &me, peer, Kind::Screenshot, 2.0));
    assert!(
        first_seen(&store, &me, peer, Kind::DiagPair, 2.0),
        "kinds apart"
    );
    assert!(
        first_seen(&store, &me, [7u8; ADDRESS_LEN], Kind::Screenshot, 2.0),
        "peers apart"
    );
}

/// Finding 10: what sealing one row costs on this host.
#[test]
#[allow(clippy::print_stdout)]
fn seal_cost_per_row() {
    let me = PrivateIdentity::generate();
    let peer = [1u8; ADDRESS_LEN];
    let body = Service::Read { read_to: 1.0 }.encode(2.0);
    let n = 200u32;
    let started = std::time::Instant::now();
    for _ in 0..n {
        let sealed = seal_owed_service_to_self(&me, &peer, &body).unwrap();
        assert!(!sealed.is_empty());
    }
    let seal_us = started.elapsed().as_micros() / u128::from(n);
    let sealed = seal_owed_service_to_self(&me, &peer, &body).unwrap();
    let started = std::time::Instant::now();
    for _ in 0..n {
        unseal_owed_service(&me, &peer, &sealed).unwrap();
    }
    let open_us = started.elapsed().as_micros() / u128::from(n);
    println!(
        "TASK-836: seal_to_self {seal_us} µs/row, open {open_us} µs/row, {} bytes sealed",
        sealed.len()
    );
}

/// CB-9: the node's verdict ends the node leg of a row either way, and the
/// row stays owed for its direct copy; an upload number is not an outbox
/// row's.
#[tokio::test]
async fn a_node_verdict_ends_the_node_leg_and_keeps_the_row() {
    let mut scene = Scene::new();
    scene.owe(Service::Screenshot).await;
    scene.owe(Service::Read { read_to: 3.0 }).await;
    let ids: Vec<i64> = scene
        .state
        .store
        .owed_service_ladders(&scene.peer_dest)
        .unwrap()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(ids.len(), 2);
    for id in &ids {
        assert_eq!(row_of_upload(upload_id(*id)), Some(*id));
        assert_eq!(
            scene.state.store.owed_service_on_node(*id).unwrap(),
            Some(false)
        );
    }
    assert_eq!(row_of_upload(ids[0]), None, "an outbox row's id");
    on_node_verdict(
        &scene.state.store,
        ids[0],
        &crate::propagation::UploadVerdict::Accepted,
    );
    on_node_verdict(
        &scene.state.store,
        ids[1],
        &crate::propagation::UploadVerdict::Rejected(
            crate::propagation::UploadReject::InvalidStamp,
        ),
    );
    for id in &ids {
        assert_eq!(
            scene.state.store.owed_service_on_node(*id).unwrap(),
            Some(true),
            "not uploaded again"
        );
    }
    assert_eq!(scene.rows(), 2, "still owed for the direct copy");
}

/// TASK-841: the read mark, the "heard" mark and a reaction to a peer whose
/// contact request is open wait, both when owed (the live attempt) and on
/// the tick; the accept sends them at once. TASK-846: so do a screenshot
/// notice, a "downloaded" mark and a bug-report request. The screen policy
/// is not held: the control that the path under test sends.
#[tokio::test]
async fn marks_to_an_open_request_wait_and_go_on_the_accept() {
    const CARD: [u8; 32] = [0xC4; 32];
    let mut scene = Scene::new();
    scene.give_path();
    scene.state.store.card_secret_add(&CARD, 1).unwrap();
    assert!(scene
        .state
        .store
        .card_secret_adopt(&CARD, &scene.peer_dest, 2)
        .unwrap());
    scene.state.rendezvous.load(&scene.state.store);
    assert!(
        scene.state.rendezvous.has(&scene.peer_dest)
            && scene
                .state
                .store
                .is_contact_request(&scene.peer_dest)
                .unwrap(),
        "execution: the peer is an open request"
    );
    let frames = |scene: &Scene| scene.sent.lock().unwrap().len();
    let sent_rows = |scene: &Scene| {
        scene
            .state
            .store
            .owed_service_ladders(&scene.peer_dest)
            .unwrap()
            .into_iter()
            .filter(|(_, l)| l.sent)
            .count()
    };
    for service in [
        Service::Read { read_to: 3.0 },
        Service::Heard { voice_ts: 3.0 },
        Service::Reaction {
            target_ts: 3.0,
            emoji: "+1".to_owned(),
        },
        Service::Screenshot,
        Service::Downloaded([0x38; min_lxmf::FILE_REF_ID_LEN]),
        Service::DiagPair([0x36; min_lxmf::DIAG_PAIR_CODE_LEN]),
    ] {
        let kind = service.kind();
        assert!(scene.owe(service).await, "a path");
        assert_eq!(
            (frames(&scene), sent_rows(&scene)),
            (0, 0),
            "{kind:?} went to an open request when owed"
        );
    }
    scene.tick().await;
    assert_eq!(
        (frames(&scene), sent_rows(&scene)),
        (0, 0),
        "a mark went to an open request on the tick"
    );
    assert_eq!(scene.rows(), 6, "the marks wait");

    assert!(
        scene
            .owe(Service::ScreenPolicy {
                no_screenshot: true,
                no_forward: false,
            })
            .await,
        "a path"
    );
    assert!(
        frames(&scene) > 0 && sent_rows(&scene) == 1,
        "control: the screen policy went"
    );

    assert!(scene
        .state
        .store
        .contact_request_accept(&scene.peer_dest)
        .unwrap());
    let transport = Capture(Arc::clone(&scene.sent));
    let peer = scene.peer_dest;
    on_accepted(
        Clock::real(),
        &scene.me,
        &transport,
        &None,
        &mut scene.state,
        peer,
    )
    .await;
    assert_eq!(sent_rows(&scene), 7, "the accept sent the six held");
}
