// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::group::session::{FanoutKind, GroupRegistry, OUTSTANDING_RETRY_MIN_MS};
use crate::roles::Role;
use min_identity::PrivateIdentity;
use min_transport::{Transport, TransportAddr, TransportEvent};

/// An air into which nothing goes out: the scene measures the node's MEMORY of
/// the unsent, not the fact of sending.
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

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    min_identity::Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// The owner plus two members in an MLS group. `path_table` is NOT filled —
/// this is exactly the record's path miss: neither broadcast addressee has a path.
struct Scene {
    alice: PrivateIdentity,
    alice_dest: [u8; ADDRESS_LEN],
    bob_dest: [u8; ADDRESS_LEN],
    gid: Vec<u8>,
    reg: GroupRegistry,
    store: min_store::Store,
}

fn build_scene() -> Scene {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let alice_dest = lxmf_dest(&alice);
    let bob_dest = lxmf_dest(&bob);
    let carol_dest = lxmf_dest(&carol);

    let mut store = min_store::Store::open_in_memory().expect("store");
    let mut reg = GroupRegistry::new();
    let gid = reg
        .create_group(&alice, &[bob_dest, carol_dest], &mut store, 1_000)
        .expect("create_group");

    for (who, dest) in [(&bob, bob_dest), (&carol, carol_dest)] {
        let mut joiner = GroupRegistry::new();
        let kp = joiner
            .handle_kp_request(who, alice_dest, 1_000)
            .expect("kp_req");
        reg.handle_kp_response(dest, &kp, &mut store)
            .expect("kp_resp")
            .expect("pending found");
    }
    assert_eq!(
        reg.other_members_credentials(&gid).len(),
        2,
        "scene precondition: exactly two broadcast recipients",
    );

    Scene {
        alice,
        alice_dest,
        bob_dest,
        gid,
        reg,
        store,
    }
}

/// Run the production arm `ChangeGroupRole` over the scene.
///
/// `handle_command` takes `state: &mut NodeLoopState` whole, while `Scene`
/// lives on its two fields (`store`, `reg`) through the whole test file —
/// so for the duration of the call they are moved out into `state` via
/// `mem::replace` (the placeholder is replaced right away) and returned to
/// `s` after `.await`. The other 34 fields of `NodeLoopState` are not needed
/// by this arm — a fresh minimum that has never been read after the call.
async fn promote_bob_to_admin(s: &mut Scene) {
    let my_lxmf_dest =
        min_identity::Destination::single_input(&s.alice.public(), "lxmf", &["delivery"]).unwrap();

    let store = std::mem::replace(
        &mut s.store,
        min_store::Store::open_in_memory().expect("placeholder store"),
    );
    let group_registry = std::mem::take(&mut s.reg);

    let mut state = NodeLoopState {
        arrival: None,
        paths: crate::node::PathState {
            path_table: PathTable::new(),
            pending_path: HashMap::new(),
            pending_path_answers: HashMap::new(),
            retry_rng: rand::SeedableRng::seed_from_u64(0),
        },
        group_registry,
        store,
        link_registry: crate::link::state::LinkRegistry::new(),
        ratchet_registry: RatchetRegistry::new(s.alice_dest),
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
            path_answer_rl: IncomingPerSourceLimiter::new(),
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
            ack_batch: Vec::new(),
            ack_flush_at: None,
            backoff_rng: rand::SeedableRng::seed_from_u64(0),
            wire_clock: Default::default(),
            read_receipts_owed: HashMap::new(),
            heard_receipts_owed: HashMap::new(),
            diag_pairs_owed: HashMap::new(),
            neighbour_redrive_at: None,
            owed_receipts_asked_at: None,
            receipt_sent_live_at: HashMap::new(),
            relinked_from: HashMap::new(),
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
    };

    handle_command(
        Clock::real(),
        NodeCommand::ChangeGroupRole {
            group_id: s.gid.clone(),
            target_dest_hash: s.bob_dest,
            new_role: Role::Admin.to_u8(),
        },
        &s.alice,
        &my_lxmf_dest,
        &NullTransport,
        &None,
        &PathfinderConfig::default(),
        &mut state,
    )
    .await;

    s.store = state.store;
    s.reg = state.group_registry;
}

/// The main arm. On the defective revision `outstanding_count()` = 0: a role change
/// that did not arrive the first time is forgotten forever.
#[tokio::test]
async fn a_promotion_that_missed_every_path_is_still_remembered() {
    let mut s = build_scene();
    promote_bob_to_admin(&mut s).await;

    // Execution proof: without it, "0 outstanding" would mean "the arm did not
    // reach the broadcast", and not "there is nothing left after the broadcast".
    assert_eq!(
        s.reg.role_of(&s.gid, &s.bob_dest),
        Some(Role::Admin),
        "execution proof: the arm reached apply — role applied locally",
    );

    // The promotion is one commit, fanned out to each of the
    // two other members and recorded the same way as any other commit.
    assert_eq!(
        s.reg.outstanding_count(),
        2,
        "a path miss must leave one record for each of the two members",
    );
}

/// The second half of the cure: what was recorded really is repeated, and
/// the repeat carries THE SAME commit at the same epoch. A commit rebuilt on
/// retry would be a second commit for the same epoch, which the members
/// could not both apply.
#[tokio::test]
async fn the_repeat_carries_the_original_commit() {
    let mut s = build_scene();
    promote_bob_to_admin(&mut s).await;

    // Ticks are counted from real clocks: `record_outstanding` puts
    // `last_sent_ms` from them too, and a synthetic zero would give "no repeats"
    // by a negative delta, and not by substance.
    let t_after_ms = Clock::real().unix_ms_i64();
    let mut seen: Vec<(u64, std::sync::Arc<[u8]>)> = Vec::new();
    for tick in 1..=2 {
        let (retries, expired) = s
            .reg
            .tick_outstanding(t_after_ms + tick * OUTSTANDING_RETRY_MIN_MS);
        assert!(expired.is_empty(), "TTL has not expired yet");
        assert_eq!(
            retries.len(),
            2,
            "execution proof: tick #{tick} really returned repeats",
        );
        for r in retries {
            match r.kind {
                FanoutKind::Commit(bytes) => seen.push((r.target_epoch, bytes)),
                other => panic!("a role-change repeat must be a Commit, not {other:?}"),
            }
        }
    }
    assert!(
        seen.iter().all(|c| c == &seen[0]),
        "all four repeats must carry ONE commit in ONE epoch",
    );
}
