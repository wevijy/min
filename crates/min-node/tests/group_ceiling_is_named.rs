#![allow(clippy::print_stdout)]
// SPDX-License-Identifier: Apache-2.0
//! `GROUP-SIZE-CEILING-IS-SILENT` step 1: a group that outgrew the carrier field
//! must say so to the sender.
//!
//! Before this fix the owner added member 35, `encode_payload` cut out
//! `min:mls_welcome` by the cap and yielded a valid empty meta-LXMF. Outwardly
//! this looked like a sent invitation: no error, no counter, no
//! line in the log on the production path — the newcomer simply never appeared.
//!
//! The arm goes down the production path (`handle_incoming_group_meta` ← `min:kp_resp`),
//! not through the registry: both the event and the counter live there.
//!
//! **A negative control is built into the same arm**: up to the ceiling both quantities
//! must stand at zero. Without it a non-zero delta at addition 35
//! could mean background noise of the scene rather than a passed gate.
//!
//! Raising the carried ceiling from 160 to 588 members took the arm
//! out of the gate: 170 adds took 44.7 s in debug. Hence `#[ignore]` and a run
//! by name, 96 s in release on 2026-09-25:
//! `cargo test --release -p min-node --test group_ceiling_is_named -- --ignored`.
//!
//! Since then the Commit binds first, not the Welcome. The refusal now
//! comes before the commit merges, so a refused add also leaves the member
//! count where it was — the arm checks that as well: sent after the merge,
//! the over-cap Commit left the owner alone on a new epoch.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::events::LxmfOutcome;
use min_node::group::session::GroupRegistry;
use min_node::{handle_incoming_group_meta, EventSink, Metrics, NodeEvent};
use min_path::{PathEntry, PathTable};
use min_transport::{Transport, TransportAddr};
use tokio::sync::mpsc;

struct MockTransport(Arc<Mutex<Vec<Vec<u8>>>>);

impl Transport for MockTransport {
    async fn broadcast(&self, bytes: Vec<u8>) -> usize {
        self.0.lock().unwrap().push(bytes);
        1
    }
    async fn broadcast_except(&self, _except: TransportAddr, bytes: Vec<u8>) -> usize {
        self.0.lock().unwrap().push(bytes);
        1
    }
    async fn send_to(&self, _addr: TransportAddr, _bytes: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
    async fn recv(&mut self) -> Option<min_transport::TransportEvent> {
        None
    }
}

fn lxmf_dest(who: &PrivateIdentity) -> [u8; ADDRESS_LEN] {
    Destination::single_input(&who.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash
}

/// A path table holding exactly one peer: only the newcomer has to resolve,
/// and an empty existing-member set keeps the burst to a single send per
/// round (the fan-out pacing between recipients would otherwise dominate).
fn path_with(who: &PublicIdentity, dest: [u8; ADDRESS_LEN]) -> PathTable {
    let mut table = PathTable::new();
    table.seed(
        dest,
        PathEntry {
            public_identity: who.clone(),
            hops: 1,
            transport_id: None,
            app_data: Vec::new(),
            last_seen: std::time::Instant::now(),
            announce_wire: None,
        },
    );
    table
}

/// One `min:kp_resp` as the receive path hands it up.
fn kp_resp_outcome(sender: &PrivateIdentity, to: [u8; ADDRESS_LEN], kp: &[u8]) -> LxmfOutcome {
    let wire = min_lxmf::build_kp_response(sender, to, 2.0, kp);
    let parsed = min_lxmf::parse(&wire).expect("parse kp_resp");
    min_lxmf::verify(&parsed, &sender.public(), &wire).expect("verify kp_resp");
    LxmfOutcome::from_parsed(parsed, /* verified = */ true)
}

/// What the n-th add produced: whether the sender was told the invite failed,
/// and how far the over-cap counter moved on that one add.
/// How many additions the arm performs: more than the ceiling of the carried form (588
/// members via Commit, 621 via Welcome, measured 2026-09-25), otherwise
/// "no refusal" and "the refusal was not reached" would look the same.
const ADDS_WALKED: usize = 640;

struct Round {
    members_before: usize,
    invite_failed: Option<String>,
    refused_delta: u64,
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "walks past the ~620-member ceiling; run by name in --release"]
async fn past_the_ceiling_the_sender_is_told_and_the_counter_moves() {
    let owner = PrivateIdentity::generate();
    let owner_dest = lxmf_dest(&owner);
    let mut owner_store = min_store::Store::open_in_memory().expect("store");
    let mut owner_reg = GroupRegistry::new();
    let metrics = Arc::new(Metrics::default());
    let transport = MockTransport(Arc::new(Mutex::new(Vec::new())));

    let joiners: Vec<PrivateIdentity> = (0..ADDS_WALKED)
        .map(|_| PrivateIdentity::generate())
        .collect();
    let gid = owner_reg
        .create_group(&owner, &[lxmf_dest(&joiners[0])], &mut owner_store, 1_000)
        .expect("create_group");

    let mut rounds: Vec<Round> = Vec::with_capacity(joiners.len());
    let mut members = 0usize;
    for (i, m) in joiners.iter().enumerate() {
        let src = lxmf_dest(m);
        if i > 0 {
            owner_reg
                .register_pending_invite(&owner, &gid, src, 2_000)
                .expect("pending invite");
        }
        let mut reg = GroupRegistry::new();
        let kp = reg
            .handle_kp_request(m, owner.public().hash(), 1_000)
            .expect("kp_req");

        let (events_tx, mut events_rx) = mpsc::channel(256);
        let sink = Some(EventSink::test(events_tx).with_metrics(Arc::clone(&metrics)));
        let before = metrics.group_meta_refused_over_cap.load(Ordering::Relaxed);
        let path = path_with(&m.public(), src);
        handle_incoming_group_meta(
            min_node::Clock::real(),
            &sink,
            &mut owner_store,
            &owner,
            &transport,
            &path,
            &mut owner_reg,
            &kp_resp_outcome(m, owner_dest, &kp),
            &mut Default::default(),
        )
        .await;
        drop(sink);

        let mut invite_failed = None;
        while let Ok(ev) = events_rx.try_recv() {
            if let NodeEvent::GroupMemberInviteFailed { reason, .. } = ev {
                invite_failed = Some(reason);
            }
        }
        let refused = invite_failed.is_some();
        rounds.push(Round {
            members_before: members + 1,
            invite_failed,
            refused_delta: metrics.group_meta_refused_over_cap.load(Ordering::Relaxed) - before,
        });
        // Execution reference: an accepted addition must GROW the registry,
        // otherwise the arm measures a refusal the scene never reached. A refused
        // one must leave it as it was: the refusal happened before the merge.
        if !refused {
            members += 1;
        }
        assert_eq!(
            owner_reg.other_members_credentials(&gid).len(),
            members,
            "add {i} (refused: {refused}): the registry does not match the count of accepted adds"
        );
    }

    // Execution reference: how many additions the arm actually performed.
    println!("rounds walked: {}", rounds.len());
    let first_refusal = rounds
        .iter()
        .find(|r| r.invite_failed.is_some())
        .unwrap_or_else(|| {
            panic!("the group must reach the ceiling within {ADDS_WALKED} additions")
        });
    println!(
        "first refusal at members_before={} reason={:?} delta={}",
        first_refusal.members_before, first_refusal.invite_failed, first_refusal.refused_delta
    );

    // 1. The refusal is NAMED: the event carries both the length and the cap, otherwise
    //    there would be nothing to show the user.
    let reason = first_refusal.invite_failed.as_deref().unwrap();
    assert!(
        reason.contains("commit too large")
            && reason.contains(&format!("{}", min_lxmf::MAX_COMMIT_CARRIED_BYTES)),
        "the reason must name the cap, and the Commit hits it first: {reason}"
    );

    // 2. The counter moves exactly on those additions where there is a refusal, and stands at
    //    zero on all the others. Zero without this pair would mean "not visible".
    for r in &rounds {
        assert_eq!(
            r.refused_delta,
            u64::from(r.invite_failed.is_some()),
            "members_before={}: the counter and the event must match",
            r.members_before
        );
    }

    // 3. Negative control: up to the ceiling there is not a single refusal. The scene is real
    //    (real MLS artifacts), so the number is not assigned but
    //    checked by order of magnitude — the group must hold hundreds.
    assert!(
        first_refusal.members_before >= 550,
        "the ceiling moved down: the first refusal is already at {} members",
        first_refusal.members_before
    );
    let refusals = rounds.iter().filter(|r| r.invite_failed.is_some()).count();
    assert_eq!(
        refusals,
        rounds.len() - (first_refusal.members_before - 1),
        "beyond the ceiling the refusal must come on EVERY add, not only the first"
    );
}
