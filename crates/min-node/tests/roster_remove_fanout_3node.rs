// SPDX-License-Identifier: Apache-2.0
//! `ROSTER-REMOVE-NO-FANOUT` gate: removing a member from the roster must
//! reach the **other** members, not only the removed one.
//!
//! Premise, confirmed by reading the code before the fix: the only producer of
//! roster-remove traffic — `NodeCommand::SendRosterRemove` — built
//! EXACTLY ONE packet, addressed to the removed member. The receiver
//! `apply_incoming_roster_remove` has two branches: the self branch
//! (`RosterRemovedSelf`) and the other's (`roster_remove_member` +
//! `RosterMemberRemoved`). The second was unreachable in production — no one produced a packet
//! addressed to a third member — although the path was wired through
//! to the Kotlin UI. Result: the remaining members kept the removed one in their copy
//! of the roster until a full re-share.
//!
//! Topology:
//!   Alice = TCP server, owner of the roster, `transport.mode=On`
//!   Bob   = TCP client → Alice, the one being removed
//!   Carol = TCP client → Alice, **a third** member (neither owner nor removed)
//!
//! The discriminator of the fan-out is precisely Carol: she is neither owner nor removed.
//!
//! The Bob branch (`RosterRemovedSelf`) was meant as a regression guard, but on
//! 2026-08-07 it **also failed** — and this is a second, independent defect
//! (`ROSTER-REMOVE-A5-UNBOUND`). Measured on this same scenario: right after the peer's announce,
//! its `path_table` entry is core-only, `is_pq_bound =
//! false`,
//! while the old site encrypted with its own `identity_encrypt`, bypassing the fail-closed
//! ANNOUNCE-A5 gate. `min_crypto::pair_envelope::seal` salts HKDF with the core-key hash, and
//! the recipient with its real one, so the removed member was sent a packet that was
//! certain to be unopenable, and its UI NEVER closed the roster. Both notifications now go
//! through `send_opportunistic`, which holds such a send
//! and retries it on `PqBundleBound`.
//!
//! The order of operations mirrors production (`RosterViewScreen.kt`: first the
//! local `rosterRemoveMember`, then the wire signal) — so in the store
//! Alice is already gone at the moment of Bob's command, and the fan-out goes over what remains.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::roster::{RosterPolicy, RosterRole};
use min_store::Store;
use min_transport::{connect_persistent, serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{tmp_db, E2E_STAGE_TIMEOUT};

/// The fixed creation moment of the roster: `roster_id` is content-addressed
/// (`derive_roster_id(owner_identity, created_at_ms)`), so an identical
/// `created_at_ms` gives all three nodes ONE and the same `roster_id` without
/// transmitting it over the wire.
const ROSTER_CREATED_AT_MS: i64 = 1_700_000_000_000;

fn fast_announce(relay: bool) -> Config {
    // TASK-626, class "groups": a group's members still meet by announce until TASK-596 gives them
    // their own addresses.
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    if relay {
        c.transport.mode = TransportMode::On;
    }
    c
}

/// `label` is mandatory: the test has three waits with the same timeout, and without
/// a label a failure at discovery cannot be told apart from a failure due to a missing fan-out
/// — i.e. the test would not be a discriminator.
async fn wait_for<F, T>(
    label: &str,
    rx: &mut mpsc::Receiver<NodeEvent>,
    timeout: Duration,
    mut pick: F,
) -> T
where
    F: FnMut(&NodeEvent) -> Option<T>,
{
    tokio::time::timeout(timeout, async {
        loop {
            match rx.recv().await {
                Some(ev) => {
                    if let Some(t) = pick(&ev) {
                        return t;
                    }
                }
                None => panic!("{label}: events channel closed"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label}: timeout waiting for the event"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn roster_remove_reaches_third_member() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let carol = PrivateIdentity::generate();
    let alice_id = alice.public_hybrid_bytes();
    let bob_id = bob.public_hybrid_bytes();
    let carol_id = carol.public_hybrid_bytes();

    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let carol_lxmf = Destination::single_input(&carol.public(), "lxmf", &["delivery"]).unwrap();
    let bob_dest = bob_lxmf.hash;

    // --- roster on all three nodes (before node_loop starts: the store moves
    //     into NodeContext by value) ---
    let db_a = tmp_db("a");
    let db_b = tmp_db("b");
    let db_c = tmp_db("c");

    let rid = {
        let s = Store::open(&db_a, None).unwrap();
        let rid = s
            .roster_create(
                &alice_id,
                "fanout",
                RosterPolicy::Group,
                ROSTER_CREATED_AT_MS,
            )
            .unwrap();
        s.roster_add_member(&rid, &bob_id, RosterRole::Member, ROSTER_CREATED_AT_MS)
            .unwrap();
        s.roster_add_member(&rid, &carol_id, RosterRole::Member, ROSTER_CREATED_AT_MS)
            .unwrap();
        // Production order: the owner has already removed Bob locally, the command goes
        // AFTER that. So the fan-out must be built over the remainder of the list.
        assert_eq!(
            s.roster_remove_member(&rid, &bob_id).unwrap(),
            1,
            "the local removal of Bob at the owner",
        );
        rid
    };
    for (db, own_id) in [(&db_b, &bob_id), (&db_c, &carol_id)] {
        let s = Store::open(db, None).unwrap();
        s.roster_join(
            rid,
            &alice_id,
            "fanout",
            RosterPolicy::Group,
            ROSTER_CREATED_AT_MS,
            ROSTER_CREATED_AT_MS,
        )
        .unwrap();
        s.roster_add_member(&rid, &bob_id, RosterRole::Member, ROSTER_CREATED_AT_MS)
            .unwrap();
        s.roster_add_member(&rid, &carol_id, RosterRole::Member, ROSTER_CREATED_AT_MS)
            .unwrap();
        // Sanity: Bob and Carol each have three entries in the roster (alice+bob+carol).
        assert_eq!(s.roster_list_members(&rid).unwrap().len(), 3);
        let _ = own_id;
    }
    let rid_hex = hex::encode(rid);
    // The CORE 64B identity of the removed member goes over the wire (`wire_member_identity_hex`).
    let bob_wire_hex = hex::encode(&bob_id[..64]);

    // --- nodes ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let alice_addr = server.local_addr.to_string();

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();
    let cancel_c = CancellationToken::new();

    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx_a, cmd_rx_a) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(&db_a, None).unwrap(),
        seconds: 0,
        config: fast_announce(true),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx_a),
    };
    let ta = MultiTransport::new(vec![Iface::Server(server)]);
    let ja = tokio::spawn(async move { node_loop(ta, ctx_a).await });

    let bob_client = connect_persistent(&alice_addr, None)
        .await
        .expect("bob connect");
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(&db_b, None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: None,
    };
    let tb = MultiTransport::new(vec![Iface::Client(bob_client)]);
    let jb = tokio::spawn(async move { node_loop(tb, ctx_b).await });

    let carol_client = connect_persistent(&alice_addr, None)
        .await
        .expect("carol connect");
    let (evc_tx, mut evc_rx) = mpsc::channel::<NodeEvent>(256);
    let ctx_c = NodeContext {
        clock: Default::default(),
        identity_name: "carol".to_string(),
        me: carol,
        my_lxmf_dest: carol_lxmf,
        my_propagation_dest: None,
        store: Store::open(&db_c, None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(evc_tx)),
        shutdown: Some(cancel_c.clone()),
        commands: None,
    };
    let tc = MultiTransport::new(vec![Iface::Client(carol_client)]);
    let jc = tokio::spawn(async move { node_loop(tc, ctx_c).await });

    // Discovery: Alice must know the path to Bob — otherwise the single
    // notification to the removed member would not go out, and the test would fail for
    // another reason (path miss) rather than the absence of the fan-out.
    wait_for(
        "discovery: Alice sees Bob's announce",
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::AnnounceReceived {
                destination_hash, ..
            } if *destination_hash == bob_dest => Some(()),
            _ => None,
        },
    )
    .await;

    cmd_tx_a
        .send(NodeCommand::SendRosterRemove {
            member_hash: bob_dest,
            roster_id_hex: rid_hex.clone(),
            member_identity_hex: bob_wire_hex.clone(),
        })
        .await
        .unwrap();

    // (1) DISCRIMINATOR: the third member learns of the removal. On code without the
    //     fan-out nothing arrives here and the test fails on timeout.
    let carol_saw = wait_for(
        "fan-out: Carol sees RosterMemberRemoved",
        &mut evc_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::RosterMemberRemoved {
                roster_id_hex,
                member_identity_hex,
            } => Some((roster_id_hex.clone(), member_identity_hex.clone())),
            _ => None,
        },
    )
    .await;
    assert_eq!(carol_saw.0, rid_hex, "roster_id reaches the third member");
    assert_eq!(
        carol_saw.1, bob_wire_hex,
        "the third member recognizes EXACTLY the excluded one (core-64 identity)",
    );

    // (2) Regression guard: the removed member still gets its own signal.
    wait_for(
        "regression: Bob sees RosterRemovedSelf",
        &mut evb_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::RosterRemovedSelf { roster_id_hex } if roster_id_hex == &rid_hex => Some(()),
            _ => None,
        },
    )
    .await;

    cancel_a.cancel();
    cancel_b.cancel();
    cancel_c.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jc).await;

    // (3) The event is emitted only after a successful `roster_remove_member`,
    //     but we also check the store itself: Carol's roster is alive and Bob is not in it.
    let s = Store::open(&db_c, None).unwrap();
    let members = s.roster_list_members(&rid).unwrap();
    assert!(
        s.roster_get(&rid).unwrap().is_some(),
        "the third member's roster stays alive (a member was removed, not the roster)",
    );
    assert_eq!(members.len(), 2, "alice(owner) + carol");
    assert!(
        members.iter().all(|m| m.member_identity != bob_id),
        "Bob is removed from the third member's copy of the roster",
    );
}
