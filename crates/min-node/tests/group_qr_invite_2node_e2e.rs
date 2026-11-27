// SPDX-License-Identifier: Apache-2.0
//! GROUP-FS F10 S4 gate: **QR-invite acceptance end-to-end over 2 FULL
//! `node_loop`s over loopback TCP**, proves that the scanner receives
//! the Welcome via the token-based invite flow.
//!
//! Scenario:
//! 1. Mutual discovery Alice↔Bob.
//! 2. Alice creates group {} (without initial-members).
//! 3. Alice GenerateInviteToken → InviteTokenGenerated{token}.
//! 4. Bob AcceptInviteByQr(alice_dest, token).
//!    - Bob sends min:qr_invite to Alice.
//!    - Alice validates the token → consume + register_pending_invite +
//!      kp_req to Bob.
//!    - QrInviteAccepted is emitted on Alice's side.
//! 5. Bob replies with kp_resp; Alice add_member + welcome → Bob receives
//!    GroupCreated (welcomed-path).
//!
//! Negative-case checks (single use + expired): a separate unit test
//! in group::session::tests::f10_* (unit level).

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::Store;
use min_transport::{connect_persistent, serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{tmp_db, E2E_STAGE_TIMEOUT};

fn fast_announce(server: bool) -> Config {
    // TASK-626, class "groups": a group's members still meet by announce until TASK-596 gives them
    // their own addresses.
    let mut c = common::met_by_announce();
    c.announce.self_interval_secs = 1;
    if server {
        c.transport.mode = TransportMode::On;
    }
    c
}

async fn wait_for<F, T>(rx: &mut mpsc::Receiver<NodeEvent>, timeout: Duration, mut pick: F) -> T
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
                None => panic!("events channel closed"),
            }
        }
    })
    .await
    .expect("event timeout")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn qr_invite_2node_loopback_scanner_joins_via_token() {
    let alice = PrivateIdentity::generate();
    let bob = PrivateIdentity::generate();
    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;
    // `GROUP-FABRICATED-IN-OWNERS-NAME`: we take it before `alice` leaves for
    // `NodeContext`. This is the key that must arrive in `InviteTokenGenerated`.
    let alice_sign_pub = alice.public().sign_pub_bytes();

    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let alice_addr = server.local_addr.to_string();

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();

    // --- Alice (server, owner side; gets AcceptInviteByQr targeted at her dest) ---
    let (eva_tx, mut eva_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx_a, cmd_rx_a) = mpsc::channel::<NodeCommand>(16);
    let ctx_a = NodeContext {
        clock: Default::default(),
        identity_name: "alice".to_string(),
        me: alice,
        my_lxmf_dest: alice_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("a"), None).unwrap(),
        seconds: 0,
        config: fast_announce(true),
        events_tx: Some(min_node::EventSink::test(eva_tx)),
        shutdown: Some(cancel_a.clone()),
        commands: Some(cmd_rx_a),
    };
    let ta = MultiTransport::new(vec![Iface::Server(server)]);
    let ja = tokio::spawn(async move { node_loop(ta, ctx_a).await });

    // --- Bob (client → Alice; scanner side; sends AcceptInviteByQr) ---
    let bob_client = connect_persistent(&alice_addr, None)
        .await
        .expect("bob connect");
    let (evb_tx, mut evb_rx) = mpsc::channel::<NodeEvent>(256);
    let (cmd_tx_b, cmd_rx_b) = mpsc::channel::<NodeCommand>(16);
    let ctx_b = NodeContext {
        clock: Default::default(),
        identity_name: "bob".to_string(),
        me: bob,
        my_lxmf_dest: bob_lxmf,
        my_propagation_dest: None,
        store: Store::open(tmp_db("b"), None).unwrap(),
        seconds: 0,
        config: fast_announce(false),
        events_tx: Some(min_node::EventSink::test(evb_tx)),
        shutdown: Some(cancel_b.clone()),
        commands: Some(cmd_rx_b),
    };
    let tb = MultiTransport::new(vec![Iface::Client(bob_client)]);
    let jb = tokio::spawn(async move { node_loop(tb, ctx_b).await });

    // 1. Mutual discovery.
    wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::AnnounceReceived {
            destination_hash, ..
        } if *destination_hash == bob_dest => Some(()),
        _ => None,
    })
    .await;
    wait_for(&mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::AnnounceReceived {
            destination_hash, ..
        } if *destination_hash == alice_dest => Some(()),
        _ => None,
    })
    .await;

    // 2. Alice creates empty group.
    cmd_tx_a
        .send(NodeCommand::CreateGroup {
            name: "F10-S4 QR invite".to_string(),
            initial_members: vec![],
        })
        .await
        .unwrap();
    let alice_gid = wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated { group_id, .. } => Some(group_id.clone()),
        _ => None,
    })
    .await;

    // 3. Alice generates QR-invite token.
    cmd_tx_a
        .send(NodeCommand::GenerateInviteToken {
            group_id: alice_gid.clone(),
        })
        .await
        .unwrap();
    let (token, alice_key) = wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::InviteTokenGenerated {
            group_id,
            inviter_key,
            token,
        } if group_id == &alice_gid => Some((*token, *inviter_key)),
        _ => None,
    })
    .await;
    assert_eq!(token.len(), 32);
    assert!(token.iter().any(|&b| b != 0), "token must not be zero");
    // `GROUP-FABRICATED-IN-OWNERS-NAME`: the QR carries Alice's signing key, and this is
    // the same key with which she signs the GroupInfo of Bob's Welcome. We check it against
    // her identity here, so that "the Welcome passes the pin" below cannot turn out to be a
    // pin on a wrong key that happened to match itself.
    assert_eq!(
        alice_key, alice_sign_pub,
        "InviteTokenGenerated named a key other than Alice's signing key",
    );

    // 4. Bob "scans the QR" → AcceptInviteByQr(alice_dest, key, gid, token).
    cmd_tx_b
        .send(NodeCommand::AcceptInviteByQr {
            inviter_dest_hash: alice_dest,
            inviter_key: alice_key,
            group_id: alice_gid.clone(),
            token,
        })
        .await
        .unwrap();

    // 4a. Alice validates the token and emits QrInviteAccepted (scanner_dest_hash
    // — this is Bob's LXMF dest_hash, resolved via path_table from his identity_hash).
    wait_for(&mut eva_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::QrInviteAccepted {
            group_id,
            scanner_dest_hash,
        } if group_id == &alice_gid && *scanner_dest_hash == bob_dest => Some(()),
        _ => None,
    })
    .await;

    // 5. Bob receives GroupCreated (welcomed path) — kp_req → kp_resp → Welcome.
    let (gid_b, prev_b) = wait_for(&mut evb_rx, E2E_STAGE_TIMEOUT, |ev| match ev {
        NodeEvent::GroupCreated {
            group_id,
            previous_membership,
            ..
        } if group_id == &alice_gid => Some((group_id.clone(), *previous_membership)),
        _ => None,
    })
    .await;
    assert_eq!(gid_b, alice_gid, "Bob received the same group_id");
    assert!(!prev_b, "the first Welcome => previous_membership=false");

    // Cleanup.
    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;
}
