// SPDX-License-Identifier: Apache-2.0
//! `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: the owner pushes a signed invite
//! blob straight to a known contact, bypassing the out-of-band QR/share.
//!
//! Before this item the only production writer of `roster_members` was
//! `roster_add_member`, never called from the app, and `roster_join` inserts
//! just the owner row: a channel could never gain a member. The scene drives
//! the real wire both ways: `SendRosterInvite` (owner → target, inside the
//! secure-MLS session) and, after a simulated UI accept, `SendRosterJoin`
//! (target → owner), the same round-trip as `ONBOARD-3`.
//!
//! Stage order is the point of the scene:
//! 1. an invite with no secure session up is refused VISIBLY (a `Failed`
//!    receipt) and nothing reaches the target: `PQ-BODY-1` has no
//!    opportunistic fallback, and the former silent "HIT-only" drop is gone;
//! 2. that refusal starts session establishment, so the session comes up
//!    without any other action;
//! 3. the retried invite goes over the session and reaches the target;
//! 4. accept → join round-trip → the owner's `roster_members` gains the row.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent, SendStatus};
use min_store::roster::{RosterPolicy, RosterRole};
use min_store::{roster_invite, Store};
use min_transport::{connect_persistent, serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{tmp_db, E2E_STAGE_TIMEOUT};

const ROSTER_CREATED_AT_MS: i64 = 1_700_000_000_000;
const ROSTER_NAME: &str = "direct invite";
const INVITE_WITHOUT_SESSION: &str = "invite-no-session";
const INVITE_OVER_SESSION: &str = "invite-secure";
const PING: &[u8] = b"ping";

fn owner_identity() -> PrivateIdentity {
    PrivateIdentity::from_seeds([0xC1; 32], [0xC2; 32])
}
fn target_identity() -> PrivateIdentity {
    PrivateIdentity::from_seeds([0xD1; 32], [0xD2; 32])
}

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
                    if let Some(v) = pick(&ev) {
                        return v;
                    }
                }
                None => panic!("[{label}] event channel closed"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("[{label}] timeout"))
}

fn invite_cmd(
    send_id: &str,
    target: [u8; min_identity::ADDRESS_LEN],
    rid_hex: &str,
) -> NodeCommand {
    NodeCommand::SendRosterInvite {
        send_id: send_id.to_string(),
        target_dest_hash: target,
        roster_id_hex: rid_hex.to_string(),
    }
}

#[tokio::test]
async fn owner_pushed_invite_round_trips_into_membership_without_qr() {
    let alice = owner_identity();
    let bob = target_identity();
    let bob_id = bob.public_hybrid_bytes();

    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;

    let db_a = tmp_db("owner-push");
    let db_b = tmp_db("target-push");

    // Alice creates the roster alone: Bob has neither a link nor a QR.
    let rid = {
        let s = Store::open(&db_a, None).unwrap();
        let rid = s
            .roster_create(
                &alice.public_hybrid_bytes(),
                ROSTER_NAME,
                RosterPolicy::Group,
                ROSTER_CREATED_AT_MS,
            )
            .unwrap();
        assert_eq!(s.roster_list_members(&rid).unwrap().len(), 1);
        rid
    };
    let rid_hex = hex::encode(rid);

    // --- nodes ---
    let server = serve("127.0.0.1:0", None).await.expect("serve bind");
    let alice_addr = server.local_addr.to_string();

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();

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
    let (cmd_tx_b, cmd_rx_b) = mpsc::channel::<NodeCommand>(16);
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
        commands: Some(cmd_rx_b),
    };
    let tb = MultiTransport::new(vec![Iface::Client(bob_client)]);
    let jb = tokio::spawn(async move { node_loop(tb, ctx_b).await });

    // --- (0) discovery ---
    wait_for(
        "discovery: Alice hears Bob's announce",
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

    // --- (1) invite with no secure session: visible refusal, no fallback ---
    cmd_tx_a
        .send(invite_cmd(INVITE_WITHOUT_SESSION, bob_dest, &rid_hex))
        .await
        .unwrap();
    wait_for(
        "refusal: Alice gets Failed for the session-less invite",
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Failed { .. },
            } if send_id == INVITE_WITHOUT_SESSION => Some(()),
            NodeEvent::SendReceipt { send_id, status } if send_id == INVITE_WITHOUT_SESSION => {
                panic!("session-less invite must be refused, got {status:?}")
            }
            _ => None,
        },
    )
    .await;

    // --- (2) the refusal itself started establishment ---
    wait_for(
        "kick: Alice's secure session to Bob comes up without another command",
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::SecureSessionEstablished { dest_hash, .. } if *dest_hash == bob_dest => {
                Some(())
            }
            _ => None,
        },
    )
    .await;

    // --- (3) precondition: a DM Alice → Bob arrives VERIFIED, so Bob holds
    //     Alice's full identity and the invite field is not SEC-5 stripped.
    //     It is also the barrier against reading stage (1) as "nothing on
    //     Bob's side": everything Bob received before the ping is checked
    //     below to contain no invite. ---
    cmd_tx_a
        .send(NodeCommand::SendLxmf {
            send_id: "push-invite-ping".to_string(),
            recipient_hash: bob_dest,
            title: Vec::new(),
            content: PING.to_vec(),
            ttl_secs: None,
            reply_to: None,
            reply_quote: None,
            image: None,
            files: Vec::new(),
            channel_id_hex: None,
            rel_from_hex: None,
        })
        .await
        .unwrap();
    let invites_before_ping = wait_for(
        "execution proof: Alice's DM reached Bob verified",
        &mut evb_rx,
        E2E_STAGE_TIMEOUT,
        {
            let mut invites = 0usize;
            move |ev| match ev {
                NodeEvent::RosterInviteReceived { .. } => {
                    invites += 1;
                    None
                }
                NodeEvent::LxmfReceived {
                    source_hash,
                    content,
                    verified,
                    ..
                } if *source_hash == alice_dest && content == PING && *verified => Some(invites),
                _ => None,
            }
        },
    )
    .await;
    assert_eq!(
        invites_before_ping, 0,
        "the refused invite must not have reached Bob by any path",
    );

    // --- (4) the retried invite travels over the session ---
    cmd_tx_a
        .send(invite_cmd(INVITE_OVER_SESSION, bob_dest, &rid_hex))
        .await
        .unwrap();
    wait_for(
        "Alice: the invite is on the secure Link",
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::SendReceipt {
                send_id,
                status: SendStatus::Sending,
            } if send_id == INVITE_OVER_SESSION => Some(()),
            NodeEvent::SendReceipt { send_id, status } if send_id == INVITE_OVER_SESSION => {
                panic!("invite over an established session must be sent, got {status:?}")
            }
            _ => None,
        },
    )
    .await;

    let (received_rid_hex, received_name, received_policy, invite_bytes) = wait_for(
        "Bob gets RosterInviteReceived",
        &mut evb_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::RosterInviteReceived {
                roster_id_hex,
                name,
                policy,
                invite_bytes,
            } => Some((
                roster_id_hex.clone(),
                name.clone(),
                *policy,
                invite_bytes.clone(),
            )),
            _ => None,
        },
    )
    .await;
    assert_eq!(received_rid_hex, rid_hex, "same roster_id as the owner's");
    assert_eq!(received_name, ROSTER_NAME);
    assert_eq!(received_policy, RosterPolicy::Group);

    // --- (5) Bob's UI accepts: the same steps as `NodeApi::roster_accept` for
    //     a QR invite — parse_invite, local roster_join, and the
    //     `SendRosterJoin` round-trip to the owner with the blob's signature.
    let invite = roster_invite::parse_invite(&invite_bytes).expect("self-verifying blob");
    {
        let s = Store::open(&db_b, None).unwrap();
        assert!(
            s.roster_get(&rid).unwrap().is_none(),
            "receiving the invite must not have created the roster before accept",
        );
        s.roster_join(
            invite.roster_id,
            &invite.owner_identity,
            &invite.name,
            invite.policy,
            invite.created_at_ms,
            ROSTER_CREATED_AT_MS + 1,
        )
        .unwrap();
    }
    cmd_tx_b
        .send(NodeCommand::SendRosterJoin {
            roster_id_hex: received_rid_hex.clone(),
            invite_sig: invite.invite_sig.to_vec(),
        })
        .await
        .unwrap();

    // --- (6) the owner registers Bob as a member ---
    let joined_roster = wait_for(
        "the owner registers Bob and reports it",
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::RosterMemberJoined {
                roster_id_hex,
                member_source_hash,
            } if *member_source_hash == bob_dest => Some(roster_id_hex.clone()),
            _ => None,
        },
    )
    .await;
    assert_eq!(joined_roster, rid_hex);

    let owner_store = Store::open(&db_a, None).unwrap();
    let members = owner_store.roster_list_members(&rid).unwrap();
    assert_eq!(members.len(), 2, "owner + Bob");
    assert!(
        members
            .iter()
            .any(|m| m.member_identity == bob_id && m.role == RosterRole::Member),
        "Bob is registered as a member with his full hybrid identity",
    );

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    // Bob holds the roster locally, and the invite left no empty bubble in
    // his 1-1 history with Alice: the only row from her is the ping.
    let bob_store = Store::open(&db_b, None).unwrap();
    assert!(bob_store.roster_get(&rid).unwrap().is_some());
    let from_alice: Vec<Vec<u8>> = bob_store
        .inbox_list(64)
        .unwrap()
        .into_iter()
        .filter(|row| row.from_hash == alice_dest)
        .map(|row| row.content)
        .collect();
    assert_eq!(
        from_alice,
        vec![PING.to_vec()],
        "the invite meta message must not appear in the 1-1 history",
    );
}
