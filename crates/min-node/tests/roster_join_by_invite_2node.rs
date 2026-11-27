// SPDX-License-Identifier: Apache-2.0
//! `ONBOARD-3`: a node that joined by link receives the posts sent AFTER
//! its joining.
//!
//! The defect this scene closes: `roster_accept` wrote the roster only into
//! the joiner's database, while the owner builds the post fan-out from `roster_list_members` of
//! ITS OWN database (`build_roster_post_commands`, `crates/min-ffi/src/lib.rs`).
//! A joiner by link never appeared in this list ⇒ no copy of the post was built for them
//! at all. The discriminator is precisely the post AFTER joining, and this is a
//! measurement, not reasoning: with application of the join-request disabled (stage 3)
//! the same scene gave `fanned=0` and failed by timing out waiting for the post at stage 5
//! (60 s), not at the intermediate check. With it enabled — 0.57 s and green.
//!
//! The first draft of the scene substituted the receiving dispatcher itself
//! (`emit_lxmf_or_apply_receipt`, `node.rs`): its rules belong to another arm of the wave,
//! and stage 3 called `apply_incoming_roster_join` directly. The branch in the dispatcher
//! was added at acceptance, and now the transition runs in full: the join-request
//! with a BROKEN signature and the honest one go down ONE path — `NodeCommand::SendRosterJoin`
//! at the joiner → wire → parse, check, SEC-5 and the dispatcher at the owner —
//! and they differ only by `roster_list_members` of its database and the event
//! `RosterMemberJoined`.
//! transport, fan-out addressing and receipt of the post — run for real.

use std::time::Duration;

use min_identity::{Destination, PrivateIdentity};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, NodeCommand, NodeContext, NodeEvent};
use min_store::roster::{RosterPolicy, RosterRole};
use min_store::{roster_invite, Store};
use min_transport::{connect_persistent, serve, Iface, MultiTransport};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

mod common;
use common::{tmp_db, E2E_STAGE_TIMEOUT};

/// `roster_id` is content-addressed (`derive_roster_id(owner_identity,
/// created_at_ms)`), so a fixed creation moment gives both nodes
/// the same id without transmitting it over the wire.
const ROSTER_CREATED_AT_MS: i64 = 1_700_000_000_000;
const ROSTER_NAME: &str = "открытый канал";
const POST_AFTER_JOIN: &[u8] = "пост после вступления".as_bytes();

/// The scene's identities come from fixed seeds, not `generate()`: the owner's private key
/// is needed TWICE — by the node (moved by value into `NodeContext`) and by
/// signature checking in the stage-3 bridge, where the dispatcher would pass its own `me`.
fn owner_identity() -> PrivateIdentity {
    PrivateIdentity::from_seeds([0xA1; 32], [0xA2; 32])
}
fn joiner_identity() -> PrivateIdentity {
    PrivateIdentity::from_seeds([0xB1; 32], [0xB2; 32])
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

/// `label` is mandatory: the scene has three waits with one timeout, and without a label
/// a failure at discovery cannot be told apart from a failure due to a missing post — i.e.
/// the arm would not be a discriminator.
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
                None => panic!("[{label}] the event channel closed"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("[{label}] timeout"))
}

/// A plain DM from node to node — an ordering fence and an execution proof.
async fn send_dm(
    cmd_tx: &mpsc::Sender<NodeCommand>,
    send_id: &str,
    recipient_hash: [u8; min_identity::ADDRESS_LEN],
    content: &[u8],
) {
    cmd_tx
        .send(NodeCommand::SendLxmf {
            send_id: send_id.to_string(),
            recipient_hash,
            title: Vec::new(),
            content: content.to_vec(),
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
}

#[tokio::test]
async fn member_joined_by_invite_receives_a_post_sent_after_joining() {
    let alice = owner_identity();
    let bob = joiner_identity();
    let alice_id = alice.public_hybrid_bytes();
    let bob_id = bob.public_hybrid_bytes();

    let alice_lxmf = Destination::single_input(&alice.public(), "lxmf", &["delivery"]).unwrap();
    let bob_lxmf = Destination::single_input(&bob.public(), "lxmf", &["delivery"]).unwrap();
    let alice_dest = alice_lxmf.hash;
    let bob_dest = bob_lxmf.hash;

    let db_a = tmp_db("owner");
    let db_b = tmp_db("joiner");

    // --- scene: the owner has the roster, the joiner has its copy (exactly what
    //     `roster_accept` writes; the join-request is the second half, below) ---
    let (rid, invite_sig) = {
        let s = Store::open(&db_a, None).unwrap();
        let rid = s
            .roster_create(
                &alice_id,
                ROSTER_NAME,
                RosterPolicy::Group,
                ROSTER_CREATED_AT_MS,
            )
            .unwrap();
        let invite = roster_invite::sign_invite(
            &alice,
            ROSTER_NAME,
            RosterPolicy::Group,
            ROSTER_CREATED_AT_MS,
        )
        .unwrap();
        let sig = roster_invite::parse_invite(&invite).unwrap().invite_sig;
        assert_eq!(
            s.roster_list_members(&rid).unwrap().len(),
            1,
            "before the join the owner's roster holds only the owner",
        );
        (rid, sig)
    };
    let rid_hex = hex::encode(rid);
    {
        let s = Store::open(&db_b, None).unwrap();
        s.roster_join(
            rid,
            &alice_id,
            ROSTER_NAME,
            RosterPolicy::Group,
            ROSTER_CREATED_AT_MS,
            ROSTER_CREATED_AT_MS,
        )
        .unwrap();
    }

    // Control — a signature broken in one bit; everything else in the request is the same.
    let mut forged_sig = invite_sig;
    forged_sig[0] ^= 0x01;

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

    // --- (1) discovery ---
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

    // --- (2) execution proof and the stage-3 precondition at once: a plain DM
    //     from Bob arrives and is VERIFIED. `verified == true` requires Bob's full
    //     identity at Alice's (`handlers.rs`: `is_pq_bound`); without it the
    //     join-request would be held until binding (`needs_bundle`), and the order of
    //     stages below would stop being the order.
    send_dm(&cmd_tx_b, "onboard3-ping", alice_dest, b"ping").await;
    wait_for(
        "reference: Bob's DM arrived and verified",
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::LxmfReceived {
                source_hash,
                content,
                verified,
                ..
            } if *source_hash == bob_dest && content == b"ping" && *verified => Some(()),
            _ => None,
        },
    )
    .await;

    // --- (3) the control FIRST and by the same path as the honest request: Bob's node
    //     builds and sends a join-request with a broken signature (`SendRosterJoin` →
    //     `build_roster_join` → `send_opportunistic`). The fence is a second DM over
    //     the same connection: it arrives AFTER the forgery, so the forgery has already
    //     passed Alice's dispatcher, and "one member" is the answer of the signature check,
    //     not "has not arrived yet".
    let owner_store = Store::open(&db_a, None).unwrap();
    cmd_tx_b
        .send(NodeCommand::SendRosterJoin {
            roster_id_hex: rid_hex.clone(),
            invite_sig: forged_sig.to_vec(),
        })
        .await
        .unwrap();
    send_dm(&cmd_tx_b, "onboard3-fence", alice_dest, b"fence").await;
    wait_for(
        "fence: the DM after the forgery arrived",
        &mut eva_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::LxmfReceived {
                source_hash,
                content,
                ..
            } if *source_hash == bob_dest && content == b"fence" => Some(()),
            _ => None,
        },
    )
    .await;
    assert_eq!(
        owner_store.roster_list_members(&rid).unwrap().len(),
        1,
        "a broken signature passed the dispatcher and did not create a member: the roster holds only the owner",
    );

    // Honest request — the same path; the execution proof is the owner's event.
    cmd_tx_b
        .send(NodeCommand::SendRosterJoin {
            roster_id_hex: rid_hex.clone(),
            invite_sig: invite_sig.to_vec(),
        })
        .await
        .unwrap();
    let joined_roster = wait_for(
        "the owner added the joiner and reported it",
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
    assert_eq!(
        joined_roster, rid_hex,
        "the event is marked with that same roster"
    );
    let members = owner_store.roster_list_members(&rid).unwrap();
    assert_eq!(members.len(), 2, "the owner + the joiner");
    assert!(
        members.iter().any(|m| m.member_identity == bob_id),
        "exactly Bob was created, with a full hybrid identity",
    );

    // --- (4) the owner posts. The member list — from its own database, as
    //     `build_roster_post_commands` does: a copy is built for everyone except itself.
    let mut fanned = 0usize;
    for (idx, member) in members.iter().enumerate() {
        if member.member_identity == alice_id {
            continue;
        }
        assert_eq!(member.role, RosterRole::Member);
        let member_pub =
            min_identity::PublicIdentity::from_hybrid_bytes(&member.member_identity).unwrap();
        let dest = Destination::single_input(&member_pub, "lxmf", &["delivery"]).unwrap();
        cmd_tx_a
            .send(NodeCommand::SendLxmf {
                send_id: format!("onboard3-post-{idx}"),
                recipient_hash: dest.hash,
                title: Vec::new(),
                content: POST_AFTER_JOIN.to_vec(),
                ttl_secs: None,
                reply_to: None,
                reply_quote: None,
                image: None,
                files: Vec::new(),
                channel_id_hex: Some(rid_hex.clone()),
                rel_from_hex: None,
            })
            .await
            .unwrap();
        fanned += 1;
    }
    assert_eq!(
        fanned, 1,
        "the fan-out built exactly one copy — for the joiner"
    );

    // --- (5) REQUIRED: the joiner by link receives the post ---
    let got = wait_for(
        "the post after joining reaches the joiner",
        &mut evb_rx,
        E2E_STAGE_TIMEOUT,
        |ev| match ev {
            NodeEvent::ChannelPostReceived {
                roster_id_hex,
                source_hash,
                content,
                ..
            } => Some((roster_id_hex.clone(), *source_hash, content.clone())),
            _ => None,
        },
    )
    .await;
    assert_eq!(got.0, rid_hex, "the post is marked with that same roster");
    assert_eq!(got.1, alice_dest, "the post's author is the channel owner");
    assert_eq!(got.2, POST_AFTER_JOIN, "exactly what was sent arrived");

    cancel_a.cancel();
    cancel_b.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), ja).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), jb).await;

    // --- (6) the join-request did not create an empty correspondence row at the owner.
    //     A count, not "empty": the stage-2 DM must be in place, otherwise zero
    //     would mean "nothing arrived", not "the meta did not land in the inbox".
    let inbox = owner_store.inbox_list(16).unwrap();
    assert_eq!(
        inbox.len(),
        2,
        "the owner's inbox holds exactly two DMs: neither the forgery nor the honest join-request landed there",
    );
    let mut contents: Vec<Vec<u8>> = inbox.iter().map(|m| m.content.clone()).collect();
    contents.sort();
    assert_eq!(contents, vec![b"fence".to_vec(), b"ping".to_vec()]);

    // The joiner's own copy stays alive on its side — joining breaks nothing for it
    // (we edited only the owner's side).
    let joiner_store = Store::open(&db_b, None).unwrap();
    assert!(joiner_store.roster_get(&rid).unwrap().is_some());
    assert_eq!(joiner_store.roster_posts_count(&rid).unwrap(), 1);
}
