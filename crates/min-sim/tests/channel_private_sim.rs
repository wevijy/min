// SPDX-License-Identifier: Apache-2.0
//! CHANNEL-S5 acceptance, registered before the
//! code. A hosts a private channel on the hub of a star; B, C, D are leaves.
//!
//! - a forwarded invite: B joins with its invite (the witness), C presenting
//!   B's invite is refused as not the invitee;
//! - removal: B and D join, post 1; A removes B, which rotates the key; post
//!   2. B still opens post 1 and not post 2, and asking for the keys again is
//!   refused; D asks again and opens both.
//!
//! The planned weekly rotation is a unit test of `channel::member`.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::channel::card::{
    channel_destination, generate_card_stamp, sign_card, verify_card, CardDraft, ChannelKind,
};
use min_node::channel::member::sign_invite;
use min_node::config::Config;
use min_node::events::PulledPost;
use min_node::{node_loop, Clock, NodeCommand, NodeContext, NodeEvent};
use min_sim::{LinkModel, LossModel, MtuPolicy, NodeId, Scenario, Topology, Workload};
use min_store::Store;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Virtual time any single step may take; the fetch TTL is 30 s.
const STEP: Duration = Duration::from_secs(30);

/// Card stamp work of every card here and of every reader's check:
/// real, but cheap enough for the sim.
const CARD_STAMP_COST: u32 = 4;

struct Node {
    cmd_tx: mpsc::Sender<NodeCommand>,
    ev_rx: mpsc::Receiver<NodeEvent>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
    /// `lxmf.delivery` address: what an invite names.
    lxmf: [u8; ADDRESS_LEN],
}

fn spawn_node(name: &str, iface: min_sim::SimInterface) -> Node {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let lxmf = my_lxmf_dest.hash;
    let mut config = Config::default();
    config.announce.self_interval_secs = 1;
    config.channels.card_stamp_cost = CARD_STAMP_COST;
    let cancel = CancellationToken::new();
    let (ev_tx, ev_rx) = mpsc::channel(256);
    let (cmd_tx, cmd_rx) = mpsc::channel(16);
    let ctx = NodeContext {
        clock: Clock::virtual_paused(min_sim::SIM_WALL_EPOCH_MS),
        identity_name: name.to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: None,
        store: Store::open_in_memory().unwrap(),
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move { node_loop(iface, ctx).await });
    Node {
        cmd_tx,
        ev_rx,
        cancel,
        join,
        lxmf,
    }
}

/// Node 0 (A, the host) is the hub; 1..=3 (B, C, D) are leaves.
fn spawn_star() -> (min_sim::SimNet, Vec<Node>) {
    let scenario = Scenario {
        seed: 160,
        nodes: 4,
        topology: Topology::Star { hub: NodeId(0) },
        default_link: LinkModel {
            latency_ms: 20,
            bandwidth_bps: 1_000_000,
            loss: LossModel::Uniform { p: 0.0 },
            dup_p: 0.0,
            reorder_p: 0.0,
            mtu: 8192,
            mtu_policy: MtuPolicy::Drop,
        },
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers: Vec::new(),
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 240_000,
        workload: Workload::None,
    };
    let (net, ifaces) = scenario.build().expect("valid Star scenario");
    let nodes = ifaces
        .into_iter()
        .zip(["alice", "bob", "carol", "dave"])
        .map(|(iface, name)| spawn_node(name, iface))
        .collect();
    (net, nodes)
}

async fn shutdown(nodes: Vec<Node>) {
    for node in nodes {
        node.cancel.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(5), node.join).await;
    }
}

/// First event `pick` maps to `Some`, skipping the rest.
async fn wait_for<R>(
    rx: &mut mpsc::Receiver<NodeEvent>,
    what: &str,
    mut pick: impl FnMut(NodeEvent) -> Option<R>,
) -> R {
    let found = tokio::time::timeout(STEP, async {
        loop {
            let event = rx.recv().await.expect("events closed");
            if let Some(found) = pick(event) {
                break found;
            }
        }
    })
    .await;
    found.unwrap_or_else(|_| panic!("no {what} within {STEP:?}"))
}

const NOW: u64 = min_sim::SIM_WALL_EPOCH_MS / 1000;

fn private_card(key: &PrivateIdentity) -> Vec<u8> {
    sign_card(
        key,
        &CardDraft {
            kind: ChannelKind::Private,
            issued_at: NOW,
            name: "Дом",
            description: "Соседи по подъезду",
            content_key: None,
            publishers_version: 1,
            publishers: &[],
            owner: None,
            stamp: generate_card_stamp(&channel_destination(&key.public()).hash, CARD_STAMP_COST),
        },
    )
    .unwrap()
}

async fn host(a: &mut Node, key: &Arc<PrivateIdentity>, card: &[u8]) -> [u8; ADDRESS_LEN] {
    let channel = channel_destination(&key.public()).hash;
    a.cmd_tx
        .send(NodeCommand::HostChannel {
            key: key.clone(),
            card: card.to_vec(),
        })
        .await
        .unwrap();
    wait_for(&mut a.ev_rx, "ChannelHosted", |e| match e {
        NodeEvent::ChannelHosted { destination_hash } if destination_hash == channel => Some(()),
        NodeEvent::ChannelHostRefused { reason } => panic!("host refused: {reason}"),
        _ => None,
    })
    .await;
    channel
}

fn invite(key: &PrivateIdentity, card: &[u8], to: &Node) -> Vec<u8> {
    sign_invite(key, &verify_card(card).unwrap(), &to.lxmf, NOW + 3600).unwrap()
}

/// `Ok(keys)` or `Err(reason)`.
async fn join(
    reader: &mut Node,
    channel: [u8; ADDRESS_LEN],
    card: &[u8],
    invite: Option<Vec<u8>>,
) -> Result<usize, String> {
    reader
        .cmd_tx
        .send(NodeCommand::JoinChannel {
            destination_hash: channel,
            card: card.to_vec(),
            invite,
        })
        .await
        .unwrap();
    wait_for(&mut reader.ev_rx, "join outcome", |e| match e {
        NodeEvent::ChannelJoined {
            destination_hash,
            keys,
        } if destination_hash == channel => Some(Ok(keys)),
        NodeEvent::ChannelJoinFailed {
            destination_hash,
            reason,
        } if destination_hash == channel => Some(Err(reason)),
        _ => None,
    })
    .await
}

async fn publish(
    a: &mut Node,
    channel: [u8; ADDRESS_LEN],
    key: &Arc<PrivateIdentity>,
    body: &[u8],
) {
    a.cmd_tx
        .send(NodeCommand::PublishChannelPost {
            destination_hash: channel,
            publisher: key.clone(),
            body: body.to_vec(),
        })
        .await
        .unwrap();
    wait_for(&mut a.ev_rx, "ChannelPostPublished", |e| match e {
        NodeEvent::ChannelPostPublished { .. } => Some(()),
        NodeEvent::ChannelPostRefused { reason, .. } => panic!("post refused: {reason}"),
        _ => None,
    })
    .await;
}

/// Bodies opened and the number rejected.
async fn pull(reader: &mut Node, channel: [u8; ADDRESS_LEN], card: &[u8]) -> (Vec<Vec<u8>>, usize) {
    reader
        .cmd_tx
        .send(NodeCommand::PullChannelPosts {
            destination_hash: channel,
            card: card.to_vec(),
            cursor: Vec::new(),
            from: None,
        })
        .await
        .unwrap();
    wait_for(&mut reader.ev_rx, "pull outcome", |e| match e {
        NodeEvent::ChannelPostsPulled {
            destination_hash,
            posts,
            rejected,
            ..
        } if destination_hash == channel => Some((
            posts.into_iter().map(|p: PulledPost| p.post.body).collect(),
            rejected.len(),
        )),
        NodeEvent::ChannelPullFailed { reason, .. } => panic!("pull failed: {reason}"),
        _ => None,
    })
    .await
}

/// Acceptance arm 1.
#[tokio::test(start_paused = true)]
async fn a_forwarded_invite_admits_nobody() {
    let (_net, mut nodes) = spawn_star();
    let key = Arc::new(PrivateIdentity::generate());
    let card = private_card(&key);
    let channel = host(&mut nodes[0], &key, &card).await;
    let for_bob = invite(&key, &card, &nodes[1]);

    let bob = join(&mut nodes[1], channel, &card, Some(for_bob.clone())).await;
    assert_eq!(bob, Ok(1), "witness: B redeems its own invite");

    let carol = join(&mut nodes[2], channel, &card, Some(for_bob)).await;
    let reason = carol.expect_err("C joined with B's invite");
    assert!(reason.contains("issued to someone else"), "{reason}");
    shutdown(nodes).await;
}

/// Acceptance arm 2.
#[tokio::test(start_paused = true)]
async fn a_removed_member_does_not_read_after_the_rotation() {
    let (_net, mut nodes) = spawn_star();
    let key = Arc::new(PrivateIdentity::generate());
    let card = private_card(&key);
    let channel = host(&mut nodes[0], &key, &card).await;
    for i in [1, 3] {
        let invite = invite(&key, &card, &nodes[i]);
        assert_eq!(
            join(&mut nodes[i], channel, &card, Some(invite)).await,
            Ok(1)
        );
    }
    publish(&mut nodes[0], channel, &key, b"post 1").await;

    let bob_lxmf = nodes[1].lxmf;
    nodes[0]
        .cmd_tx
        .send(NodeCommand::RemoveChannelMember {
            destination_hash: channel,
            member: bob_lxmf,
        })
        .await
        .unwrap();
    let members = wait_for(&mut nodes[0].ev_rx, "ChannelKeyRotated", |e| match e {
        NodeEvent::ChannelKeyRotated { members, .. } => Some(members),
        NodeEvent::ChannelMemberRemoveFailed { reason, .. } => panic!("remove failed: {reason}"),
        _ => None,
    })
    .await;
    assert_eq!(members, 1);
    publish(&mut nodes[0], channel, &key, b"post 2").await;

    let (bob_read, bob_rejected) = pull(&mut nodes[1], channel, &card).await;
    assert_eq!(bob_read, [b"post 1".to_vec()], "B read after the removal");
    assert_eq!(bob_rejected, 1);
    let again = join(&mut nodes[1], channel, &card, None).await;
    let reason = again.expect_err("a removed member got the keys again");
    assert!(reason.contains("not a member"), "{reason}");

    assert_eq!(join(&mut nodes[3], channel, &card, None).await, Ok(2));
    let (dave_read, dave_rejected) = pull(&mut nodes[3], channel, &card).await;
    assert_eq!(
        dave_read,
        [b"post 1".to_vec(), b"post 2".to_vec()],
        "witness: D reads both"
    );
    assert_eq!(dave_rejected, 0);
    shutdown(nodes).await;
}

/// TASK-246: a member reads past a rotation without asking for the keys
/// itself. B and D join, post 1; A removes D, which rotates the key; post 2.
/// B's pull meets a post it cannot open, asks the host for the keys again on
/// its own and reads both — one pull outcome, no join by hand.
#[tokio::test(start_paused = true)]
async fn a_member_reads_past_a_rotation_without_joining_again() {
    let (_net, mut nodes) = spawn_star();
    let key = Arc::new(PrivateIdentity::generate());
    let card = private_card(&key);
    let channel = host(&mut nodes[0], &key, &card).await;
    for i in [1, 3] {
        let invite = invite(&key, &card, &nodes[i]);
        assert_eq!(
            join(&mut nodes[i], channel, &card, Some(invite)).await,
            Ok(1)
        );
    }
    publish(&mut nodes[0], channel, &key, b"post 1").await;
    let dave_lxmf = nodes[3].lxmf;
    nodes[0]
        .cmd_tx
        .send(NodeCommand::RemoveChannelMember {
            destination_hash: channel,
            member: dave_lxmf,
        })
        .await
        .unwrap();
    wait_for(&mut nodes[0].ev_rx, "ChannelKeyRotated", |e| match e {
        NodeEvent::ChannelKeyRotated { .. } => Some(()),
        NodeEvent::ChannelMemberRemoveFailed { reason, .. } => panic!("remove failed: {reason}"),
        _ => None,
    })
    .await;
    publish(&mut nodes[0], channel, &key, b"post 2").await;

    let (bob_read, bob_rejected) = pull(&mut nodes[1], channel, &card).await;
    assert_eq!(
        bob_read,
        [b"post 1".to_vec(), b"post 2".to_vec()],
        "B reads the post sealed after the rotation"
    );
    assert_eq!(bob_rejected, 0);

    // A removed member's pull still ends in one outcome: the host refuses
    // the keys, and the post past the rotation stays rejected.
    let (dave_read, dave_rejected) = pull(&mut nodes[3], channel, &card).await;
    assert_eq!(dave_read, [b"post 1".to_vec()], "witness: D is out");
    assert_eq!(dave_rejected, 1);
    shutdown(nodes).await;
}
