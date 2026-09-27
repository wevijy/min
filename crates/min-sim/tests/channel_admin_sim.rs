// SPDX-License-Identifier: Apache-2.0
//! CHANNEL-S6 (TASK-161) acceptance, registered in the task file before the
//! code. A hosts a channel on the hub of a star; B, C, D are leaves.
//!
//! - a removed admin: card v2 lists the admin, who publishes; A moves to v3
//!   without it and publishes itself. A reader with v3 opens A's post and
//!   rejects the admin's; a reader with v2 (the arm without the version
//!   change) opens both;
//! - in a private channel the admin joined as a member; the move to a card
//!   without it removes the member and rotates the key, and the admin's
//!   next join is refused.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::channel_card::{
    channel_destination, generate_card_stamp, sign_card, verify_card, CardDraft, ChannelKind,
    CONTENT_KEY_LEN,
};
use min_node::channel_member::sign_invite;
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
    join: tokio::task::JoinHandle<anyhow::Result<()>>,
    /// `lxmf.delivery` address: what an invite names.
    lxmf: [u8; ADDRESS_LEN],
    /// The node's own identity, listed as a publisher when it is an admin.
    public: PublicIdentity,
}

fn spawn_node(name: &str, iface: min_sim::SimInterface) -> Node {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let lxmf = my_lxmf_dest.hash;
    let public = me.public();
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
        public,
    }
}

/// Node 0 (A, the host) is the hub; 1..=3 (B, C, D) are leaves.
fn spawn_star() -> (min_sim::SimNet, Vec<Node>) {
    let scenario = Scenario {
        seed: 161,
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

fn card(
    key: &PrivateIdentity,
    kind: ChannelKind,
    version: u32,
    publishers: &[PublicIdentity],
) -> Vec<u8> {
    sign_card(
        key,
        &CardDraft {
            kind,
            issued_at: NOW + u64::from(version),
            name: "Новости района",
            description: "",
            content_key: (kind == ChannelKind::Public).then_some([7; CONTENT_KEY_LEN]),
            publishers_version: version,
            publishers,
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

/// Acceptance arm 2.
#[tokio::test(start_paused = true)]
async fn a_removed_admins_post_is_rejected_under_the_new_version() {
    let (_net, mut nodes) = spawn_star();
    let key = Arc::new(PrivateIdentity::generate());
    let admin = Arc::new(PrivateIdentity::generate());
    let v2 = card(&key, ChannelKind::Public, 2, &[admin.public()]);
    let v3 = card(&key, ChannelKind::Public, 3, &[]);
    let channel = host(&mut nodes[0], &key, &v2).await;
    publish(&mut nodes[0], channel, &admin, b"from the admin").await;
    host(&mut nodes[0], &key, &v3).await;
    publish(&mut nodes[0], channel, &key, b"from the owner").await;

    let (read, rejected) = pull(&mut nodes[1], channel, &v3).await;
    assert_eq!(
        read,
        [b"from the owner".to_vec()],
        "v3 accepted the removed admin"
    );
    assert_eq!(rejected, 1);

    let (read, rejected) = pull(&mut nodes[2], channel, &v2).await;
    assert_eq!(
        read,
        [b"from the admin".to_vec(), b"from the owner".to_vec()],
        "witness: without the version change both are accepted"
    );
    assert_eq!(rejected, 0);
    shutdown(nodes).await;
}

/// Acceptance arm 3.
#[tokio::test(start_paused = true)]
async fn removing_an_admin_of_a_private_channel_rotates_the_key() {
    let (_net, mut nodes) = spawn_star();
    let key = Arc::new(PrivateIdentity::generate());
    // The admin is B's own identity, so it joins as a member too.
    let admin_public = nodes[1].public.clone();
    let v2 = card(&key, ChannelKind::Private, 2, &[admin_public]);
    let v3 = card(&key, ChannelKind::Private, 3, &[]);
    let channel = host(&mut nodes[0], &key, &v2).await;
    let invite = invite(&key, &v2, &nodes[1]);
    assert_eq!(join(&mut nodes[1], channel, &v2, Some(invite)).await, Ok(1));

    host(&mut nodes[0], &key, &v3).await;
    let members = wait_for(&mut nodes[0].ev_rx, "ChannelKeyRotated", |e| match e {
        NodeEvent::ChannelKeyRotated { members, .. } => Some(members),
        _ => None,
    })
    .await;
    assert_eq!(members, 0);
    let again = join(&mut nodes[1], channel, &v3, None).await;
    let reason = again.expect_err("a removed admin got the keys again");
    assert!(reason.contains("not a member"), "{reason}");
    shutdown(nodes).await;
}
