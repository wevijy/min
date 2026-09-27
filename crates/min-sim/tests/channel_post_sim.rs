// SPDX-License-Identifier: Apache-2.0
//! CHANNEL-S2 (TASK-157) acceptance, registered in the task file before the
//! run. A hosts a channel on the hub of a star; B, C, D are leaves.
//!
//! - one envelope: B, C and D pull the same post and hold identical bytes;
//! - no copies: without a pull, nothing about a post reaches a reader;
//! - not on the list: a post by a publisher the reader's card does not list
//!   is rejected, and accepted by a reader whose card lists it;
//! - cursor: a second pull brings only what the first did not.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, PublicIdentity, ADDRESS_LEN};
use min_node::channel_card::{
    channel_destination, generate_card_stamp, sign_card, CardDraft, ChannelKind, CONTENT_KEY_LEN,
};
use min_node::channel_post::Cursor;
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
}

fn spawn_node(name: &str, iface: min_sim::SimInterface) -> Node {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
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
    }
}

/// Node 0 (A, the host) is the hub; 1..=3 (B, C, D) are leaves.
fn spawn_star() -> (min_sim::SimNet, Vec<Node>) {
    let scenario = Scenario {
        seed: 157,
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

fn card(key: &PrivateIdentity, version: u32, publishers: &[PublicIdentity]) -> Vec<u8> {
    sign_card(
        key,
        &CardDraft {
            kind: ChannelKind::Public,
            issued_at: 1_790_000_000 + u64::from(version),
            name: "Новости района",
            description: "Объявления и встречи",
            content_key: Some([7; CONTENT_KEY_LEN]),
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

async fn publish(
    a: &mut Node,
    channel: [u8; ADDRESS_LEN],
    publisher: &Arc<PrivateIdentity>,
    body: &[u8],
) -> Vec<u8> {
    a.cmd_tx
        .send(NodeCommand::PublishChannelPost {
            destination_hash: channel,
            publisher: publisher.clone(),
            body: body.to_vec(),
        })
        .await
        .unwrap();
    wait_for(&mut a.ev_rx, "ChannelPostPublished", |e| match e {
        NodeEvent::ChannelPostPublished { post, .. } => Some(post),
        NodeEvent::ChannelPostRefused { reason, .. } => panic!("post refused: {reason}"),
        _ => None,
    })
    .await
}

struct Pulled {
    posts: Vec<PulledPost>,
    rejected: Vec<String>,
    more: bool,
}

async fn pull(
    reader: &mut Node,
    channel: [u8; ADDRESS_LEN],
    card: &[u8],
    cursor: Cursor,
) -> Pulled {
    reader
        .cmd_tx
        .send(NodeCommand::PullChannelPosts {
            destination_hash: channel,
            card: card.to_vec(),
            cursor,
            from: None,
        })
        .await
        .unwrap();
    wait_for(&mut reader.ev_rx, "pull outcome", |e| match e {
        NodeEvent::ChannelPostsPulled {
            destination_hash,
            posts,
            rejected,
            more,
        } if destination_hash == channel => Some(Pulled {
            posts,
            rejected,
            more,
        }),
        NodeEvent::ChannelPullFailed { reason, .. } => panic!("pull failed: {reason}"),
        _ => None,
    })
    .await
}

fn is_post_event(event: &NodeEvent) -> bool {
    matches!(
        event,
        NodeEvent::ChannelPostPublished { .. }
            | NodeEvent::ChannelPostsPulled { .. }
            | NodeEvent::ChannelPullFailed { .. }
    )
}

/// One envelope for all readers, and none without a pull.
#[tokio::test(start_paused = true)]
async fn readers_pull_one_envelope_and_nothing_is_pushed() {
    let (_net, mut nodes) = spawn_star();
    let key = Arc::new(PrivateIdentity::generate());
    let card = card(&key, 1, &[]);
    let channel = host(&mut nodes[0], &key, &card).await;
    let published = publish(&mut nodes[0], channel, &key, "первый пост".as_bytes()).await;

    // No pull for STEP of virtual time: count what each reader hears.
    let mut heard = 0usize;
    let mut post_events = 0usize;
    let deadline = tokio::time::Instant::now() + STEP;
    for reader in &mut nodes[1..] {
        while let Ok(Some(event)) = tokio::time::timeout_at(deadline, reader.ev_rx.recv()).await {
            heard += 1;
            post_events += usize::from(is_post_event(&event));
        }
    }
    assert_eq!(post_events, 0, "a post reached a reader without a pull");
    assert!(
        heard > 0,
        "proof of execution: readers heard {heard} events"
    );

    for reader in &mut nodes[1..] {
        let pulled = pull(reader, channel, &card, Vec::new()).await;
        assert!(pulled.rejected.is_empty(), "{:?}", pulled.rejected);
        assert!(!pulled.more);
        assert_eq!(pulled.posts.len(), 1);
        assert_eq!(pulled.posts[0].envelope, published, "one envelope for all");
        assert_eq!(pulled.posts[0].post.body, "первый пост".as_bytes());
        assert_eq!(pulled.posts[0].post.publisher, key.hash());
    }
    shutdown(nodes).await;
}

/// The reader's own card decides who may publish; the host is not trusted.
#[tokio::test(start_paused = true)]
async fn a_post_by_a_publisher_the_card_does_not_list_is_rejected() {
    let (_net, mut nodes) = spawn_star();
    let key = Arc::new(PrivateIdentity::generate());
    let admin = Arc::new(PrivateIdentity::generate());
    let card_v1 = card(&key, 1, &[]);
    let card_v2 = card(&key, 2, &[admin.public()]);
    let channel = host(&mut nodes[0], &key, &card_v2).await;
    publish(&mut nodes[0], channel, &admin, b"from the admin").await;

    let old = pull(&mut nodes[1], channel, &card_v1, Vec::new()).await;
    assert_eq!(
        old.posts.len(),
        0,
        "B with card v1 accepted the admin's post"
    );
    assert_eq!(old.rejected.len(), 1, "{:?}", old.rejected);

    let new = pull(&mut nodes[2], channel, &card_v2, Vec::new()).await;
    assert_eq!(new.posts.len(), 1, "{:?}", new.rejected);
    assert_eq!(new.posts[0].post.publisher, admin.hash());
    shutdown(nodes).await;
}

#[tokio::test(start_paused = true)]
async fn a_second_pull_brings_only_the_new_post() {
    let (_net, mut nodes) = spawn_star();
    let key = Arc::new(PrivateIdentity::generate());
    let card = card(&key, 1, &[]);
    let channel = host(&mut nodes[0], &key, &card).await;
    publish(&mut nodes[0], channel, &key, b"one").await;

    let first = pull(&mut nodes[1], channel, &card, Vec::new()).await;
    assert_eq!(first.posts.len(), 1);
    let seen = &first.posts[0].post;
    let cursor = vec![(seen.publisher, seen.seq)];

    publish(&mut nodes[0], channel, &key, b"two").await;
    let second = pull(&mut nodes[1], channel, &card, cursor).await;
    let bodies: Vec<&[u8]> = second
        .posts
        .iter()
        .map(|p| p.post.body.as_slice())
        .collect();
    assert_eq!(bodies, [b"two".as_slice()]);
    assert_eq!(second.posts[0].post.seq, 2);
    shutdown(nodes).await;
}
