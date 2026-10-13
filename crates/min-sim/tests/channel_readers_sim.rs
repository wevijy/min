// SPDX-License-Identifier: Apache-2.0
//! CHANNEL-S8 acceptance, registered before the
//! code. The owner (node 0) hosts a channel and archives a post on two
//! propagation nodes P1 (1) and P2 (2); readers are leaves of one or both
//! and pull from them, never from the owner.
//!
//! - 50 readers: 0..30 pull from P1, 20..50 from P2 (10 through both); the
//!   owner's count over both sketches is within ±10 % of 50;
//! - one reader pulls 10 times from each node: the count rises by exactly 1;
//! - counterfactual «without merging» (the count is the sum of the sketches'
//!   estimates): the first arm gives about 60, the second +2;
//! - TASK-192: a pull of a channel the archive does not hold is not counted,
//!   so anyone with a Link cannot grow the archive's sketch map at will.

use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::channel::card::{
    channel_destination, generate_card_stamp, sign_card, CardDraft, ChannelKind, CONTENT_KEY_LEN,
};
use min_node::config::Config;
use min_node::{node_loop, Clock, NodeCommand, NodeContext, NodeEvent};
use min_sim::{LinkModel, LossModel, MtuPolicy, NodeId, Scenario, Topology, Workload};
use min_store::Store;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Virtual time any single step may take; the fetch TTL is 30 s.
const STEP: Duration = Duration::from_secs(30);
/// Stamp price of the archive nodes: real work, cheap enough for a test.
const STAMP_COST: u32 = 8;
const OWNER: usize = 0;
const P1: usize = 1;
const P2: usize = 2;
/// Index of the first reader node.
const FIRST_READER: usize = 3;

/// Card stamp work of every card here and of every reader's check:
/// real, but cheap enough for the sim.
const CARD_STAMP_COST: u32 = 4;

struct Node {
    cmd_tx: mpsc::Sender<NodeCommand>,
    ev_rx: mpsc::Receiver<NodeEvent>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
    /// `lxmf.propagation` address; an archive only for P1 and P2.
    archive: [u8; ADDRESS_LEN],
}

fn spawn_node(name: String, iface: min_sim::SimInterface, archives: bool) -> Node {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let my_propagation_dest =
        Destination::single_input(&me.public(), "lxmf", &["propagation"]).unwrap();
    let archive = my_propagation_dest.hash;
    let mut config = Config::default();
    config.announce.self_interval_secs = 1;
    config.channels.card_stamp_cost = CARD_STAMP_COST;
    if archives {
        config.propagation.enabled = true;
        config.propagation.stamp_cost = STAMP_COST;
    }
    let cancel = CancellationToken::new();
    let (ev_tx, ev_rx) = mpsc::channel(256);
    let (cmd_tx, cmd_rx) = mpsc::channel(16);
    let ctx = NodeContext {
        clock: Clock::virtual_paused(min_sim::SIM_WALL_EPOCH_MS),
        identity_name: name,
        me,
        my_lxmf_dest,
        my_propagation_dest: archives.then_some(my_propagation_dest),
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
        archive,
    }
}

/// Which archives a reader is a leaf of.
#[derive(Clone, Copy)]
struct Via {
    p1: bool,
    p2: bool,
}

/// Owner, P1, P2, then one reader per `readers` entry.
fn spawn_scene(seed: u64, readers: &[Via]) -> (min_sim::SimNet, Vec<Node>) {
    let n = |i: usize| NodeId(i as u32);
    let mut edges = vec![(n(OWNER), n(P1)), (n(OWNER), n(P2))];
    for (i, via) in readers.iter().enumerate() {
        let reader = n(FIRST_READER + i);
        if via.p1 {
            edges.push((reader, n(P1)));
        }
        if via.p2 {
            edges.push((reader, n(P2)));
        }
    }
    let scenario = Scenario {
        seed,
        nodes: (FIRST_READER + readers.len()) as u32,
        topology: Topology::Graph { edges },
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
        duration_ms: 600_000,
        workload: Workload::None,
    };
    let (net, ifaces) = scenario.build().expect("valid Graph scenario");
    let nodes = ifaces
        .into_iter()
        .enumerate()
        .map(|(i, iface)| spawn_node(format!("node{i}"), iface, i == P1 || i == P2))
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

fn card(key: &PrivateIdentity) -> Vec<u8> {
    sign_card(
        key,
        &CardDraft {
            kind: ChannelKind::Public,
            issued_at: min_sim::SIM_WALL_EPOCH_MS / 1000,
            name: "Новости района",
            description: "",
            content_key: Some([7; CONTENT_KEY_LEN]),
            publishers_version: 1,
            publishers: &[],
            owner: None,
            stamp: generate_card_stamp(&channel_destination(&key.public()).hash, CARD_STAMP_COST),
        },
    )
    .unwrap()
}

/// Host the channel on the owner and archive one post on P1 and P2.
async fn host_and_archive(
    nodes: &mut [Node],
    key: &Arc<PrivateIdentity>,
    card: &[u8],
) -> [u8; ADDRESS_LEN] {
    // Announces settle: the owner and the readers learn both archives.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let channel = channel_destination(&key.public()).hash;
    let archives = [nodes[P1].archive, nodes[P2].archive];
    let owner = &mut nodes[OWNER];
    owner
        .cmd_tx
        .send(NodeCommand::HostChannel {
            key: key.clone(),
            card: card.to_vec(),
        })
        .await
        .unwrap();
    wait_for(&mut owner.ev_rx, "ChannelHosted", |e| match e {
        NodeEvent::ChannelHosted { .. } => Some(()),
        NodeEvent::ChannelHostRefused { reason } => panic!("host refused: {reason}"),
        _ => None,
    })
    .await;
    owner
        .cmd_tx
        .send(NodeCommand::PublishChannelPost {
            destination_hash: channel,
            publisher: key.clone(),
            body: b"hello".to_vec(),
        })
        .await
        .unwrap();
    let post = wait_for(&mut owner.ev_rx, "ChannelPostPublished", |e| match e {
        NodeEvent::ChannelPostPublished { post, .. } => Some(post),
        NodeEvent::ChannelPostRefused { reason, .. } => panic!("post refused: {reason}"),
        _ => None,
    })
    .await;
    for archive in archives {
        owner
            .cmd_tx
            .send(NodeCommand::ArchiveChannelPost {
                destination_hash: channel,
                node: archive,
                post: post.clone(),
            })
            .await
            .unwrap();
        wait_for(&mut owner.ev_rx, "archive verdict", |e| match e {
            NodeEvent::ChannelPostArchived { node, .. } if node == archive => Some(()),
            NodeEvent::ChannelArchiveFailed { reason, .. } => panic!("archive failed: {reason}"),
            _ => None,
        })
        .await;
    }
    channel
}

/// Every reader in `readers` pulls once from `archive`, all at once.
async fn pull_all(
    nodes: &mut [Node],
    readers: &[usize],
    channel: [u8; ADDRESS_LEN],
    card: &[u8],
    archive: [u8; ADDRESS_LEN],
) {
    for &i in readers {
        nodes[i]
            .cmd_tx
            .send(NodeCommand::PullChannelPosts {
                destination_hash: channel,
                card: card.to_vec(),
                cursor: Vec::new(),
                from: Some(archive),
            })
            .await
            .unwrap();
    }
    for &i in readers {
        wait_for(&mut nodes[i].ev_rx, "pull outcome", |e| match e {
            NodeEvent::ChannelPostsPulled { posts, .. } => {
                assert_eq!(posts.len(), 1, "reader {i}");
                Some(())
            }
            NodeEvent::ChannelPullFailed { reason, .. } => panic!("reader {i}: {reason}"),
            _ => None,
        })
        .await;
    }
}

/// The owner's count after fetching the sketches of P1 and P2.
async fn count(nodes: &mut [Node], channel: [u8; ADDRESS_LEN]) -> u64 {
    let archives = [nodes[P1].archive, nodes[P2].archive];
    let owner = &mut nodes[OWNER];
    let mut estimate = 0;
    for archive in archives {
        owner
            .cmd_tx
            .send(NodeCommand::CountChannelReaders {
                destination_hash: channel,
                from: Some(archive),
            })
            .await
            .unwrap();
        estimate = wait_for(&mut owner.ev_rx, "readers count", |e| match e {
            NodeEvent::ChannelReadersCounted { estimate, .. } => Some(estimate),
            NodeEvent::ChannelReadersFailed { reason, .. } => panic!("count failed: {reason}"),
            _ => None,
        })
        .await;
    }
    estimate
}

/// Acceptance arm 1.
#[tokio::test(start_paused = true)]
async fn readers_through_two_archives_are_counted_once() {
    let readers: Vec<Via> = (0..50)
        .map(|r| Via {
            p1: r < 30,
            p2: r >= 20,
        })
        .collect();
    let (_net, mut nodes) = spawn_scene(163, &readers);
    let key = Arc::new(PrivateIdentity::generate());
    let card = card(&key);
    let channel = host_and_archive(&mut nodes, &key, &card).await;
    let via_p1: Vec<usize> = (0..30).map(|r| FIRST_READER + r).collect();
    let via_p2: Vec<usize> = (20..50).map(|r| FIRST_READER + r).collect();
    let (p1, p2) = (nodes[P1].archive, nodes[P2].archive);
    pull_all(&mut nodes, &via_p1, channel, &card, p1).await;
    pull_all(&mut nodes, &via_p2, channel, &card, p2).await;
    let estimate = count(&mut nodes, channel).await;
    assert!(
        (45..=55).contains(&estimate),
        "50 readers counted as {estimate}"
    );
    shutdown(nodes).await;
}

/// Acceptance arm 2.
#[tokio::test(start_paused = true)]
async fn repeated_pulls_of_one_reader_count_once() {
    let (_net, mut nodes) = spawn_scene(1631, &[Via { p1: true, p2: true }]);
    let key = Arc::new(PrivateIdentity::generate());
    let card = card(&key);
    let channel = host_and_archive(&mut nodes, &key, &card).await;
    let before = count(&mut nodes, channel).await;
    let (p1, p2) = (nodes[P1].archive, nodes[P2].archive);
    for _ in 0..10 {
        pull_all(&mut nodes, &[FIRST_READER], channel, &card, p1).await;
        pull_all(&mut nodes, &[FIRST_READER], channel, &card, p2).await;
    }
    let after = count(&mut nodes, channel).await;
    assert_eq!(after - before, 1, "{before} → {after}");
    shutdown(nodes).await;
}

/// TASK-192: the archive counts readers only of the channels it holds. The
/// owner hosts a second channel that was never archived; a reader pulls it
/// from P1 anyway, and P1's sketch of it stays empty.
#[tokio::test(start_paused = true)]
async fn a_pull_of_a_channel_the_archive_lacks_is_not_counted() {
    let (_net, mut nodes) = spawn_scene(
        1921,
        &[Via {
            p1: true,
            p2: false,
        }],
    );
    let archived_key = Arc::new(PrivateIdentity::generate());
    let archived_card = card(&archived_key);
    host_and_archive(&mut nodes, &archived_key, &archived_card).await;

    let key = Arc::new(PrivateIdentity::generate());
    let card = card(&key);
    let channel = channel_destination(&key.public()).hash;
    let owner = &mut nodes[OWNER];
    owner
        .cmd_tx
        .send(NodeCommand::HostChannel {
            key: key.clone(),
            card: card.clone(),
        })
        .await
        .unwrap();
    wait_for(&mut owner.ev_rx, "ChannelHosted", |e| match e {
        NodeEvent::ChannelHosted { .. } => Some(()),
        NodeEvent::ChannelHostRefused { reason } => panic!("host refused: {reason}"),
        _ => None,
    })
    .await;

    let p1 = nodes[P1].archive;
    let reader = &mut nodes[FIRST_READER];
    reader
        .cmd_tx
        .send(NodeCommand::PullChannelPosts {
            destination_hash: channel,
            card: card.clone(),
            cursor: Vec::new(),
            from: Some(p1),
        })
        .await
        .unwrap();
    // Execution proof: P1 answered the posts request (with nothing).
    let pulled = wait_for(&mut reader.ev_rx, "pull outcome", |e| match e {
        NodeEvent::ChannelPostsPulled { posts, .. } => Some(posts.len()),
        NodeEvent::ChannelPullFailed { reason, .. } => panic!("pull failed: {reason}"),
        _ => None,
    })
    .await;
    assert_eq!(pulled, 0, "the archive holds no post of this channel");

    let owner = &mut nodes[OWNER];
    owner
        .cmd_tx
        .send(NodeCommand::CountChannelReaders {
            destination_hash: channel,
            from: Some(p1),
        })
        .await
        .unwrap();
    let estimate = wait_for(&mut owner.ev_rx, "readers count", |e| match e {
        NodeEvent::ChannelReadersCounted { estimate, .. } => Some(estimate),
        NodeEvent::ChannelReadersFailed { reason, .. } => panic!("count failed: {reason}"),
        _ => None,
    })
    .await;
    assert_eq!(estimate, 0, "a pull of an unarchived channel was counted");
    shutdown(nodes).await;
}
