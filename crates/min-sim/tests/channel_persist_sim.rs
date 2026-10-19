// SPDX-License-Identifier: Apache-2.0
//! Acceptance for channels that survive a restart, registered before the code.
//! A hosts a private channel and B joins it; A publishes post 1. Both nodes
//! stop and start again on the same databases, and nobody sends
//! `HostChannel` or `JoinChannel` again. A publishes post 2, and B pulls and
//! opens both: A kept the key, the card, the seq, the members and the post;
//! B kept the content keys.
//!
//! Counterfactual (run by hand, recorded in the task file): without the
//! restore at node start, post 2 is refused as of a channel not hosted.
//!
//! S8 reader sketches: A hosts a public channel, B pulls and A
//! counts 1. A restarts on the same database, C pulls and A counts 2.
//! Counterfactual: without restoring the sketches, A counts 1.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::channel::card::{
    channel_destination, generate_card_stamp, sign_card, verify_card, CardDraft, ChannelKind,
    CONTENT_KEY_LEN,
};
use min_node::channel::member::sign_invite;
use min_node::config::Config;
use min_node::events::PulledPost;
use min_node::{node_loop, Clock, NodeCommand, NodeContext, NodeEvent};
use min_sim::{LinkModel, LossModel, MtuPolicy, Scenario, Topology, Workload};
use min_store::Store;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Virtual time any single step may take; the fetch TTL is 30 s.
const STEP: Duration = Duration::from_secs(30);
/// Card stamp work of the card and of the reader's check: real, but cheap.
const CARD_STAMP_COST: u32 = 4;
const NOW: u64 = min_sim::SIM_WALL_EPOCH_MS / 1000;

struct Node {
    cmd_tx: mpsc::Sender<NodeCommand>,
    ev_rx: mpsc::Receiver<NodeEvent>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
}

fn spawn_node(name: &str, iface: min_sim::SimInterface, me: &PrivateIdentity, db: &Path) -> Node {
    let me = PrivateIdentity::from_private_bytes(&me.private_bytes());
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
        store: Store::open(db, None).unwrap(),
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

/// A (0) — B (1), each on its identity and database.
fn spawn_pair(ids: &[PrivateIdentity; 2], dbs: &[PathBuf; 2]) -> (min_sim::SimNet, Vec<Node>) {
    let scenario = Scenario {
        seed: 164,
        nodes: 2,
        topology: Topology::Line,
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
    let (net, ifaces) = scenario.build().expect("valid Line scenario");
    let nodes = ifaces
        .into_iter()
        .zip(["alice", "bob"])
        .zip(ids.iter().zip(dbs))
        .map(|((iface, name), (me, db))| spawn_node(name, iface, me, db))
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

fn public_card(key: &PrivateIdentity) -> Vec<u8> {
    sign_card(
        key,
        &CardDraft {
            kind: ChannelKind::Public,
            issued_at: NOW,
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

async fn host(a: &mut Node, key: &Arc<PrivateIdentity>, card: &[u8]) {
    a.cmd_tx
        .send(NodeCommand::HostChannel {
            key: key.clone(),
            card: card.to_vec(),
        })
        .await
        .unwrap();
    wait_for(&mut a.ev_rx, "ChannelHosted", |e| match e {
        NodeEvent::ChannelHosted { .. } => Some(()),
        NodeEvent::ChannelHostRefused { reason } => panic!("host refused: {reason}"),
        _ => None,
    })
    .await;
}

/// The host's own count of `channel`'s readers this week.
async fn count(a: &mut Node, channel: [u8; ADDRESS_LEN]) -> u64 {
    a.cmd_tx
        .send(NodeCommand::CountChannelReaders {
            destination_hash: channel,
            from: None,
        })
        .await
        .unwrap();
    wait_for(&mut a.ev_rx, "readers count", |e| match e {
        NodeEvent::ChannelReadersCounted { estimate, .. } => Some(estimate),
        NodeEvent::ChannelReadersFailed { reason, .. } => panic!("count failed: {reason}"),
        _ => None,
    })
    .await
}

/// The seq of the published post, or why it was refused.
async fn publish(
    a: &mut Node,
    channel: [u8; ADDRESS_LEN],
    key: &Arc<PrivateIdentity>,
    body: &[u8],
) -> Result<u64, String> {
    a.cmd_tx
        .send(NodeCommand::PublishChannelPost {
            destination_hash: channel,
            publisher: key.clone(),
            body: body.to_vec(),
        })
        .await
        .unwrap();
    wait_for(&mut a.ev_rx, "publish outcome", |e| match e {
        NodeEvent::ChannelPostPublished { seq, .. } => Some(Ok(seq)),
        NodeEvent::ChannelPostRefused { reason, .. } => Some(Err(reason)),
        _ => None,
    })
    .await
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

#[tokio::test(start_paused = true)]
async fn a_channel_and_its_member_survive_a_restart() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let dbs =
        ["a", "b"].map(|n| dir.join(format!("channel-persist-{n}-{}.db", std::process::id())));
    for db in &dbs {
        let _ = std::fs::remove_file(db);
    }
    let ids = [PrivateIdentity::generate(), PrivateIdentity::generate()];
    let bob_lxmf = Destination::single_input(&ids[1].public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let key = Arc::new(PrivateIdentity::generate());
    let card = private_card(&key);
    let channel = channel_destination(&key.public()).hash;

    let (net, mut nodes) = spawn_pair(&ids, &dbs);
    nodes[0]
        .cmd_tx
        .send(NodeCommand::HostChannel {
            key: key.clone(),
            card: card.clone(),
        })
        .await
        .unwrap();
    wait_for(&mut nodes[0].ev_rx, "ChannelHosted", |e| match e {
        NodeEvent::ChannelHosted { destination_hash } if destination_hash == channel => Some(()),
        NodeEvent::ChannelHostRefused { reason } => panic!("host refused: {reason}"),
        _ => None,
    })
    .await;
    let invite = sign_invite(&key, &verify_card(&card).unwrap(), &bob_lxmf, NOW + 3600).unwrap();
    nodes[1]
        .cmd_tx
        .send(NodeCommand::JoinChannel {
            destination_hash: channel,
            card: card.clone(),
            invite: Some(invite),
        })
        .await
        .unwrap();
    wait_for(&mut nodes[1].ev_rx, "join outcome", |e| match e {
        NodeEvent::ChannelJoined { keys, .. } => Some(keys),
        NodeEvent::ChannelJoinFailed { reason, .. } => panic!("join failed: {reason}"),
        _ => None,
    })
    .await;
    let first = publish(&mut nodes[0], channel, &key, b"post 1")
        .await
        .unwrap();
    shutdown(nodes).await;
    drop(net);

    let (_net, mut nodes) = spawn_pair(&ids, &dbs);
    // The announce tick carries the restored channel to B.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let second = publish(&mut nodes[0], channel, &key, b"post 2").await;
    assert!(
        second.as_ref().is_ok_and(|&seq| seq > first),
        "the restarted host kept the channel and its seq: {second:?} after {first}"
    );
    let (read, rejected) = pull(&mut nodes[1], channel, &card).await;
    assert_eq!(read, [b"post 1".to_vec(), b"post 2".to_vec()]);
    assert_eq!(rejected, 0);
    shutdown(nodes).await;
    for db in &dbs {
        let _ = std::fs::remove_file(db);
    }
}

#[tokio::test(start_paused = true)]
async fn the_reader_count_survives_a_restart() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let dbs = ["a", "b", "c"].map(|n| {
        dir.join(format!(
            "channel-readers-persist-{n}-{}.db",
            std::process::id()
        ))
    });
    for db in &dbs {
        let _ = std::fs::remove_file(db);
    }
    let [a, b, c] = [(); 3].map(|_| PrivateIdentity::generate());
    let key = Arc::new(PrivateIdentity::generate());
    let card = public_card(&key);
    let channel = channel_destination(&key.public()).hash;
    let clone = |id: &PrivateIdentity| PrivateIdentity::from_private_bytes(&id.private_bytes());

    let (net, mut nodes) = spawn_pair(&[clone(&a), b], &[dbs[0].clone(), dbs[1].clone()]);
    host(&mut nodes[0], &key, &card).await;
    publish(&mut nodes[0], channel, &key, b"post 1")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (read, _) = pull(&mut nodes[1], channel, &card).await;
    assert_eq!(read, [b"post 1".to_vec()]);
    assert_eq!(count(&mut nodes[0], channel).await, 1, "B counted");
    shutdown(nodes).await;
    drop(net);

    // A on the same database; the second reader is C on its own.
    let (_net, mut nodes) = spawn_pair(&[a, c], &[dbs[0].clone(), dbs[2].clone()]);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (read, _) = pull(&mut nodes[1], channel, &card).await;
    assert_eq!(read, [b"post 1".to_vec()]);
    assert_eq!(
        count(&mut nodes[0], channel).await,
        2,
        "B's pull before the restart still counts"
    );
    shutdown(nodes).await;
    for db in &dbs {
        let _ = std::fs::remove_file(db);
    }
}
