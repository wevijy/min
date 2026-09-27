// SPDX-License-Identifier: Apache-2.0
//! CHANNEL-S7 (TASK-162) acceptance, registered in the task file before the
//! run. A line A—P—B: A hosts two channels, one whose card carries a stamp
//! worth the reader's cost and one whose stamp is short of it; P archives a
//! post of each.
//!
//! - announce: B hears only the stamped channel;
//! - catalog: of P's two cards B takes one and counts one as rejected;
//! - B's found list holds the stamped channel alone.
//!
//! The counterfactual arm sets B's cost to 0, which checks nothing: both
//! channels pass every arm.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::channel_card::{
    card_stamp_valid, channel_destination, generate_card_stamp, sign_card, CardDraft, ChannelKind,
    CARD_STAMP_LEN, CONTENT_KEY_LEN,
};
use min_node::config::{Config, TransportMode};
use min_node::{node_loop, Clock, NodeCommand, NodeContext, NodeEvent};
use min_sim::{LinkModel, LossModel, MtuPolicy, Scenario, Topology, Workload};
use min_store::Store;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Virtual time any single step may take; the fetch TTL is 30 s.
const STEP: Duration = Duration::from_secs(30);
/// Virtual time B listens to announces: many announce intervals.
const LISTEN: Duration = Duration::from_secs(15);
/// Stamp price of the archive node's uploads.
const UPLOAD_STAMP_COST: u32 = 8;
/// Card stamp work the reader asks for: real, but cheap for the sim.
const CARD_STAMP_COST: u32 = 4;

type Address = [u8; ADDRESS_LEN];

struct Node {
    cmd_tx: mpsc::Sender<NodeCommand>,
    ev_rx: mpsc::Receiver<NodeEvent>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<anyhow::Result<()>>,
}

/// `archive`: the node is a relaying propagation node. Returns the node and its
/// archive address.
fn spawn_node(
    name: &str,
    iface: min_sim::SimInterface,
    archive: bool,
    card_stamp_cost: u32,
    store: Store,
) -> (Node, Address) {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let my_propagation_dest =
        Destination::single_input(&me.public(), "lxmf", &["propagation"]).unwrap();
    let archive_address = my_propagation_dest.hash;
    let mut config = Config::default();
    config.announce.self_interval_secs = 1;
    config.channels.card_stamp_cost = card_stamp_cost;
    if archive {
        config.propagation.enabled = true;
        config.propagation.stamp_cost = UPLOAD_STAMP_COST;
        // Relays A's channel announces to B.
        config.transport.mode = TransportMode::On;
    }
    let cancel = CancellationToken::new();
    let (ev_tx, ev_rx) = mpsc::channel(256);
    let (cmd_tx, cmd_rx) = mpsc::channel(16);
    let ctx = NodeContext {
        clock: Clock::virtual_paused(min_sim::SIM_WALL_EPOCH_MS),
        identity_name: name.to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: archive.then_some(my_propagation_dest),
        store,
        seconds: 0,
        config,
        events_tx: Some(min_node::EventSink::test(ev_tx)),
        shutdown: Some(cancel.clone()),
        commands: Some(cmd_rx),
    };
    let join = tokio::spawn(async move { node_loop(iface, ctx).await });
    let node = Node {
        cmd_tx,
        ev_rx,
        cancel,
        join,
    };
    (node, archive_address)
}

/// A (0) — P (1, the archive) — B (2, asking `reader_cost`).
fn spawn_line(reader_cost: u32, store_b: Store) -> (min_sim::SimNet, Vec<Node>, Address) {
    let scenario = Scenario {
        seed: 162,
        nodes: 3,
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
    let mut ifaces = ifaces.into_iter();
    let memory = || Store::open_in_memory().unwrap();
    let (a, _) = spawn_node("alice", ifaces.next().unwrap(), false, 0, memory());
    let (p, archive) = spawn_node("pn", ifaces.next().unwrap(), true, 0, memory());
    let (b, _) = spawn_node("bob", ifaces.next().unwrap(), false, reader_cost, store_b);
    (net, vec![a, p, b], archive)
}

/// A stamp of `channel` short of [`CARD_STAMP_COST`].
fn short_stamp(channel: &Address) -> [u8; CARD_STAMP_LEN] {
    (0..=u8::MAX)
        .map(|n| [n; CARD_STAMP_LEN])
        .find(|stamp| !card_stamp_valid(channel, stamp, CARD_STAMP_COST))
        .expect("a stamp short of the cost")
}

fn card(key: &PrivateIdentity, paid: bool) -> Vec<u8> {
    let channel = channel_destination(&key.public()).hash;
    let stamp = if paid {
        generate_card_stamp(&channel, CARD_STAMP_COST)
    } else {
        short_stamp(&channel)
    };
    sign_card(
        key,
        &CardDraft {
            kind: ChannelKind::Public,
            issued_at: 1_790_000_000,
            name: if paid {
                "Оплачен"
            } else {
                "Без работы"
            },
            description: "",
            content_key: Some([7; CONTENT_KEY_LEN]),
            publishers_version: 1,
            publishers: &[],
            owner: None,
            stamp,
        },
    )
    .unwrap()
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

/// Host the channel of `key` on A and archive one post of it on P.
async fn host_and_archive(
    a: &mut Node,
    key: PrivateIdentity,
    paid: bool,
    archive: Address,
) -> Address {
    let key = Arc::new(key);
    let channel = channel_destination(&key.public()).hash;
    a.cmd_tx
        .send(NodeCommand::HostChannel {
            key: key.clone(),
            card: card(&key, paid),
        })
        .await
        .unwrap();
    wait_for(&mut a.ev_rx, "ChannelHosted", |e| match e {
        NodeEvent::ChannelHosted { destination_hash } if destination_hash == channel => Some(()),
        NodeEvent::ChannelHostRefused { reason } => panic!("host refused: {reason}"),
        _ => None,
    })
    .await;
    a.cmd_tx
        .send(NodeCommand::PublishChannelPost {
            destination_hash: channel,
            publisher: key,
            body: b"post".to_vec(),
        })
        .await
        .unwrap();
    let post = wait_for(&mut a.ev_rx, "ChannelPostPublished", |e| match e {
        NodeEvent::ChannelPostPublished { post, .. } => Some(post),
        NodeEvent::ChannelPostRefused { reason, .. } => panic!("post refused: {reason}"),
        _ => None,
    })
    .await;
    a.cmd_tx
        .send(NodeCommand::ArchiveChannelPost {
            destination_hash: channel,
            node: archive,
            post,
        })
        .await
        .unwrap();
    wait_for(&mut a.ev_rx, "archive verdict", |e| match e {
        NodeEvent::ChannelPostArchived { node, .. } if node == archive => Some(()),
        NodeEvent::ChannelArchiveFailed { reason, .. } => panic!("archive failed: {reason}"),
        _ => None,
    })
    .await;
    channel
}

/// Channels whose announce B heard during [`LISTEN`].
async fn heard(b: &mut Node) -> BTreeSet<Address> {
    let mut heard = BTreeSet::new();
    let _ = tokio::time::timeout(LISTEN, async {
        while let Some(event) = b.ev_rx.recv().await {
            if let NodeEvent::ChannelAnnounced {
                destination_hash, ..
            } = event
            {
                heard.insert(destination_hash);
            }
        }
    })
    .await;
    heard
}

struct Outcome {
    paid: Address,
    unpaid: Address,
    heard: BTreeSet<Address>,
    catalog: BTreeSet<Address>,
    rejected: usize,
    found: BTreeSet<Address>,
}

async fn scene(reader_cost: u32) -> Outcome {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "channel-antispam-{reader_cost}-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let (_net, mut nodes, archive) = spawn_line(reader_cost, Store::open(&path, None).unwrap());
    // Let the announces of the line settle: A learns P's archive address.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let paid = host_and_archive(&mut nodes[0], PrivateIdentity::generate(), true, archive).await;
    let unpaid = host_and_archive(&mut nodes[0], PrivateIdentity::generate(), false, archive).await;

    let b = &mut nodes[2];
    let heard = heard(b).await;
    b.cmd_tx
        .send(NodeCommand::FetchChannelCatalog { node: archive })
        .await
        .unwrap();
    let (catalog, rejected) = wait_for(&mut b.ev_rx, "catalog outcome", |e| match e {
        NodeEvent::ChannelCatalogFetched {
            node,
            channels,
            rejected,
        } if node == archive => Some((channels.into_iter().collect(), rejected)),
        NodeEvent::ChannelCatalogFailed { reason, .. } => panic!("catalog failed: {reason}"),
        _ => None,
    })
    .await;
    shutdown(nodes).await;
    let found = Store::open(&path, None)
        .unwrap()
        .channel_discovered_list()
        .unwrap()
        .into_iter()
        .map(|row| row.channel)
        .collect();
    let _ = std::fs::remove_file(&path);
    Outcome {
        paid,
        unpaid,
        heard,
        catalog,
        rejected,
        found,
    }
}

/// Arms «announce» and «catalog»: only the paid channel gets through.
#[tokio::test(start_paused = true)]
async fn a_reader_finds_only_the_channel_that_paid_its_stamp() {
    let out = scene(CARD_STAMP_COST).await;
    let paid = BTreeSet::from([out.paid]);
    assert_eq!(out.heard, paid, "heard");
    assert_eq!(out.catalog, paid, "catalog");
    assert_eq!(out.rejected, 1, "catalog rejected");
    assert_eq!(out.found, paid, "found list");
}

/// Counterfactual: a reader asking no work takes both channels everywhere.
#[tokio::test(start_paused = true)]
async fn a_reader_asking_no_work_finds_both() {
    let out = scene(0).await;
    let both = BTreeSet::from([out.paid, out.unpaid]);
    assert_eq!(out.heard, both, "heard");
    assert_eq!(out.catalog, both, "catalog");
    assert_eq!(out.rejected, 0, "catalog rejected");
    assert_eq!(out.found, both, "found list");
}
