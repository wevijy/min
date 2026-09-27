// SPDX-License-Identifier: Apache-2.0
//! CHANNEL-S1 (TASK-156) acceptance: B hears the announce of a channel A hosts
//! and fetches its card over a Link to `min.channel`. The counterfactual arm
//! asks for a card A does not serve; the hash check must refuse what arrives.
//!
//! CHANNEL-S4 (TASK-159): B records what it found in its store — the heard
//! pointer without a card, then the fetched card with its owner's LXMF
//! address; a card without an owner leaves the address empty.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::channel_card::{
    card_hash, channel_destination, generate_card_stamp, sign_card, CardDraft, ChannelKind,
    CONTENT_KEY_LEN,
};
use min_node::config::Config;
use min_node::{node_loop, Clock, NodeCommand, NodeContext, NodeEvent};
use min_sim::{LinkModel, LossModel, MtuPolicy, Scenario, Topology, Workload};
use min_store::Store;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Virtual time any single step may take; the card fetch TTL is 30 s.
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

fn spawn_node(name: &str, iface: min_sim::SimInterface, store: Store) -> Node {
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
        store,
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

/// A store in a file B's test reads back after the node stopped.
fn file_store(tag: &str) -> (Store, PathBuf) {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("channel-card-{tag}-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    (Store::open(&path, None).unwrap(), path)
}

fn spawn_pair() -> (min_sim::SimNet, Node, Node) {
    spawn_pair_with(Store::open_in_memory().unwrap())
}

fn spawn_pair_with(store_b: Store) -> (min_sim::SimNet, Node, Node) {
    let scenario = Scenario {
        seed: 156,
        nodes: 2,
        topology: Topology::Direct,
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
        duration_ms: 120_000,
        workload: Workload::None,
    };
    let (net, mut ifaces) = scenario.build().expect("valid Direct scenario");
    let iface_b = ifaces.pop().unwrap();
    let iface_a = ifaces.pop().unwrap();
    (
        net,
        spawn_node("alice", iface_a, Store::open_in_memory().unwrap()),
        spawn_node("bob", iface_b, store_b),
    )
}

async fn shutdown(nodes: [Node; 2]) {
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

/// A hosts a channel; B hears its pointer. Returns the channel address and
/// the card A serves.
async fn host_and_hear(a: &mut Node, b: &mut Node) -> ([u8; ADDRESS_LEN], Vec<u8>) {
    host_and_hear_owned(a, b, None).await
}

async fn host_and_hear_owned(
    a: &mut Node,
    b: &mut Node,
    owner: Option<&PrivateIdentity>,
) -> ([u8; ADDRESS_LEN], Vec<u8>) {
    let key = PrivateIdentity::generate();
    let card = sign_card(
        &key,
        &CardDraft {
            kind: ChannelKind::Public,
            issued_at: 1_790_000_000,
            name: "Новости района",
            description: "Объявления и встречи",
            content_key: Some([7; CONTENT_KEY_LEN]),
            publishers_version: 1,
            publishers: &[],
            owner,
            stamp: generate_card_stamp(&channel_destination(&key.public()).hash, CARD_STAMP_COST),
        },
    )
    .unwrap();
    let channel = channel_destination(&key.public()).hash;
    a.cmd_tx
        .send(NodeCommand::HostChannel {
            key: Arc::new(key),
            card: card.clone(),
        })
        .await
        .unwrap();
    wait_for(&mut a.ev_rx, "ChannelHosted", |e| match e {
        NodeEvent::ChannelHosted { destination_hash } if destination_hash == channel => Some(()),
        NodeEvent::ChannelHostRefused { reason } => panic!("host refused: {reason}"),
        _ => None,
    })
    .await;
    let (heard_hash, heard_name) = wait_for(&mut b.ev_rx, "ChannelAnnounced", |e| match e {
        NodeEvent::ChannelAnnounced {
            destination_hash,
            card_hash,
            name,
            ..
        } if destination_hash == channel => Some((card_hash, name)),
        _ => None,
    })
    .await;
    assert_eq!(heard_hash, card_hash(&card), "the pointer names A's card");
    assert_eq!(heard_name, "Новости района");
    (channel, card)
}

enum Outcome {
    Fetched(Vec<u8>),
    Failed(String),
}

async fn fetch(b: &mut Node, channel: [u8; ADDRESS_LEN], hash: [u8; 32]) -> Outcome {
    b.cmd_tx
        .send(NodeCommand::FetchChannelCard {
            destination_hash: channel,
            card_hash: hash,
        })
        .await
        .unwrap();
    wait_for(&mut b.ev_rx, "card fetch outcome", |e| match e {
        NodeEvent::ChannelCardFetched {
            destination_hash,
            card,
        } if destination_hash == channel => Some(Outcome::Fetched(card)),
        NodeEvent::ChannelCardFailed {
            destination_hash,
            reason,
        } if destination_hash == channel => Some(Outcome::Failed(reason)),
        _ => None,
    })
    .await
}

#[tokio::test(start_paused = true)]
async fn b_hears_the_channel_and_fetches_its_card() {
    let (_net, mut a, mut b) = spawn_pair();
    let (channel, card) = host_and_hear(&mut a, &mut b).await;
    match fetch(&mut b, channel, card_hash(&card)).await {
        Outcome::Fetched(bytes) => assert_eq!(bytes, card, "B holds A's card byte for byte"),
        Outcome::Failed(reason) => panic!("fetch failed: {reason}"),
    }
    shutdown([a, b]).await;
}

/// Counterfactual of the hash check: B asks for a card A never announced (a
/// stale pointer). A serves the card it has, and B must refuse it.
#[tokio::test(start_paused = true)]
async fn a_card_the_pointer_did_not_name_is_refused() {
    let (_net, mut a, mut b) = spawn_pair();
    let (channel, card) = host_and_hear(&mut a, &mut b).await;
    let mut stale = card_hash(&card);
    stale[0] ^= 0x01;
    match fetch(&mut b, channel, stale).await {
        Outcome::Fetched(_) => panic!("a card under another hash was accepted"),
        Outcome::Failed(reason) => assert!(
            reason.contains("hash differs"),
            "refused by the hash check, not a timeout: {reason}"
        ),
    }
    shutdown([a, b]).await;
}

/// What B's store holds about `channel` after the node stopped: whether the
/// card is there, and the owner address.
type Found = (bool, Option<[u8; ADDRESS_LEN]>);

fn found_in(path: &PathBuf, channel: [u8; ADDRESS_LEN]) -> Vec<Found> {
    let store = Store::open(path, None).unwrap();
    store
        .channel_discovered_list()
        .unwrap()
        .into_iter()
        .filter(|row| row.channel == channel)
        .map(|row| (row.card.is_some(), row.owner_lxmf))
        .collect()
}

/// S4 arm: B stores the heard pointer, then the card with the owner's
/// `lxmf.delivery` address; `owner: None` is the counterfactual.
async fn found_after_fetch(tag: &str, owner: Option<&PrivateIdentity>) -> (Vec<Found>, Vec<Found>) {
    let (store_b, path) = file_store(tag);
    let (_net, mut a, mut b) = spawn_pair_with(store_b);
    let (channel, card) = host_and_hear_owned(&mut a, &mut b, owner).await;
    // A second store handle sees what the node committed.
    let heard = found_in(&path, channel);
    match fetch(&mut b, channel, card_hash(&card)).await {
        Outcome::Fetched(_) => {}
        Outcome::Failed(reason) => panic!("fetch failed: {reason}"),
    }
    shutdown([a, b]).await;
    let fetched = found_in(&path, channel);
    let _ = std::fs::remove_file(&path);
    (heard, fetched)
}

#[tokio::test(start_paused = true)]
async fn b_records_the_heard_channel_and_then_its_card_with_the_owner() {
    let owner = PrivateIdentity::generate();
    let owner_lxmf = Destination::single_input(&owner.public(), "lxmf", &["delivery"])
        .unwrap()
        .hash;
    let (heard, fetched) = found_after_fetch("owned", Some(&owner)).await;
    assert_eq!(
        heard,
        [(false, None)],
        "the pointer is recorded, no card yet"
    );
    assert_eq!(fetched, [(true, Some(owner_lxmf))]);
}

/// Counterfactual: a channel on its own key binds no owner.
#[tokio::test(start_paused = true)]
async fn a_card_without_an_owner_records_no_owner_address() {
    let (heard, fetched) = found_after_fetch("ownerless", None).await;
    assert_eq!(heard, [(false, None)]);
    assert_eq!(fetched, [(true, None)]);
}
