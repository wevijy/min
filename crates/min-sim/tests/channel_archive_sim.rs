// SPDX-License-Identifier: Apache-2.0
//! CHANNEL-S3 acceptance, registered before the
//! run. A line A—P—B: A hosts a channel, P is a propagation node that
//! archives it, B has no edge to A.
//!
//! - without the owner: A uploads two posts to P and stops; B pulls both from
//!   P, twice — serving deletes nothing;
//! - quota: at a quota of two posts' bytes a third upload pushes out the
//!   first; the counterfactual arm without a quota keeps all three.
//!
//! CHANNEL-S4: B asks P for its catalog and finds A's channel
//! with a verified card, recorded in B's store; the counterfactual arm, with
//! nothing archived, finds none and records nothing.
//!
//! The third arm (an unpaid upload is refused) is a unit test of the node
//! side, `channel::archive::tests`: a command cannot produce a zero stamp.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::channel::card::{
    channel_destination, generate_card_stamp, sign_card, verify_card, CardDraft, ChannelKind,
    CONTENT_KEY_LEN,
};
use min_node::channel::post::{seal_post, Cursor};
use min_node::config::Config;
use min_node::events::PulledPost;
use min_node::{node_loop, Clock, NodeCommand, NodeContext, NodeEvent};
use min_sim::{LinkModel, LossModel, MtuPolicy, Scenario, Topology, Workload};
use min_store::Store;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Virtual time any single step may take; the fetch TTL is 30 s.
const STEP: Duration = Duration::from_secs(30);
/// Stamp price of the archive node: real work, cheap enough for a test.
const STAMP_COST: u32 = 8;
/// Every post body has this length, so every post has one size.
const BODY_LEN: usize = 40;

/// Card stamp work of every card here and of every reader's check:
/// real, but cheap enough for the sim.
const CARD_STAMP_COST: u32 = 4;

struct Node {
    cmd_tx: mpsc::Sender<NodeCommand>,
    ev_rx: mpsc::Receiver<NodeEvent>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
}

/// `archive_quota`: `Some` makes the node a propagation node with that
/// channel quota (`0` = none). Returns the node and its archive address.
fn spawn_node(
    name: &str,
    iface: min_sim::SimInterface,
    archive_quota: Option<i64>,
    stamp_cost: u32,
    store: Store,
) -> (Node, [u8; ADDRESS_LEN]) {
    let me = PrivateIdentity::generate();
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let my_propagation_dest =
        Destination::single_input(&me.public(), "lxmf", &["propagation"]).unwrap();
    let archive_address = my_propagation_dest.hash;
    let mut config = Config::default();
    config.announce.self_interval_secs = 1;
    config.channels.card_stamp_cost = CARD_STAMP_COST;
    if let Some(quota) = archive_quota {
        config.propagation.enabled = true;
        config.propagation.stamp_cost = stamp_cost;
        config.propagation.archive_bytes_per_channel = quota;
    }
    let cancel = CancellationToken::new();
    let (ev_tx, ev_rx) = mpsc::channel(256);
    let (cmd_tx, cmd_rx) = mpsc::channel(16);
    let ctx = NodeContext {
        clock: Clock::virtual_paused(min_sim::SIM_WALL_EPOCH_MS),
        identity_name: name.to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: archive_quota.map(|_| my_propagation_dest),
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

/// A (0) — P (1, the archive) — B (2). Returns the nodes and P's address.
fn spawn_line(quota: i64) -> (min_sim::SimNet, Vec<Node>, [u8; ADDRESS_LEN]) {
    spawn_line_with(quota, Store::open_in_memory().unwrap())
}

fn spawn_line_with(quota: i64, store_b: Store) -> (min_sim::SimNet, Vec<Node>, [u8; ADDRESS_LEN]) {
    spawn_line_costing(quota, STAMP_COST, store_b)
}

/// The line with P asking `stamp_cost` for an upload.
fn spawn_line_costing(
    quota: i64,
    stamp_cost: u32,
    store_b: Store,
) -> (min_sim::SimNet, Vec<Node>, [u8; ADDRESS_LEN]) {
    let scenario = Scenario {
        seed: 158,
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
    let (a, _) = spawn_node("alice", ifaces.next().unwrap(), None, stamp_cost, memory());
    let (p, archive) = spawn_node(
        "pn",
        ifaces.next().unwrap(),
        Some(quota),
        stamp_cost,
        memory(),
    );
    let (b, _) = spawn_node("bob", ifaces.next().unwrap(), None, stamp_cost, store_b);
    (net, vec![a, p, b], archive)
}

fn card(key: &PrivateIdentity) -> Vec<u8> {
    sign_card(
        key,
        &CardDraft {
            kind: ChannelKind::Public,
            issued_at: 1_790_000_000,
            name: "Новости района",
            description: "Объявления и встречи",
            content_key: Some([7; CONTENT_KEY_LEN]),
            publishers_version: 1,
            publishers: &[],
            owner: None,
            stamp: generate_card_stamp(&channel_destination(&key.public()).hash, CARD_STAMP_COST),
        },
    )
    .unwrap()
}

fn body(n: u8) -> Vec<u8> {
    vec![b'0' + n; BODY_LEN]
}

/// Bytes of one post of `card`: every post of the scene has this size.
fn post_len(key: &PrivateIdentity, card: &[u8]) -> i64 {
    let post = seal_post(&verify_card(card).unwrap(), key, 1, 0, &body(0)).unwrap();
    post.len() as i64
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
    from: Option<[u8; ADDRESS_LEN]>,
) -> Pulled {
    reader
        .cmd_tx
        .send(NodeCommand::PullChannelPosts {
            destination_hash: channel,
            card: card.to_vec(),
            cursor,
            from,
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

/// Publish on A and upload the post to the archive.
async fn publish_and_archive(
    a: &mut Node,
    channel: [u8; ADDRESS_LEN],
    key: &Arc<PrivateIdentity>,
    archive: [u8; ADDRESS_LEN],
    body: &[u8],
) {
    let post = publish(a, channel, key, body).await;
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
}

/// Let the announces of the line settle: A and B learn P's archive address.
async fn settle() {
    tokio::time::sleep(Duration::from_secs(5)).await;
}

fn bodies(pulled: &Pulled) -> Vec<Vec<u8>> {
    pulled.posts.iter().map(|p| p.post.body.clone()).collect()
}

/// Acceptance arm «without the owner»: B pulls from P after A has stopped,
/// and a second pull with the same empty cursor brings the same posts.
#[tokio::test(start_paused = true)]
async fn a_reader_pulls_the_archive_after_the_host_stopped() {
    let (_net, mut nodes, archive) = spawn_line(0);
    settle().await;
    let key = Arc::new(PrivateIdentity::generate());
    let card = card(&key);
    let channel = host(&mut nodes[0], &key, &card).await;
    for n in 1..=2 {
        publish_and_archive(&mut nodes[0], channel, &key, archive, &body(n)).await;
    }
    let a = nodes.remove(0);
    shutdown(vec![a]).await;

    let b = &mut nodes[1];
    for attempt in 1..=2 {
        let pulled = pull(b, channel, &card, Vec::new(), Some(archive)).await;
        assert!(pulled.rejected.is_empty(), "{:?}", pulled.rejected);
        assert!(!pulled.more);
        assert_eq!(
            bodies(&pulled),
            [body(1), body(2)],
            "pull {attempt} from the archive"
        );
    }
    shutdown(nodes).await;
}

async fn archive_three_posts(quota_posts: i64) -> Vec<Vec<u8>> {
    let key = Arc::new(PrivateIdentity::generate());
    let card = card(&key);
    let (_net, mut nodes, archive) = spawn_line(quota_posts * post_len(&key, &card));
    settle().await;
    let channel = host(&mut nodes[0], &key, &card).await;
    for n in 1..=3 {
        publish_and_archive(&mut nodes[0], channel, &key, archive, &body(n)).await;
    }
    let pulled = pull(&mut nodes[2], channel, &card, Vec::new(), Some(archive)).await;
    assert!(pulled.rejected.is_empty(), "{:?}", pulled.rejected);
    shutdown(nodes).await;
    bodies(&pulled)
}

/// Acceptance arm «quota»: at two posts' bytes the third pushes out the first.
#[tokio::test(start_paused = true)]
async fn the_quota_pushes_out_the_oldest_post() {
    assert_eq!(archive_three_posts(2).await, [body(2), body(3)]);
}

/// Counterfactual of the quota arm: without a quota all three stay.
#[tokio::test(start_paused = true)]
async fn without_a_quota_all_posts_stay() {
    assert_eq!(archive_three_posts(0).await, [body(1), body(2), body(3)]);
}

/// Channels in the catalog B fetched from P, and B's stored rows that hold a
/// card, after `archived` posts of A's channel went to P.
async fn catalog_after(
    archived: u8,
) -> (
    Vec<[u8; ADDRESS_LEN]>,
    Vec<[u8; ADDRESS_LEN]>,
    [u8; ADDRESS_LEN],
) {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "channel-catalog-{archived}-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let (_net, mut nodes, archive) = spawn_line_with(0, Store::open(&path, None).unwrap());
    settle().await;
    let key = Arc::new(PrivateIdentity::generate());
    let card = card(&key);
    let channel = host(&mut nodes[0], &key, &card).await;
    for n in 1..=archived {
        publish_and_archive(&mut nodes[0], channel, &key, archive, &body(n)).await;
    }
    let b = &mut nodes[2];
    b.cmd_tx
        .send(NodeCommand::FetchChannelCatalog { node: archive })
        .await
        .unwrap();
    let catalog = wait_for(&mut b.ev_rx, "catalog outcome", |e| match e {
        NodeEvent::ChannelCatalogFetched {
            node,
            channels,
            rejected,
        } if node == archive => {
            assert_eq!(rejected, 0);
            Some(channels)
        }
        NodeEvent::ChannelCatalogFailed { reason, .. } => panic!("catalog failed: {reason}"),
        _ => None,
    })
    .await;
    shutdown(nodes).await;
    let with_card = Store::open(&path, None)
        .unwrap()
        .channel_discovered_list()
        .unwrap()
        .into_iter()
        .filter(|row| row.card.is_some())
        .map(|row| row.channel)
        .collect();
    let _ = std::fs::remove_file(&path);
    (catalog, with_card, channel)
}

/// S4 arm «catalog»: B finds A's channel on P and stores its verified card.
#[tokio::test(start_paused = true)]
async fn a_reader_finds_the_channel_in_the_catalog() {
    let (catalog, with_card, channel) = catalog_after(1).await;
    assert_eq!(catalog, [channel]);
    assert_eq!(with_card, [channel]);
}

/// Counterfactual: with nothing archived the catalog is empty, and B holds
/// no card of the channel.
#[tokio::test(start_paused = true)]
async fn an_empty_archive_lists_no_channel() {
    let (catalog, with_card, _) = catalog_after(0).await;
    assert!(catalog.is_empty(), "{catalog:?}");
    assert!(with_card.is_empty(), "{with_card:?}");
}

/// TASK-279 (`STAMP-AWAIT-STALLS-NODE-LOOP`) arm. The archive stamp is real
/// work at [`STALL_STAMP_COST`]: seconds of a core. While it is worked A
/// gets a second command, a publish that needs no network; its answer is
/// timed on the wall clock against the archive verdict, which cannot come
/// before the stamp is done. A loop that awaits the stamp answers the probe
/// only after it, so the two times are nearly equal; a loop that works the
/// stamp off itself answers at once.
///
/// Virtual time stands still while a blocking task runs (tokio inhibits
/// auto-advance), so the wall clock is the only instrument, and it is the
/// machine's: under load the probe itself slows down (TASK-529: 222 ms at
/// load average 82, against a stamp found in under four times that). So
/// the probe is weighed against the same publish timed just before it, with
/// no stamp in flight (`baseline`): an attempt is a measurement only when
/// the stamp took at least [`STALL_BASELINES`] baselines, and then the probe
/// must come in under half the verdict. A loop that awaits the stamp answers
/// at nearly the verdict; one that does not, at about the baseline. A stamp
/// that happened to be found fast says nothing either way: such an attempt
/// is discarded and the arm retries with the next post, up to
/// [`STALL_ATTEMPTS`] times.
#[tokio::test(start_paused = true)]
#[allow(clippy::print_stdout)]
async fn the_node_answers_while_an_archive_stamp_is_worked() {
    let (_net, mut nodes, archive) =
        spawn_line_costing(0, STALL_STAMP_COST, Store::open_in_memory().unwrap());
    settle().await;
    let key = Arc::new(PrivateIdentity::generate());
    let card = card(&key);
    let channel = host(&mut nodes[0], &key, &card).await;
    let a = &mut nodes[0];
    let mut measured = Vec::new();
    for attempt in 0..STALL_ATTEMPTS {
        let baseline_started = std::time::Instant::now();
        let post = publish(a, channel, &key, &body(2 * attempt)).await;
        let baseline = baseline_started.elapsed();
        let started = std::time::Instant::now();
        a.cmd_tx
            .send(NodeCommand::ArchiveChannelPost {
                destination_hash: channel,
                node: archive,
                post,
            })
            .await
            .unwrap();
        a.cmd_tx
            .send(NodeCommand::PublishChannelPost {
                destination_hash: channel,
                publisher: key.clone(),
                body: body(2 * attempt + 1),
            })
            .await
            .unwrap();
        let (mut probe, mut verdict) = (None, None);
        while probe.is_none() || verdict.is_none() {
            let event = tokio::time::timeout(STEP, a.ev_rx.recv())
                .await
                .expect("probe and verdict within a step")
                .expect("events closed");
            match event {
                NodeEvent::ChannelPostPublished { .. } => probe = Some(started.elapsed()),
                NodeEvent::ChannelPostArchived { node, .. } if node == archive => {
                    verdict = Some(started.elapsed())
                }
                NodeEvent::ChannelArchiveFailed { reason, .. } => {
                    panic!("archive failed: {reason}")
                }
                _ => {}
            }
        }
        let (probe, verdict) = (probe.unwrap(), verdict.unwrap());
        println!(
            "TASK-279 attempt {attempt}: baseline {baseline:?}, probe {probe:?}, \
             archive verdict {verdict:?}"
        );
        measured.push((baseline, probe, verdict));
        if verdict < STALL_FLOOR.max(baseline * STALL_BASELINES) {
            continue;
        }
        assert!(
            probe * 2 < verdict,
            "the node answered the probe only {probe:?} after it was sent (a publish \
             without a stamp took {baseline:?}), the stamp took {verdict:?}: the loop \
             waited for the stamp"
        );
        shutdown(nodes).await;
        return;
    }
    panic!(
        "inconclusive: every stamp was found under {STALL_FLOOR:?} or {STALL_BASELINES} \
         baselines: {measured:?}"
    );
}

/// Price of the archive stamp in the TASK-279 arm: seconds of work on one
/// desktop core (measured 0.65-2.53 s at 14 in a debug build, seven runs).
const STALL_STAMP_COST: u32 = 15;
/// A verdict faster than this means the stamp was found by luck: the attempt
/// is not a measurement.
const STALL_FLOOR: Duration = Duration::from_millis(300);
/// A verdict under this many baselines (the same publish with no stamp in
/// flight, timed just before) is not a measurement either: on a loaded
/// machine the probe is that slow by itself.
const STALL_BASELINES: u32 = 4;
/// Attempts of the TASK-279 arm. The search for a stamp is geometric, so one
/// attempt falls under the floor with probability about 1 - e^(-floor/mean);
/// three make an inconclusive run rare.
const STALL_ATTEMPTS: u8 = 3;

/// Publish `body` on A; the sealed post.
async fn publish(
    a: &mut Node,
    channel: [u8; ADDRESS_LEN],
    key: &Arc<PrivateIdentity>,
    body: &[u8],
) -> Vec<u8> {
    a.cmd_tx
        .send(NodeCommand::PublishChannelPost {
            destination_hash: channel,
            publisher: key.clone(),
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
