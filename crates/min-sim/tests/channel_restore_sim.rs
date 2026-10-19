// SPDX-License-Identifier: Apache-2.0
//! TASK-405 acceptance, registered before the fix. A line A—P—B: A hosts a
//! public channel, P is a propagation node that archives it and relays, B
//! reads.
//!
//! A publishes [`TOTAL`] posts and uploads each to P; after the first
//! [`AT_BACKUP`] its database is snapshotted the way a backup takes it
//! (`min_store::db_snapshot_bytes`, what `backup_export` puts in the bundle).
//! B pulls all of them from P and keeps its cursor. Every node stops; A comes
//! back on a file written from the snapshot (what `backup_import_apply`
//! writes) with the same identity, and nobody sends `HostChannel` again. A
//! publishes one post and uploads it to P.
//!
//! The arm: that post reaches B past B's cursor, from P and from A. Before
//! TASK-405 the restored A numbered it `AT_BACKUP + 1`, a seq B's cursor
//! covers and P holds already: P answered "duplicate", which the owner reads
//! as archived, and neither source served it to B.
//!
//! Proof that the restore path ran: the restored A hosts the channel without
//! a `HostChannel` command and holds only the snapshot's posts.
//!
//! The restored A's clock runs on from the scene's, as a phone's does across
//! a restore: the clock is what numbers the post past the lost ones.
//! Counterfactual (run by hand, recorded in the task file): with the restored
//! A's clock back at the scene's start, before the lost posts, the post is
//! numbered one past the snapshot's last seq, under B's cursor, and neither
//! source serves it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use min_identity::{Destination, PrivateIdentity, ADDRESS_LEN};
use min_node::channel::card::{
    channel_destination, generate_card_stamp, sign_card, CardDraft, ChannelKind, CONTENT_KEY_LEN,
};
use min_node::channel::post::Cursor;
use min_node::config::{Config, TransportMode};
use min_node::events::PulledPost;
use min_node::{node_loop, Clock, NodeCommand, NodeContext, NodeEvent};
use min_sim::{LinkModel, LossModel, MtuPolicy, Scenario, Topology, Workload};
use min_store::Store;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Virtual time any single step may take; the fetch TTL is 30 s.
const STEP: Duration = Duration::from_secs(30);
/// Card stamp work of the card and of every check: real, but cheap.
const CARD_STAMP_COST: u32 = 4;
/// Stamp price of the archive: real work, cheap enough for a test.
const STAMP_COST: u32 = 8;
/// Posts published before the backup is taken.
const AT_BACKUP: u8 = 2;
/// Posts published before the restore.
const TOTAL: u8 = 4;
/// Virtual time between the last post and the restored node's start.
const RESTORE_GAP: Duration = Duration::from_secs(600);

struct Node {
    cmd_tx: mpsc::Sender<NodeCommand>,
    ev_rx: mpsc::Receiver<NodeEvent>,
    cancel: CancellationToken,
    join: tokio::task::JoinHandle<Result<(), std::convert::Infallible>>,
}

/// One node of the line: its identity, database, whether it archives, and
/// the wall time its clock starts at.
struct Spec<'a> {
    name: &'a str,
    me: &'a PrivateIdentity,
    db: &'a Path,
    archive: bool,
    wall_ms: u64,
}

fn spawn_node(iface: min_sim::SimInterface, spec: &Spec<'_>) -> Node {
    let me = PrivateIdentity::from_private_bytes(&spec.me.private_bytes());
    let my_lxmf_dest = Destination::single_input(&me.public(), "lxmf", &["delivery"]).unwrap();
    let my_propagation_dest =
        Destination::single_input(&me.public(), "lxmf", &["propagation"]).unwrap();
    let mut config = Config::default();
    config.announce.self_interval_secs = 1;
    config.channels.card_stamp_cost = CARD_STAMP_COST;
    config.propagation.stamp_cost = STAMP_COST;
    if spec.archive {
        // P also relays: B reaches A's channel through it.
        config.propagation.enabled = true;
        config.transport.mode = TransportMode::On;
    }
    let cancel = CancellationToken::new();
    let (ev_tx, ev_rx) = mpsc::channel(256);
    let (cmd_tx, cmd_rx) = mpsc::channel(16);
    let ctx = NodeContext {
        clock: Clock::virtual_paused(spec.wall_ms),
        identity_name: spec.name.to_string(),
        me,
        my_lxmf_dest,
        my_propagation_dest: spec.archive.then_some(my_propagation_dest),
        store: Store::open(spec.db, None).unwrap(),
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

/// A (0) — P (1, the archive) — B (2).
fn spawn_line(specs: [Spec<'_>; 3]) -> (min_sim::SimNet, Vec<Node>) {
    let scenario = Scenario {
        seed: 405,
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
    let nodes = ifaces
        .into_iter()
        .zip(specs.iter())
        .map(|(iface, spec)| spawn_node(iface, spec))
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
    format!("post {n}").into_bytes()
}

/// Publish `body` on A and upload it to the archive; the seq A gave it.
async fn publish_and_archive(
    a: &mut Node,
    channel: [u8; ADDRESS_LEN],
    key: &Arc<PrivateIdentity>,
    archive: [u8; ADDRESS_LEN],
    body: &[u8],
) -> u64 {
    a.cmd_tx
        .send(NodeCommand::PublishChannelPost {
            destination_hash: channel,
            publisher: key.clone(),
            body: body.to_vec(),
        })
        .await
        .unwrap();
    let (seq, post) = wait_for(&mut a.ev_rx, "ChannelPostPublished", |e| match e {
        NodeEvent::ChannelPostPublished { seq, post, .. } => Some((seq, post)),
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
    seq
}

async fn pull(
    reader: &mut Node,
    channel: [u8; ADDRESS_LEN],
    card: &[u8],
    cursor: &Cursor,
    from: Option<[u8; ADDRESS_LEN]>,
) -> Vec<PulledPost> {
    reader
        .cmd_tx
        .send(NodeCommand::PullChannelPosts {
            destination_hash: channel,
            card: card.to_vec(),
            cursor: cursor.clone(),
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
        } if destination_hash == channel => {
            assert!(rejected.is_empty(), "{rejected:?}");
            assert!(!more);
            Some(posts)
        }
        NodeEvent::ChannelPullFailed { reason, .. } => panic!("pull failed: {reason}"),
        _ => None,
    })
    .await
}

fn bodies(posts: &[PulledPost]) -> Vec<Vec<u8>> {
    posts.iter().map(|p| p.post.body.clone()).collect()
}

/// The highest seq of each publisher in `posts`: the reader's cursor.
fn cursor_of(posts: &[PulledPost]) -> Cursor {
    let mut cursor: Cursor = Vec::new();
    for p in posts {
        match cursor
            .iter_mut()
            .find(|(publisher, _)| *publisher == p.post.publisher)
        {
            Some((_, last)) => *last = (*last).max(p.post.seq),
            None => cursor.push((p.post.publisher, p.post.seq)),
        }
    }
    cursor
}

/// Let the announces of the line settle: A and B learn P's archive address.
async fn settle() {
    tokio::time::sleep(Duration::from_secs(5)).await;
}

#[tokio::test(start_paused = true)]
#[allow(clippy::print_stdout)]
async fn a_post_after_a_restore_from_an_old_backup_reaches_the_reader() {
    let started = tokio::time::Instant::now();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let db = |n: &str| dir.join(format!("channel-restore-{n}-{}.db", std::process::id()));
    let (db_a, db_restored, db_p, db_b) = (db("a"), db("a-restored"), db("p"), db("b"));
    for path in [&db_a, &db_restored, &db_p, &db_b] {
        let _ = std::fs::remove_file(path);
    }
    let [id_a, id_p, id_b] = [(); 3].map(|_| PrivateIdentity::generate());
    let archive = Destination::single_input(&id_p.public(), "lxmf", &["propagation"])
        .unwrap()
        .hash;
    let key = Arc::new(PrivateIdentity::generate());
    let card = card(&key);
    let channel = channel_destination(&key.public()).hash;
    let specs = |db_a: &Path, wall_ms: u64| -> [(String, PathBuf, bool, u64); 3] {
        [
            ("alice".into(), db_a.to_path_buf(), false, wall_ms),
            ("pn".into(), db_p.clone(), true, wall_ms),
            ("bob".into(), db_b.clone(), false, wall_ms),
        ]
    };
    let line = |s: &[(String, PathBuf, bool, u64); 3]| {
        let ids = [&id_a, &id_p, &id_b];
        spawn_line([0, 1, 2].map(|i| Spec {
            name: &s[i].0,
            me: ids[i],
            db: &s[i].1,
            archive: s[i].2,
            wall_ms: s[i].3,
        }))
    };

    // Before the backup and after it.
    let first = specs(&db_a, min_sim::SIM_WALL_EPOCH_MS);
    let (net, mut nodes) = line(&first);
    settle().await;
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
    let mut seqs = Vec::new();
    let mut snapshot = None;
    for n in 1..=TOTAL {
        seqs.push(publish_and_archive(&mut nodes[0], channel, &key, archive, &body(n)).await);
        if n == AT_BACKUP {
            snapshot = Some(min_store::db_snapshot_bytes(&db_a, None).unwrap());
        }
    }
    let all = pull(&mut nodes[2], channel, &card, &Vec::new(), Some(archive)).await;
    assert_eq!(bodies(&all), (1..=TOTAL).map(body).collect::<Vec<_>>());
    let cursor = cursor_of(&all);
    assert!(
        pull(&mut nodes[2], channel, &card, &cursor, Some(archive))
            .await
            .is_empty(),
        "control: the cursor covers every post"
    );
    shutdown(nodes).await;
    drop(net);
    tokio::time::sleep(RESTORE_GAP).await;

    // The restore: the snapshot written as the node's database.
    std::fs::write(&db_restored, snapshot.expect("snapshot taken")).unwrap();
    let wall_ms = min_sim::SIM_WALL_EPOCH_MS + started.elapsed().as_millis() as u64;
    let second = specs(&db_restored, wall_ms);
    let (_net, mut nodes) = line(&second);
    wait_for(
        &mut nodes[0].ev_rx,
        "ChannelHosted from the store",
        |e| match e {
            NodeEvent::ChannelHosted { destination_hash } if destination_hash == channel => {
                Some(())
            }
            _ => None,
        },
    )
    .await;
    let held = Store::open(&db_restored, None)
        .unwrap()
        .channel_hosted_list()
        .unwrap();
    assert_eq!(
        held.iter().map(|row| row.posts.len()).collect::<Vec<_>>(),
        [usize::from(AT_BACKUP)],
        "the restored node holds the snapshot's posts only"
    );
    settle().await;
    let after = publish_and_archive(&mut nodes[0], channel, &key, archive, b"after restore").await;
    let from_archive = pull(&mut nodes[2], channel, &card, &cursor, Some(archive)).await;
    let from_host = pull(&mut nodes[2], channel, &card, &cursor, None).await;
    println!(
        "TASK-405: seqs before the restore {seqs:?}, after it {after}; past the cursor \
         the archive served {} post(s), the host {}",
        from_archive.len(),
        from_host.len()
    );
    assert!(
        after > *seqs.iter().max().unwrap(),
        "the post after the restore reused seq {after}: the reader's cursor is at {seqs:?}"
    );
    assert_eq!(
        bodies(&from_archive),
        [b"after restore".to_vec()],
        "from the archive"
    );
    assert_eq!(
        bodies(&from_host),
        [b"after restore".to_vec()],
        "from the host"
    );
    shutdown(nodes).await;
    for path in [&db_a, &db_restored, &db_p, &db_b] {
        let _ = std::fs::remove_file(path);
    }
}
