// SPDX-License-Identifier: Apache-2.0
//! TASK-836: a service message sent with no path to its peer waits, as a
//! message does, and goes when a path is there; the debt survives a
//! restart.
//!
//! Each service kind of a one-to-one chat but "typing" (read cursor,
//! "heard", reaction, screenshot notice, screen policy, avatar, bug-report
//! request) was dropped silently with no path, or (read, "heard",
//! bug-report request) kept in memory only and lost on a restart.
//!
//! Scene: the peer writes the asker a text and a voice note. The asker
//! loses the peer and restarts without a path to it (its card row is left
//! with no path). The asker then sends one service message of the arm's
//! kind; in the restart test it restarts once more before the peer is
//! back. The peer comes back; its announce gives the asker the path, and
//! the peer must see the message's effect, once.
//!
//! The "downloaded" mark needs a file pull to run, so it is covered by the
//! node test `owed_downloaded_mark_waits_for_a_path` instead.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, ScheduledAction, ScheduledEvent,
    SimRun, SpawnArgs, Topology, Workload,
};

const PEER: NodeId = NodeId(0);
const ASKER: NodeId = NodeId(1);
const TEXT_AT_MS: u64 = 5_000;
/// The asker restarts here, without a path to the peer.
const RESTART_AT_MS: u64 = 15_000;
/// The asker sends the service message.
const ASK_AT_MS: u64 = 20_000;
/// The restart test restarts the asker again here.
const SECOND_RESTART_AT_MS: u64 = 30_000;
/// The peer is back in reach.
const BACK_AT_MS: u64 = 40_000;
const ANNOUNCE_SECS: u64 = 10;
/// How long after the peer is back its effect may take: its next announce
/// and a tick.
const WITHIN_MS: u64 = 15_000;
/// After the first effect, the window a second one would show in.
const SETTLE_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Read,
    Heard,
    Reaction,
    Screenshot,
    ScreenPolicy,
    Avatar,
    DiagPair,
}

const KINDS: [Kind; 7] = [
    Kind::Read,
    Kind::Heard,
    Kind::Reaction,
    Kind::Screenshot,
    Kind::ScreenPolicy,
    Kind::Avatar,
    Kind::DiagPair,
];

const CODE: [u8; min_node::DIAG_PAIR_CODE_LEN] = [0x36; min_node::DIAG_PAIR_CODE_LEN];
const AVATAR: [u8; 48] = [0xA7; 48];
const EMOJI: &str = "+1";

fn wire() -> LinkModel {
    LinkModel {
        latency_ms: 10,
        bandwidth_bps: 1_000_000,
        loss: LossModel::Uniform { p: 0.0 },
        dup_p: 0.0,
        reorder_p: 0.0,
        mtu: 65_536,
        mtu_policy: MtuPolicy::Drop,
    }
}

fn config() -> Config {
    let mut c = Config::default();
    c.announce.self_interval_secs = ANNOUNCE_SECS;
    c.announce.personal = true;
    c.announce.answers_permanent = true;
    c.outbox.tick_interval_secs = 1;
    c
}

fn restart(at_ms: u64) -> ScheduledEvent {
    ScheduledEvent {
        at_ms,
        action: ScheduledAction::NodeRestart {
            id: ASKER,
            forget_pairs: false,
            forget_prekeys: false,
            backup_prekeys: false,
            restore_prekeys: false,
        },
    }
}

fn scenario(second_restart: bool) -> Scenario {
    let mut schedule = vec![
        ScheduledEvent {
            at_ms: TEXT_AT_MS,
            action: ScheduledAction::Send {
                who: PEER,
                to: ASKER,
                payload_bytes: 64,
            },
        },
        restart(RESTART_AT_MS),
    ];
    if second_restart {
        schedule.push(restart(SECOND_RESTART_AT_MS));
    }
    Scenario {
        seed: 836,
        nodes: 2,
        topology: Topology::Line,
        default_link: wire(),
        link_overrides: Vec::new(),
        schedule,
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: PEER,
                peer: ASKER,
            },
            KnownPeer {
                who: ASKER,
                peer: PEER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

async fn wait_for<R>(
    run: &mut SimRun,
    until_ms: u64,
    mut pick: impl FnMut(NodeId, &NodeEvent) -> Option<R>,
) -> Option<(u64, R)> {
    loop {
        let left = until_ms.saturating_sub(run.net.now_ms());
        let next = tokio::time::timeout(Duration::from_millis(left), run.next_event()).await;
        let Ok(Some((node, at_ms, ev))) = next else {
            return None;
        };
        if let Some(r) = pick(node, &ev) {
            return Some((at_ms, r));
        }
    }
}

async fn sleep_until(run: &SimRun, at_ms: u64) {
    let left = at_ms.saturating_sub(run.net.now_ms());
    tokio::time::sleep(Duration::from_millis(left)).await;
}

/// The peer's card row in the asker's store, with no path.
fn forget_path(run: &SimRun) {
    let store = run.open_store(ASKER).expect("durable").expect("open");
    let peer = run.nodes[PEER.0 as usize].dest_hash;
    let mut row = store
        .known_dest_get(peer)
        .expect("read")
        .expect("the asker knows the peer");
    row.hops = min_node::pq_bundle_session::NO_PATH_HOPS;
    row.next_hop = None;
    store.known_dest_upsert(&row).expect("write");
}

/// Whether `ev` at `node` is the effect of the arm's message at the peer.
fn effect(kind: Kind, node: NodeId, ev: &NodeEvent) -> bool {
    if node != PEER {
        return false;
    }
    match (kind, ev) {
        (Kind::Read, NodeEvent::ReadReceiptApplied { count, .. }) => *count > 0,
        (Kind::Heard, NodeEvent::HeardReceiptApplied { count, .. }) => *count > 0,
        (Kind::Reaction, NodeEvent::ReactionApplied { side, emoji, .. }) => {
            *side == min_store::ReactionSide::Theirs && emoji == EMOJI
        }
        (Kind::Screenshot, NodeEvent::ScreenshotTaken { .. }) => true,
        (Kind::ScreenPolicy, NodeEvent::ScreenPolicyReceived { .. }) => true,
        (Kind::Avatar, NodeEvent::AvatarReceived { avatar, .. }) => avatar[..] == AVATAR[..],
        (Kind::DiagPair, NodeEvent::DiagPairRequested { code, .. }) => *code == CODE,
        _ => false,
    }
}

/// When the effect first showed after the peer was back, and how many
/// times it showed in all.
#[derive(Debug)]
struct Outcome {
    after_ms: Option<u64>,
    times: usize,
}

async fn run_arm(kind: Kind, second_restart: bool) -> Outcome {
    let scenario = scenario(second_restart);
    let config_fn = |_: NodeId| config();
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let peer = run.nodes[PEER.0 as usize].dest_hash;
    let asker = run.nodes[ASKER.0 as usize].dest_hash;
    let (_, text_ts) = wait_for(&mut run, RESTART_AT_MS, |node, ev| match ev {
        NodeEvent::LxmfReceived {
            timestamp, voice, ..
        } if node == ASKER && !*voice => Some(*timestamp),
        _ => None,
    })
    .await
    .expect("the text arrives: the pair has met");
    run.nodes[PEER.0 as usize]
        .cmd_tx
        .send(NodeCommand::SendVoice {
            send_id: "voice".to_string(),
            recipient_hash: asker,
            ttl_secs: None,
            reply_quote: None,
            reply_to: None,
            name: "voice.m4a".to_string(),
            bytes: vec![0x40; 200],
        })
        .await
        .expect("peer alive");
    let (_, voice_ts) = wait_for(&mut run, RESTART_AT_MS, |node, ev| match ev {
        NodeEvent::LxmfReceived {
            timestamp, voice, ..
        } if node == ASKER && *voice => Some(*timestamp),
        _ => None,
    })
    .await
    .expect("the voice arrives before the restart");
    run.net.disconnect(PEER, ASKER);
    forget_path(&run);
    sleep_until(&run, ASK_AT_MS).await;
    {
        let store = run.open_store(ASKER).expect("durable").expect("open");
        let row = store.known_dest_get(peer).expect("read").expect("row");
        assert_eq!(
            row.hops,
            min_node::pq_bundle_session::NO_PATH_HOPS,
            "execution: the asker restarted without a path"
        );
    }
    let cmd = match kind {
        Kind::Read => NodeCommand::SendReadReceipt {
            peer_hash: peer,
            read_to_f64: voice_ts.max(text_ts),
        },
        Kind::Heard => NodeCommand::SendHeardReceipt {
            peer_hash: peer,
            voice_ts_f64: voice_ts,
        },
        Kind::Reaction => NodeCommand::SendReaction {
            peer_hash: peer,
            target_ts_f64: text_ts,
            emoji: EMOJI.to_string(),
        },
        Kind::Screenshot => NodeCommand::SendScreenshotTaken { peer_hash: peer },
        Kind::ScreenPolicy => NodeCommand::SendScreenPolicy {
            peer_hash: peer,
            no_screenshot: true,
            no_forward: false,
        },
        Kind::Avatar => NodeCommand::SendAvatar {
            peer_hash: peer,
            avatar: AVATAR.to_vec(),
        },
        Kind::DiagPair => NodeCommand::SendDiagPair {
            peer_hash: peer,
            code: CODE,
        },
    };
    run.nodes[ASKER.0 as usize]
        .cmd_tx
        .send(cmd)
        .await
        .expect("asker alive");
    sleep_until(&run, BACK_AT_MS).await;
    run.net.connect(PEER, ASKER, wire());
    let first = wait_for(&mut run, BACK_AT_MS + WITHIN_MS * 4, |node, ev| {
        effect(kind, node, ev).then_some(())
    })
    .await;
    let mut times = usize::from(first.is_some());
    if let Some((at_ms, ())) = first {
        while wait_for(&mut run, at_ms + SETTLE_MS, |node, ev| {
            effect(kind, node, ev).then_some(())
        })
        .await
        .is_some()
        {
            times += 1;
        }
    }
    run.shutdown().await;
    Outcome {
        after_ms: first.map(|(at_ms, ())| at_ms - BACK_AT_MS),
        times,
    }
}

async fn every_kind(second_restart: bool) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let only = std::env::var("OWED_SIM_KIND").ok();
    let mut wrong = Vec::new();
    for kind in KINDS {
        if only.as_ref().is_some_and(|k| *k != format!("{kind:?}")) {
            continue;
        }
        let out = run_arm(kind, second_restart).await;
        println!("{kind:?} (second restart: {second_restart}): {out:?}");
        if out.after_ms.is_none_or(|ms| ms > WITHIN_MS) || out.times != 1 {
            wrong.push((kind, out));
        }
    }
    assert!(
        wrong.is_empty(),
        "late, lost or doubled: {wrong:?}, of {} kinds",
        KINDS.len()
    );
}

/// AC#1: each kind waits with no path and goes once a path is there.
#[tokio::test(start_paused = true)]
async fn a_service_message_waits_for_a_path() {
    every_kind(false).await;
}

/// AC#2: the debt survives a restart before the peer is back.
#[tokio::test(start_paused = true)]
async fn owed_service_messages_survive_a_restart() {
    every_kind(true).await;
}

/// AC#3 scene: the file the peer sends the asker.
const FILE_AT_MS: u64 = 8_000;
const FILE_BYTES: u64 = 4 * 1024;
/// How long the peer's copies are counted after the asker sends: past
/// the asker's attempts at 0, 30 and 90 s on the ladder.
const COPIES_WINDOW_MS: u64 = 150_000;

/// A delivery proof (`min_packet::ProofPacket`); Link and Resource proofs
/// are not, so the file pull still runs.
fn is_delivery_proof(wire: &[u8]) -> bool {
    min_packet::ProofPacket::from_bytes(wire).is_ok()
}

/// AC#3: the peer's delivery proofs never reach the asker, so a reaction,
/// a screenshot notice and a "downloaded" mark each go again on the
/// ladder; the peer applies each once.
#[tokio::test(start_paused = true)]
async fn a_service_message_sent_twice_lands_once() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let mut scenario = scenario(false);
    scenario.schedule = vec![
        ScheduledEvent {
            at_ms: TEXT_AT_MS,
            action: ScheduledAction::Send {
                who: PEER,
                to: ASKER,
                payload_bytes: 64,
            },
        },
        ScheduledEvent {
            at_ms: FILE_AT_MS,
            action: ScheduledAction::SendFile {
                who: PEER,
                to: ASKER,
                bytes: FILE_BYTES,
            },
        },
    ];
    let config_fn = |_: NodeId| config();
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let peer = run.nodes[PEER.0 as usize].dest_hash;
    let (mut text_ts, mut file_id) = (None, None);
    while text_ts.is_none() || file_id.is_none() {
        let (_, (ts, id)) = wait_for(&mut run, ASK_AT_MS, |node, ev| match ev {
            NodeEvent::LxmfReceived {
                timestamp, file_id, ..
            } if node == ASKER => Some((*timestamp, *file_id)),
            _ => None,
        })
        .await
        .expect("the text and the file reference arrive");
        match id {
            Some(id) => file_id = Some(id),
            None => text_ts = Some(ts),
        }
    }
    run.net.drop_pkts_from_matching(PEER, is_delivery_proof);
    let asker = &run.nodes[ASKER.0 as usize].cmd_tx;
    for cmd in [
        NodeCommand::FileDownload {
            file_id: file_id.expect("file"),
            accept_slow: true,
        },
        NodeCommand::SendReaction {
            peer_hash: peer,
            target_ts_f64: text_ts.expect("text"),
            emoji: EMOJI.to_string(),
        },
        NodeCommand::SendScreenshotTaken { peer_hash: peer },
    ] {
        asker.send(cmd).await.expect("asker alive");
    }
    let sent_at = run.net.now_ms();
    let (mut reactions, mut screenshots, mut downloaded) = (0usize, 0usize, 0usize);
    // The pick never picks: the whole window is counted.
    let counted = wait_for(&mut run, sent_at + COPIES_WINDOW_MS, |node, ev| {
        (node == PEER).then_some(())?;
        match ev {
            NodeEvent::ReactionApplied { side, emoji, .. }
                if *side == min_store::ReactionSide::Theirs && emoji == EMOJI =>
            {
                reactions += 1;
            }
            NodeEvent::ScreenshotTaken { .. } => screenshots += 1,
            NodeEvent::FileDownloadedByPeer { .. } => downloaded += 1,
            _ => {}
        }
        None::<()>
    })
    .await;
    assert!(counted.is_none());
    // Execution: every row went more than once and none was proved.
    let tries: Vec<(u32, bool)> = {
        let store = run.open_store(ASKER).expect("durable").expect("open");
        store
            .owed_service_ladders(&peer)
            .expect("read")
            .into_iter()
            .map(|(_, l)| (l.tries, l.sent))
            .collect()
    };
    run.shutdown().await;
    println!(
        "reactions {reactions}, screenshots {screenshots}, downloaded {downloaded}; \
         rows (tries, sent) {tries:?}"
    );
    assert_eq!(tries.len(), 3, "execution: three rows, none proved");
    assert!(
        tries.iter().all(|&(t, sent)| sent && t >= 3),
        "execution: each row went at least three times: {tries:?}"
    );
    assert_eq!(
        (reactions, screenshots, downloaded),
        (1, 1, 1),
        "each kind lands once"
    );
}

/// How soon after the peer's bundle binds a row that waited for it goes:
/// well inside the first step of its ladder ([`LADDER_FIRST_STEP_MS`]),
/// which is when the tick alone would send it.
const AFTER_BIND_MS: u64 = 5_000;
/// `owed::LADDER_BASE`: the wait after a row's first attempt.
const LADDER_FIRST_STEP_MS: u64 = 30_000;

/// The asker's card of the peer holds the core keys only, as before any
/// bundle pull: no bound identity on disk.
fn forget_bundle(run: &SimRun) {
    let store = run.open_store(ASKER).expect("durable").expect("open");
    let peer = run.nodes[PEER.0 as usize].dest_hash;
    let mut row = store
        .known_dest_get(peer)
        .expect("read")
        .expect("the asker knows the peer");
    let bound = min_identity::PublicIdentity::from_stored_bytes(&row.identity_pub)
        .expect("stored identity");
    assert!(bound.is_pq_bound(), "execution: the bundle was bound");
    let core = min_identity::PublicIdentity::from_bytes(&bound.to_bytes()).expect("core");
    assert!(!core.is_pq_bound());
    row.identity_pub = core.stored_bytes();
    row.prekey = None;
    // A core-only upsert keeps the keys it finds (TOFU), so the row goes
    // first.
    store.known_dest_remove(peer).expect("remove");
    store.known_dest_upsert(&row).expect("write");
    let left = store.known_dest_get(peer).expect("read").expect("row");
    assert!(
        !min_identity::PublicIdentity::from_stored_bytes(&left.identity_pub)
            .expect("stored identity")
            .is_pq_bound(),
        "execution: the card holds the core only"
    );
}

/// CC, after maintainer acceptance: a row owed to a peer whose bundle this node
/// does not hold waits for the pull; when the bundle binds
/// (`PqBundleBound`), `owed::on_bound` sends it at once, not at the next
/// step of its ladder.
#[tokio::test(start_paused = true)]
async fn an_owed_row_goes_as_soon_as_the_peers_bundle_binds() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let scenario = scenario(false);
    // The peer names itself on no announce, as in the app: its card is
    // neither refreshed nor bound by one, and its bundle is pulled.
    let config_fn = |id: NodeId| {
        let mut c = config();
        if id == PEER {
            c.announce.personal = false;
            c.announce.answers_permanent = false;
        }
        c
    };
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let peer = run.nodes[PEER.0 as usize].dest_hash;
    wait_for(&mut run, RESTART_AT_MS, |node, ev| match ev {
        NodeEvent::LxmfReceived { .. } if node == ASKER => Some(()),
        _ => None,
    })
    .await
    .expect("the text arrives: the pair has met");
    run.net.disconnect(PEER, ASKER);
    // The card keeps its path, so the restart warms it; only the bundle is
    // gone.
    forget_bundle(&run);
    sleep_until(&run, ASK_AT_MS).await;
    run.nodes[ASKER.0 as usize]
        .cmd_tx
        .send(NodeCommand::SendScreenshotTaken { peer_hash: peer })
        .await
        .expect("asker alive");
    sleep_until(&run, BACK_AT_MS).await;
    run.net.connect(PEER, ASKER, wire());
    let (bound_at, ()) = wait_for(&mut run, BACK_AT_MS + WITHIN_MS * 4, |node, ev| match ev {
        NodeEvent::PqBundleBound { dest_hash } if node == ASKER && *dest_hash == peer => Some(()),
        _ => None,
    })
    .await
    .expect("execution: the asker pulled the peer's bundle and bound it");
    let seen = wait_for(
        &mut run,
        bound_at + LADDER_FIRST_STEP_MS * 4,
        |node, ev| match ev {
            NodeEvent::ScreenshotTaken { .. } if node == PEER => Some(()),
            _ => None,
        },
    )
    .await;
    run.shutdown().await;
    let after_bind = seen.map(|(at_ms, ())| at_ms - bound_at);
    println!("screenshot notice after the bundle bound: {after_bind:?} ms");
    assert!(
        after_bind.is_some_and(|ms| ms <= AFTER_BIND_MS),
        "the row waits for its ladder, not the bind: {after_bind:?} ms"
    );
}
