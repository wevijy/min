// SPDX-License-Identifier: Apache-2.0
//! TASK-426: a voice note the peer started to play gets its "heard" mark
//! at the sender, and only that voice note.
//!
//! Node 0 sends node 1 three voice notes. Three arms:
//!
//! - **Control.** The sender stays in reach; the listener starts only the
//!   second voice. The sender's second voice is heard, the others are not:
//!   the receipt names voices, it is no cursor.
//! - **Each.** The sender stays in reach; the listener starts all three in
//!   turn. Each start sends its own stamp only — three receipts of one
//!   stamp, not a growing list that tells the stamps again.
//! - **Away.** The sender leaves; the listener starts the second voice and
//!   then the first. When the sender is back, both marks arrive in one
//!   receipt, owed until its announce as the read cursor is (TASK-418).

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    spawn_scenario, KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, Scenario, ScheduledAction,
    ScheduledEvent, SimRun, SpawnArgs, Topology, Workload,
};

const SENDER: NodeId = NodeId(0);
const LISTENER: NodeId = NodeId(1);
/// The sender's voice notes go out from here, a second apart.
const VOICE_AT_MS: u64 = 5_000;
/// How many voice notes the sender sends.
const VOICES: usize = 3;
/// The Each arm: a start every this often.
const PLAY_EVERY_MS: u64 = 2_000;
/// The listener plays them by here.
const PLAY_AT_MS: u64 = 20_000;
/// The away arm: the sender is back in reach.
const BACK_AT_MS: u64 = 40_000;
/// The announce period (see `read_receipt_owed_sim`: within the per-author
/// budget, so a peer heard all along does not look away).
const ANNOUNCE_SECS: u64 = 10;
/// How long the sender collects receipts after they could first arrive:
/// past the plays and two announces of the listener.
const RECEIPTS_WITHIN_MS: u64 = 40_000;
/// Past the end of every arm.
const NEVER_MS: u64 = 3_600_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arm {
    Control,
    Each,
    Away,
}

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
    c.outbox.tick_interval_secs = 1;
    c
}

fn scenario() -> Scenario {
    Scenario {
        seed: 426,
        nodes: 2,
        topology: Topology::Line,
        default_link: wire(),
        link_overrides: Vec::new(),
        // Never reached: it only makes the sender durable, so its store can
        // be read beside it (`SimRun::open_store`).
        schedule: vec![ScheduledEvent {
            at_ms: NEVER_MS,
            action: ScheduledAction::NodeLock { id: SENDER },
        }],
        medium: None,
        propagation: None,
        known_peers: vec![
            KnownPeer {
                who: SENDER,
                peer: LISTENER,
            },
            KnownPeer {
                who: LISTENER,
                peer: SENDER,
            },
        ],
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

/// Events until `pick` names one, or `until_ms` of the scene passes.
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

async fn send(run: &SimRun, who: NodeId, cmd: NodeCommand) {
    run.nodes[who.0 as usize]
        .cmd_tx
        .send(cmd)
        .await
        .expect("node alive");
}

/// What the sender holds at the end: each `HeardReceiptApplied` (stamps
/// and count) in order, and the voices' heard marks in order of sending.
#[derive(Debug)]
struct Seen {
    receipts: Vec<(Vec<f64>, u64)>,
    heard_marks: Vec<bool>,
}

async fn play(arm: Arm) -> (Seen, Vec<f64>) {
    let scenario = scenario();
    let config_fn = |_: NodeId| config();
    let mut run = spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let listener = run.nodes[LISTENER.0 as usize].dest_hash;
    let sender = run.nodes[SENDER.0 as usize].dest_hash;
    sleep_until(&run, VOICE_AT_MS).await;
    for i in 0..VOICES as u8 {
        send(
            &run,
            SENDER,
            NodeCommand::SendVoice {
                send_id: format!("voice-{i}"),
                recipient_hash: listener,
                ttl_secs: None,
                reply_quote: None,
                reply_to: None,
                name: format!("voice_{i}.m4a"),
                bytes: vec![0x40 + i; 200],
            },
        )
        .await;
        sleep_until(&run, VOICE_AT_MS + 1_000 * u64::from(i + 1)).await;
    }
    let mut stamps = Vec::new();
    while stamps.len() < VOICES {
        let (_, ts) = wait_for(&mut run, PLAY_AT_MS, |node, ev| match ev {
            NodeEvent::LxmfReceived {
                timestamp, voice, ..
            } if node == LISTENER && *voice => Some(*timestamp),
            _ => None,
        })
        .await
        .expect("every voice arrives before the play");
        stamps.push(ts);
    }
    stamps.sort_by(f64::total_cmp);
    if arm == Arm::Away {
        run.net.disconnect(SENDER, LISTENER);
    }
    sleep_until(&run, PLAY_AT_MS).await;
    let played: Vec<f64> = match arm {
        Arm::Control => vec![stamps[1]],
        Arm::Each => stamps.clone(),
        Arm::Away => vec![stamps[1], stamps[0]],
    };
    for (i, &voice_ts_f64) in played.iter().enumerate() {
        if arm == Arm::Each {
            sleep_until(&run, PLAY_AT_MS + PLAY_EVERY_MS * i as u64).await;
        }
        send(
            &run,
            LISTENER,
            NodeCommand::SendHeardReceipt {
                peer_hash: sender,
                voice_ts_f64,
            },
        )
        .await;
    }
    let from_ms = if arm == Arm::Away {
        sleep_until(&run, BACK_AT_MS).await;
        run.net.connect(SENDER, LISTENER, wire());
        BACK_AT_MS
    } else {
        PLAY_AT_MS
    };
    let pick = |node: NodeId, ev: &NodeEvent| match ev {
        NodeEvent::HeardReceiptApplied { heard, count, .. } if node == SENDER => {
            Some((heard.clone(), *count))
        }
        _ => None,
    };
    // The cost side as well: two announces of the listener fall inside
    // the window, and owed stamps must not go again from them.
    let mut receipts = Vec::new();
    while let Some((_, r)) = wait_for(&mut run, from_ms + RECEIPTS_WITHIN_MS, pick).await {
        receipts.push(r);
    }
    let store = run.open_store(SENDER).expect("durable").expect("open");
    let mut voices: Vec<_> = store
        .outbox_list_lite(20)
        .expect("history")
        .into_iter()
        .filter(|e| e.voice)
        .collect();
    voices.sort_by(|a, b| {
        a.lxmf_timestamp_f64
            .partial_cmp(&b.lxmf_timestamp_f64)
            .unwrap()
    });
    assert_eq!(
        voices
            .iter()
            .map(|e| e.lxmf_timestamp_f64)
            .collect::<Vec<_>>(),
        stamps.iter().copied().map(Some).collect::<Vec<_>>(),
        "{arm:?}: the sender's voices carry the stamps the listener got"
    );
    let heard_marks = voices.iter().map(|e| e.heard_at_ms.is_some()).collect();
    run.shutdown().await;
    (
        Seen {
            receipts,
            heard_marks,
        },
        played,
    )
}

#[tokio::test(start_paused = true)]
async fn the_voice_heard_is_marked_at_its_sender_and_only_it() {
    let (seen, played) = play(Arm::Control).await;
    println!("Control: {seen:?}");
    assert_eq!(
        seen.receipts,
        vec![(played, 1)],
        "the second voice's receipt, once"
    );
    assert_eq!(
        seen.heard_marks,
        vec![false, true, false],
        "the others stay unheard"
    );
}

#[tokio::test(start_paused = true)]
async fn each_voice_heard_in_reach_sends_its_own_stamp_only() {
    let (seen, played) = play(Arm::Each).await;
    println!("Each: {seen:?}");
    let one_each: Vec<(Vec<f64>, u64)> = played.iter().map(|&ts| (vec![ts], 1)).collect();
    assert_eq!(seen.receipts, one_each, "three receipts of one stamp each");
    assert_eq!(seen.heard_marks, vec![true, true, true]);
}

#[tokio::test(start_paused = true)]
async fn voices_heard_while_the_sender_was_away_go_in_one_receipt() {
    let (seen, played) = play(Arm::Away).await;
    println!("Away: {seen:?}");
    assert_eq!(
        seen.receipts,
        vec![(played, 2)],
        "both in one receipt, once"
    );
    assert_eq!(seen.heard_marks, vec![true, true, false]);
}
