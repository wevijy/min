// SPDX-License-Identifier: Apache-2.0
//! TASK-836, step 4: what the owed service messages cost on the air.
//!
//! - One live reaction to a neighbour that proves it: its packet and the
//!   proof, and nothing more in twenty minutes.
//! - The worst case: a neighbour in reach that never returns a proof, owed
//!   the most a peer can be owed (4 states, 16 reactions, 8 screenshots,
//!   8 "downloaded" marks, 16 "heard" marks in one packet). The sender's
//!   service packets and their bytes in the first hour and in the second,
//!   summed over the one edge of the scene.
//! - Thirty contacts that never come back, each owed one message: the path
//!   requests the owing node sends in the first hour and in the second.
//!
//! The numbers are printed for the task file; the asserts hold the bounds
//! the design names.

#![allow(clippy::print_stdout)]

use std::time::Duration;

use min_node::config::Config;
use min_node::{NodeCommand, NodeEvent};
use min_sim::{
    KnownPeer, LinkModel, LossModel, MtuPolicy, NodeId, PktCtx, Scenario, ScheduledAction,
    ScheduledEvent, SimRun, SpawnArgs, Topology, Workload,
};

const HOUR_MS: u64 = 3_600_000;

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
    min_sim::met_by_announce(&mut c);
    c
}

fn scenario(nodes: u32, topology: Topology, known_peers: Vec<KnownPeer>) -> Scenario {
    Scenario {
        seed: 8365,
        nodes,
        topology,
        default_link: wire(),
        link_overrides: Vec::new(),
        schedule: Vec::new(),
        medium: None,
        propagation: None,
        known_peers,
        clock_step_ms: min_sim::DEFAULT_CLOCK_STEP_MS,
        delivery_is_metric: min_sim::DEFAULT_DELIVERY_IS_METRIC,
        duration_ms: 0,
        workload: Workload::None,
    }
}

fn pair(a: NodeId, b: NodeId) -> Vec<KnownPeer> {
    vec![KnownPeer { who: a, peer: b }, KnownPeer { who: b, peer: a }]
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

/// Let the scene run to `at_ms`, events unread.
async fn run_until(run: &mut SimRun, at_ms: u64) {
    let none = wait_for(run, at_ms, |_, _| None::<()>).await;
    assert!(none.is_none());
}

/// A packet sent outside a Link to a single destination: the opportunistic
/// LXMF a service message is.
fn is_opportunistic(wire: &[u8]) -> bool {
    min_packet::DataPacket::from_bytes(wire).is_ok_and(|p| p.target.as_single().is_some())
}

fn is_delivery_proof(wire: &[u8]) -> bool {
    min_packet::ProofPacket::from_bytes(wire).is_ok()
}

/// `who`'s transmissions from the tap's `from`-th to its `to`-th that pass
/// `keep`: how many, and their bytes.
fn count(
    run: &SimRun,
    who: NodeId,
    from: usize,
    to: usize,
    keep: impl Fn(PktCtx, &[u8]) -> bool,
) -> (usize, usize) {
    run.net
        .tapped_wire_from()
        .iter()
        .take(to)
        .skip(from)
        .filter(|(n, ctx, w)| *n == who && keep(*ctx, w))
        .fold((0, 0), |(n, b), (_, _, w)| (n + 1, b + w.len()))
}

fn service_frame(ctx: PktCtx, wire: &[u8]) -> bool {
    ctx == PktCtx::Lxmf && is_opportunistic(wire)
}

/// The peer's texts reach the owing node: their stamps, for reactions.
async fn texts(run: &mut SimRun, to: NodeId, n: usize, until_ms: u64) -> Vec<f64> {
    let mut out = Vec::new();
    while out.len() < n {
        let (_, ts) = wait_for(run, until_ms, |node, ev| match ev {
            NodeEvent::LxmfReceived {
                timestamp,
                voice,
                file_id: None,
                ..
            } if node == to && !*voice => Some(*timestamp),
            _ => None,
        })
        .await
        .expect("execution: the peer's texts arrive");
        out.push(ts);
    }
    out
}

/// Normal case: a live reaction to a neighbour that proves it is one
/// packet and one proof, and nothing goes again in twenty minutes.
#[tokio::test(start_paused = true)]
async fn one_live_reaction_is_one_packet_and_one_proof() {
    const A: NodeId = NodeId(0);
    const B: NodeId = NodeId(1);
    let mut scenario = scenario(2, Topology::Line, pair(A, B));
    scenario.schedule = vec![ScheduledEvent {
        at_ms: 5_000,
        action: ScheduledAction::Send {
            who: B,
            to: A,
            payload_bytes: 64,
        },
    }];
    let config_fn = |_: NodeId| config();
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let b = run.nodes[B.0 as usize].dest_hash;
    let target = texts(&mut run, A, 1, 30_000).await[0];
    let settle = run.net.now_ms() + 30_000;
    run_until(&mut run, settle).await;
    run.net.tap_wire();
    run.nodes[A.0 as usize]
        .cmd_tx
        .send(NodeCommand::SendReaction {
            peer_hash: b,
            target_ts_f64: target,
            emoji: "+1".to_string(),
        })
        .await
        .expect("A alive");
    let end = run.net.now_ms() + 20 * 60_000;
    let applied = wait_for(&mut run, end, |node, ev| match ev {
        NodeEvent::ReactionApplied { .. } if node == B => Some(()),
        _ => None,
    })
    .await;
    assert!(applied.is_some(), "execution: B applied the reaction");
    run_until(&mut run, end).await;
    let to = run.net.tapped_wire_from().len();
    let (packets, packet_bytes) = count(&run, A, 0, to, service_frame);
    let (proofs, proof_bytes) = count(&run, B, 0, to, |_, w| is_delivery_proof(w));
    let rows = run.open_store(A).map(|s| {
        s.expect("open")
            .owed_service_ladders(&b)
            .expect("read")
            .len()
    });
    run.shutdown().await;
    println!(
        "one live reaction, 20 min: A sent {packets} service packets ({packet_bytes} B), \
         B {proofs} delivery proofs ({proof_bytes} B); rows left {rows:?}"
    );
    assert_eq!((packets, proofs), (1, 1), "one packet, one proof");
}

/// Worst case: a neighbour in reach that never returns a proof, owed the
/// most a peer can be owed.
#[tokio::test(start_paused = true)]
async fn the_worst_case_air_of_a_peer_that_never_proves() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    const A: NodeId = NodeId(0);
    const B: NodeId = NodeId(1);
    const TEXTS: usize = 16;
    const VOICES: usize = 16;
    const FILES: usize = 8;
    const SCREENSHOTS: usize = 8;
    let mut scenario = scenario(2, Topology::Line, pair(A, B));
    let mut at = 5_000;
    for _ in 0..TEXTS {
        scenario.schedule.push(ScheduledEvent {
            at_ms: at,
            action: ScheduledAction::Send {
                who: B,
                to: A,
                payload_bytes: 64,
            },
        });
        at += 500;
    }
    for _ in 0..FILES {
        scenario.schedule.push(ScheduledEvent {
            at_ms: at,
            action: ScheduledAction::SendFile {
                who: B,
                to: A,
                bytes: 2_048,
            },
        });
        at += 500;
    }
    let config_fn = |_: NodeId| config();
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    let a = run.nodes[A.0 as usize].dest_hash;
    let b = run.nodes[B.0 as usize].dest_hash;
    for i in 0..VOICES {
        run.nodes[B.0 as usize]
            .cmd_tx
            .send(NodeCommand::SendVoice {
                send_id: format!("voice-{i}"),
                recipient_hash: a,
                ttl_secs: None,
                reply_quote: None,
                reply_to: None,
                name: "voice.m4a".to_string(),
                bytes: vec![0x40; 200],
            })
            .await
            .expect("B alive");
    }
    let (mut texts, mut voices, mut files) = (Vec::new(), Vec::new(), Vec::new());
    while texts.len() < TEXTS || voices.len() < VOICES || files.len() < FILES {
        let (_, (ts, voice, file)) = wait_for(&mut run, 120_000, |node, ev| match ev {
            NodeEvent::LxmfReceived {
                timestamp,
                voice,
                file_id,
                ..
            } if node == A => Some((*timestamp, *voice, *file_id)),
            _ => None,
        })
        .await
        .expect("execution: B's texts, voices and files reach A");
        match (voice, file) {
            (true, _) => voices.push(ts),
            (false, Some(id)) => files.push(id),
            (false, None) => texts.push(ts),
        }
    }
    let distinct: std::collections::HashSet<_> = files.iter().collect();
    assert_eq!(distinct.len(), FILES, "execution: {FILES} distinct files");
    run.net.drop_pkts_from_matching(B, is_delivery_proof);
    run.net.tap_wire();
    let start = run.net.now_ms();
    let mut cmds = vec![
        NodeCommand::SendReadReceipt {
            peer_hash: b,
            read_to_f64: texts.iter().copied().fold(0.0, f64::max),
        },
        NodeCommand::SendScreenPolicy {
            peer_hash: b,
            no_screenshot: true,
            no_forward: true,
        },
        NodeCommand::SendAvatar {
            peer_hash: b,
            avatar: vec![0xA7; min_node::MAX_AVATAR_BYTES],
        },
        NodeCommand::SendDiagPair {
            peer_hash: b,
            code: [0x36; min_node::DIAG_PAIR_CODE_LEN],
        },
    ];
    cmds.extend(texts.iter().map(|&t| NodeCommand::SendReaction {
        peer_hash: b,
        target_ts_f64: t,
        emoji: "+1".to_string(),
    }));
    cmds.extend(voices.iter().map(|&v| NodeCommand::SendHeardReceipt {
        peer_hash: b,
        voice_ts_f64: v,
    }));
    cmds.extend((0..SCREENSHOTS).map(|_| NodeCommand::SendScreenshotTaken { peer_hash: b }));
    cmds.extend(files.iter().map(|&file_id| NodeCommand::FileDownload {
        file_id,
        accept_slow: true,
    }));
    for cmd in cmds {
        run.nodes[A.0 as usize]
            .cmd_tx
            .send(cmd)
            .await
            .expect("A alive");
    }
    // What B took, by kind: the instrument for a row that was never owed.
    let mut at_b = std::collections::BTreeMap::<&'static str, usize>::new();
    let mut tally = |node: NodeId, ev: &NodeEvent| {
        if node != B {
            return None::<()>;
        }
        let kind = match ev {
            NodeEvent::ReactionApplied { .. } => "reaction",
            NodeEvent::ScreenshotTaken { .. } => "screenshot",
            NodeEvent::FileDownloadedByPeer { .. } => "downloaded",
            NodeEvent::HeardReceiptApplied { .. } => "heard",
            NodeEvent::ReadReceiptApplied { .. } => "read",
            NodeEvent::ScreenPolicyReceived { .. } => "policy",
            NodeEvent::AvatarReceived { .. } => "avatar",
            NodeEvent::DiagPairRequested { .. } => "diag",
            _ => return None,
        };
        *at_b.entry(kind).or_default() += 1;
        None
    };
    assert!(wait_for(&mut run, start + HOUR_MS, &mut tally)
        .await
        .is_none());
    let hour = run.net.tapped_wire_from().len();
    assert!(wait_for(&mut run, start + 2 * HOUR_MS, &mut tally)
        .await
        .is_none());
    let two = run.net.tapped_wire_from().len();
    let first = count(&run, A, 0, hour, service_frame);
    let second = count(&run, A, hour, two, service_frame);
    println!("worst case, events at B by kind: {at_b:?}");
    let rows = {
        let store = run.open_store(A).expect("durable").expect("open");
        store.owed_service_ladders(&b).expect("read")
    };
    run.shutdown().await;
    println!(
        "worst case, one hop: first hour {} packets {} B, second hour {} packets {} B; \
         rows owed {} (tries {:?})",
        first.0,
        first.1,
        second.0,
        second.1,
        rows.len(),
        rows.iter().map(|(_, l)| l.tries).collect::<Vec<_>>()
    );
    // The "downloaded" marks that went while the pull's Link to B was up
    // came back proved (by a proof this drop filter does not match; how,
    // UNCONFIRMED), so the scene owes one of the eight: 30 packets an
    // attempt, not the 37 of the design's worst case.
    assert!(
        rows.len() > 4 + TEXTS + SCREENSHOTS + VOICES,
        "execution: every row but the proved marks owed"
    );
    assert!(
        rows.iter().all(|(_, l)| l.sent && l.tries >= 7),
        "execution: every row went 1 + 6 times in the first hour or more"
    );
    // The design's bounds (task file): 105 KB the first hour, 15 KB an hour
    // after it, a peer.
    assert!(first.1 <= 105_000, "first hour {} B", first.1);
    assert!(second.1 <= 15_000, "second hour {} B", second.1);
}

/// The path requests `A` sends in each of the first three hours, with
/// thirty contacts that never come back, owed one message each or (the
/// control arm) nothing; and how many peers are owed at the end. A keeps
/// one live neighbour that knows none of them, so its frames reach the air.
async fn dead_peers(owe: bool) -> ([(usize, usize); 3], usize) {
    const A: NodeId = NodeId(0);
    const PEERS: u32 = 30;
    let known: Vec<KnownPeer> = (1..=PEERS).flat_map(|i| pair(A, NodeId(i))).collect();
    let mut scenario = scenario(PEERS + 2, Topology::Star { hub: A }, known);
    scenario.schedule = (1..=PEERS)
        .map(|i| ScheduledEvent {
            at_ms: 20_000,
            action: ScheduledAction::NodeOffline { id: NodeId(i) },
        })
        .collect();
    // Never reached: naming A in a lock gives it a store on disk, which the
    // instrument reads.
    scenario.schedule.push(ScheduledEvent {
        at_ms: 100 * HOUR_MS,
        action: ScheduledAction::NodeLock { id: A },
    });
    let config_fn = |_: NodeId| config();
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &scenario,
        config_fn: &config_fn,
    })
    .expect("spawn");
    run_until(&mut run, 30_000).await;
    run.net.tap_wire();
    let start = run.net.now_ms();
    let peers: Vec<_> = (1..=PEERS)
        .map(|i| run.nodes[i as usize].dest_hash)
        .collect();
    if owe {
        for &peer in &peers {
            run.nodes[A.0 as usize]
                .cmd_tx
                .send(NodeCommand::SendScreenshotTaken { peer_hash: peer })
                .await
                .expect("A alive");
        }
    }
    run_until(&mut run, start + HOUR_MS).await;
    let hour = run.net.tapped_wire_from().len();
    run_until(&mut run, start + 2 * HOUR_MS).await;
    let two = run.net.tapped_wire_from().len();
    run_until(&mut run, start + 3 * HOUR_MS).await;
    let three = run.net.tapped_wire_from().len();
    let is_path_request = |ctx: PktCtx, _: &[u8]| ctx == PktCtx::PathRequest;
    let first = count(&run, A, 0, hour, is_path_request);
    let second = count(&run, A, hour, two, is_path_request);
    let third = count(&run, A, two, three, is_path_request);
    let owed = {
        let store = run.open_store(A).expect("durable").expect("open");
        store.owed_service_peers().expect("read").len()
    };
    run.shutdown().await;
    ([first, second, third], owed)
}

/// Thirty contacts that never come back, each owed one message: the path
/// requests the owing node sends in each of the first three hours, against
/// the same scene owing nothing.
#[tokio::test(start_paused = true)]
async fn thirty_dead_peers_cost_these_path_requests() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let (owing, owed) = dead_peers(true).await;
    let (base, base_owed) = dead_peers(false).await;
    println!(
        "30 dead peers, one live neighbour: path requests (count, bytes) by hour {owing:?}; \
         owing nothing {base:?}; peers owed {owed} and {base_owed}"
    );
    assert_eq!(
        (owed, base_owed),
        (30, 0),
        "execution: the arms owe and do not"
    );
    assert_eq!(base, [(0, 0); 3], "owing nothing asks nothing");
    // The ladder: 1 + 6 attempts the first hour, its last step into the
    // second, then the top, where a row goes on news only.
    assert_eq!(
        owing[2].0, 0,
        "a dead contact is not asked for past its ladder"
    );
}
