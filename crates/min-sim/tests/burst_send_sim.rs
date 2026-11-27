// SPDX-License-Identifier: Apache-2.0
//! TASK-379: the same text sent to the same peer several times at once
//! arrives as many times as it was sent.
//!
//! The wire timestamp was the clock in milliseconds. Sends of one content to
//! one peer within the same millisecond built the same LXMF message: the
//! receiver stored the first and dropped the rest as duplicates, and every
//! delivery proof found the newest outbox row by that hash. The older rows
//! never closed and were resent until the queue's TTL. On the paused clock
//! of the simulator every send of a burst lands in one millisecond.
//!
//! Before the fix: 1 of 3 delivered, 8 copies dropped as duplicates in 240 s.
//!
//! The other half: a resend of one message keeps the stamp it was built
//! with, so the receiver still drops it as the copy it is.

use min_node::NodeEvent;
use min_sim::{load_scenario_str, plain_send_lxmf, LinkModel, NodeId, SpawnArgs};
use std::sync::atomic::Ordering;
use std::time::Duration;

const SCENE: &str = r#"
schema_version = 1
name = "burst_send"
seed = 1
nodes = 3
duration_ms = 300000

[topology]
kind = "line"

[link]
preset = "tcp_lan"

[workload]
kind = "none"

[node_config]
# TASK-592: the two ends know each other through a card.
known_peers = [[0, 2], [2, 0]]
relay_all = true
"#;

const MESSAGES: usize = 3;

fn paused<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(f)
}

/// The scene, warmed up for 20 s so the line knows its paths.
async fn warm_scene() -> min_sim::SimRun {
    let loaded = load_scenario_str(SCENE).expect("scene parses");
    let config_fn = |id: NodeId| min_sim::runner::node_config(&loaded, id);
    let mut run = min_sim::spawn_scenario(SpawnArgs {
        scenario: &loaded.scenario,
        config_fn: &config_fn,
    })
    .expect("scene starts");
    let warmup = tokio::time::sleep(Duration::from_millis(20_000));
    tokio::pin!(warmup);
    loop {
        tokio::select! {
            _ = &mut warmup => break,
            ev = run.next_event() => if ev.is_none() { break },
        }
    }
    run
}

#[test]
fn a_burst_of_one_text_arrives_as_many_times_as_it_was_sent() {
    paused(async {
        let mut run = warm_scene().await;
        let to = run.nodes[2].dest_hash;
        for i in 0..MESSAGES {
            run.nodes[0]
                .cmd_tx
                .send(plain_send_lxmf(&format!("m{i}"), to, b"hello".to_vec()))
                .await
                .expect("send");
        }
        let mut received = 0;
        let deadline = tokio::time::sleep(Duration::from_millis(240_000));
        tokio::pin!(deadline);
        while received < MESSAGES {
            tokio::select! {
                _ = &mut deadline => break,
                ev = run.next_event() => match ev {
                    Some((who, _, NodeEvent::LxmfReceived { .. })) if who.0 == 2 => received += 1,
                    Some(_) => {}
                    None => break,
                },
            }
        }
        let duplicates = run.nodes[2]
            .metrics
            .lxmf_duplicate_received
            .load(Ordering::Relaxed);
        let _ = run.shutdown().await;
        assert_eq!(
            (received, duplicates),
            (MESSAGES, 0),
            "(delivered, dropped as duplicates)"
        );
    });
}

/// The receiver takes the message, then the edge before it goes down for
/// 60 s and the delivery ack is lost; the sender resends after the cut.
/// The resend is the same message: it is dropped as a duplicate, shown once,
/// and closes the sender's row. A resend with a fresh stamp would be shown
/// twice.
#[test]
fn a_resend_keeps_its_stamp_and_is_dropped_as_the_copy() {
    paused(async {
        let mut run = warm_scene().await;
        let to = run.nodes[2].dest_hash;
        run.nodes[0]
            .cmd_tx
            .send(plain_send_lxmf("m0", to, b"hello".to_vec()))
            .await
            .expect("send");
        let (mut received, mut delivered, mut cut) = (0, false, false);
        let deadline = tokio::time::sleep(Duration::from_millis(240_000));
        tokio::pin!(deadline);
        let heal = tokio::time::sleep(Duration::from_millis(240_000));
        tokio::pin!(heal);
        while !delivered || received == 0 {
            tokio::select! {
                _ = &mut deadline => break,
                _ = &mut heal, if cut => {
                    run.net.connect(
                        NodeId(1),
                        NodeId(2),
                        LinkModel::preset_by_name("tcp_lan").expect("preset"),
                    );
                    cut = false;
                    heal.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(3600));
                }
                ev = run.next_event() => match ev {
                    Some((who, _, NodeEvent::LxmfReceived { .. })) if who.0 == 2 => {
                        received += 1;
                        if received == 1 {
                            run.net.disconnect(NodeId(1), NodeId(2));
                            cut = true;
                            heal.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(60));
                        }
                    }
                    Some((who, _, NodeEvent::SendReceipt { status: min_node::SendStatus::Delivered { kind: min_packet::ProofKind::Lxmf }, .. })) if who.0 == 0 => delivered = true,
                    Some(_) => {}
                    None => break,
                },
            }
        }
        // Let a stray resend land before counting.
        let settle = tokio::time::sleep(Duration::from_millis(10_000));
        tokio::pin!(settle);
        loop {
            tokio::select! {
                _ = &mut settle => break,
                ev = run.next_event() => match ev {
                    Some((who, _, NodeEvent::LxmfReceived { .. })) if who.0 == 2 => received += 1,
                    Some(_) => {}
                    None => break,
                },
            }
        }
        let duplicates = run.nodes[2]
            .metrics
            .lxmf_duplicate_received
            .load(Ordering::Relaxed);
        let _ = run.shutdown().await;
        assert!(delivered, "the sender's row never closed");
        assert!(
            received as u64 + duplicates >= 2,
            "no resend reached the receiver: the arm did not run"
        );
        assert_eq!(received, 1, "a resend was shown as a new message");
    });
}
