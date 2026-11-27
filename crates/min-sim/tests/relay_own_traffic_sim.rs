// SPDX-License-Identifier: Apache-2.0
//! TASK-487: a relay does not pass on traffic addressed to it.
//!
//! The relay ran on every packet before the local dispatch, and checked
//! "addressed to us" only for announces: a `LinkRequest` to the relay's own
//! address was flooded on, and a single packet to it too. python-rns
//! forwards only a packet whose `transport_id` names the relay
//! (`Transport.py:1546`), never one it is the end of.
//!
//! The scene: a line A–B–C, B a relay. A writes to B; C must hear none of
//! the frames B passes on for it. The control in the same run: A writes to
//! C, and B passes those frames on to C, so the instrument counts relayed
//! frames when there are some.

// The printed counts are evidence of execution, both stages.
#![allow(clippy::print_stdout)]

use min_node::NodeEvent;
use min_sim::trace::{PktClass, PktOutcome, TraceEvent, TraceRecord};
use min_sim::{load_scenario_str, plain_send_lxmf, NodeId, SpawnArgs};
use std::time::Duration;

const SCENE: &str = r#"
schema_version = 1
name = "relay_own_traffic"
seed = 1
nodes = 3
duration_ms = 600000

[topology]
kind = "line"

[link]
preset = "tcp_lan"

[workload]
kind = "none"

[node_config]
# TASK-592: the two ends know each other through a card.
known_peers = [[0, 1], [1, 0], [0, 2], [2, 0]]
relay = [1]
"#;

const A: NodeId = NodeId(0);
const B: NodeId = NodeId(1);
const C: NodeId = NodeId(2);

/// A frame B passed on to C for someone else: its hop count grew, so B
/// did not originate it. Announces and path requests are the network's
/// own chatter and are not the message's.
fn relayed_to_c(rec: &TraceRecord) -> bool {
    let TraceEvent::Pkt {
        from,
        to,
        outcome,
        class,
        hops,
        ..
    } = &rec.event
    else {
        return false;
    };
    *from == B.0
        && *to == C.0
        && *outcome == PktOutcome::Ok
        && hops.is_some_and(|h| h > 0)
        && matches!(
            class,
            PktClass::Data | PktClass::LinkRequest | PktClass::LinkProof | PktClass::Proof
        )
}

fn pump(ms: u64) -> tokio::time::Sleep {
    tokio::time::sleep(Duration::from_millis(ms))
}

/// One stage: A writes to `to`; the stage ends a settle after the message
/// arrives. Returns whether it arrived and the frames B relayed to C.
async fn stage(
    run: &mut min_sim::SimRun,
    trace_rx: &mut tokio::sync::mpsc::UnboundedReceiver<TraceRecord>,
    to: NodeId,
    send_id: &str,
) -> (bool, usize) {
    while trace_rx.try_recv().is_ok() {}
    let dest = run.nodes[to.0 as usize].dest_hash;
    run.nodes[A.0 as usize]
        .cmd_tx
        .send(plain_send_lxmf(send_id, dest, b"hello".to_vec()))
        .await
        .expect("send");
    let mut arrived = false;
    let deadline = pump(240_000);
    tokio::pin!(deadline);
    while !arrived {
        tokio::select! {
            _ = &mut deadline => break,
            ev = run.next_event() => match ev {
                Some((who, _, NodeEvent::LxmfReceived { .. })) if who == to => arrived = true,
                Some(_) => {}
                None => break,
            },
        }
    }
    // Room for the proofs and the Link's own chatter to cross.
    let settle = pump(10_000);
    tokio::pin!(settle);
    loop {
        tokio::select! {
            _ = &mut settle => break,
            ev = run.next_event() => if ev.is_none() { break },
        }
    }
    let mut relayed = 0usize;
    while let Ok(rec) = trace_rx.try_recv() {
        relayed += usize::from(relayed_to_c(&rec));
    }
    (arrived, relayed)
}

#[test]
fn relay_does_not_flood_traffic_addressed_to_it() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(async {
            let loaded = load_scenario_str(SCENE).expect("scene parses");
            let config_fn = |id: NodeId| min_sim::runner::node_config(&loaded, id);
            let mut run = min_sim::spawn_scenario(SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            })
            .expect("scene starts");
            let (trace_tx, mut trace_rx) = tokio::sync::mpsc::unbounded_channel::<TraceRecord>();
            run.set_trace(trace_tx);

            // Warm-up: the announces lay the paths.
            let warm = pump(20_000);
            tokio::pin!(warm);
            loop {
                tokio::select! {
                    _ = &mut warm => break,
                    ev = run.next_event() => if ev.is_none() { break },
                }
            }

            let (to_b_arrived, to_b_relayed) = stage(&mut run, &mut trace_rx, B, "to-b").await;
            let (to_c_arrived, to_c_relayed) = stage(&mut run, &mut trace_rx, C, "to-c").await;
            let _ = run.shutdown().await;

            println!(
                "A→B: arrived {to_b_arrived}, B relayed to C {to_b_relayed}; \
                 A→C: arrived {to_c_arrived}, B relayed to C {to_c_relayed}"
            );
            assert!(to_b_arrived, "the scene did not deliver A→B");
            assert!(
                to_c_arrived && to_c_relayed > 0,
                "control: B carries A→C to C ({to_c_relayed} frames)"
            );
            assert_eq!(
                to_b_relayed, 0,
                "B passed on to C {to_b_relayed} frames of a message addressed to B"
            );
        });
}
