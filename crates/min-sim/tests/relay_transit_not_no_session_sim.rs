// SPDX-License-Identifier: Apache-2.0
//! TASK-377: a relay does not count the Link traffic it carries as dropped.
//!
//! `link_data_dropped_no_session` names a Link packet nobody here owns. A
//! relay forwards a Link packet and then hands the same packet to its own
//! dispatch, where it is no Link's end: before the fix every transit packet
//! landed in the counter too, so its growth on a relay proved nothing. On
//! `life_train` the relays counted 502–506 of 506–510 data packets received.
//!
//! The scene: a line of three nodes, the middle one a relay; one end sends
//! to the other over a chat Link, which has to pass through the middle.
//! The live control of the counter itself — a packet for an unknown Link is
//! still counted — is the `no live link` arm of
//! `min-node/tests/silent_drop_gates_counted.rs`.

use min_node::NodeEvent;
use min_sim::{load_scenario_str, plain_send_lxmf, NodeId, SpawnArgs};
use std::sync::atomic::Ordering;
use std::time::Duration;

const SCENE: &str = r#"
schema_version = 1
name = "relay_transit"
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

const MESSAGES: usize = 1;

#[test]
fn a_relay_does_not_count_the_link_it_carries_as_dropped() {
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
            let mut received = 0;
            let pump = |ms: u64| tokio::time::sleep(Duration::from_millis(ms));
            let deadline = pump(20_000);
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    ev = run.next_event() => if ev.is_none() { break },
                }
            }
            let to = run.nodes[2].dest_hash;
            for i in 0..MESSAGES {
                run.nodes[0]
                    .cmd_tx
                    .send(plain_send_lxmf(&format!("m{i}"), to, b"hello".to_vec()))
                    .await
                    .expect("send");
            }
            let deadline = pump(240_000);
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
            let dropped = |n: usize| {
                run.nodes[n]
                    .metrics
                    .link_data_dropped_no_session
                    .load(Ordering::Relaxed)
            };
            let counts = [dropped(0), dropped(1), dropped(2)];
            let _ = run.shutdown().await;
            assert_eq!(received, MESSAGES, "the scene did not deliver over the relay: {counts:?}");
            assert_eq!(
                counts[1], 0,
                "the relay counted the Link it carries as dropped: {counts:?}"
            );
        });
}

/// `carries` answers «are we a link of this chain» without moving the path:
/// a held path is carried until its TTL, an unknown or expired one is not,
/// and asking does not refresh it the way `next_hop` does.
#[test]
fn carries_reads_the_chain_without_refreshing_it() {
    use min_node::relay::{LinkPathTable, LinkSide};
    use std::time::Instant;
    let ttl = Duration::from_secs(60);
    let mut paths: LinkPathTable<u8> = LinkPathTable::new(ttl);
    let (ours, other) = ([0x11; 16], [0x22; 16]);
    let t0 = Instant::now();
    paths.record(ours, LinkSide::Initiator, 1, t0);
    paths.record(ours, LinkSide::Responder, 2, t0);
    assert!(paths.carries(&ours, t0 + ttl));
    assert!(!paths.carries(&other, t0));
    assert!(!paths.carries(&ours, t0 + ttl + Duration::from_secs(1)));
    assert!(
        paths
            .next_hop(&ours, &1, t0 + ttl + Duration::from_secs(1))
            .is_none(),
        "asking refreshed the path"
    );
}
