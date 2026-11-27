// SPDX-License-Identifier: Apache-2.0
//! TASK-379 class: the same text sent to a group several times at once
//! arrives as many times as it was sent.
//!
//! A group message is stamped with the clock in milliseconds
//! (`msg_ts_ms`, TASK-170 §5), and a member drops a message it has already
//! seen by `(group, sender key, stamp, body)`. Two posts of one text within
//! the same millisecond share that key, so the member keeps the first and
//! drops the rest. On the paused clock of the simulator every send of a
//! burst lands in one millisecond.
//!
//! Before the fix: 1 of 3 arrived; three different texts in the same burst
//! arrived whole.

use min_node::{NodeCommand, NodeEvent};
use min_sim::{load_scenario_str, NodeId, SpawnArgs};
use std::collections::BTreeSet;
use std::time::Duration;

const SCENE: &str = r#"
schema_version = 1
name = "group_burst_same_text"
seed = 1
nodes = 2
duration_ms = 300000

[topology]
kind = "full_mesh"

[link]
preset = "tcp_lan"

[workload]
kind = "none"

[[schedule]]
at_ms = 15000
action = "group_create"
node = 0
members = [1]
name = "burst"

[node_config]
self_announce_interval_secs = 5
personal_announce = true
answers_permanent = true
"#;

/// What became of `texts`, sent by the owner at once.
struct Burst {
    /// How many the member received.
    received: usize,
    /// The distinct stamps the owner's copy statuses named.
    stamps: BTreeSet<i64>,
}

fn burst(texts: &[&str]) -> Burst {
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

            let joined = tokio::time::timeout(Duration::from_millis(120_000), async {
                while let Some((who, _, ev)) = run.next_event().await {
                    if let (1, NodeEvent::GroupCreated { group_id, .. }) = (who.0, ev) {
                        return Some(group_id);
                    }
                }
                None
            })
            .await;
            let group_id = joined.ok().flatten().expect("the member joins the group");
            // Let the owner take the member's join before the burst.
            let settle = tokio::time::sleep(Duration::from_millis(10_000));
            tokio::pin!(settle);
            loop {
                tokio::select! {
                    _ = &mut settle => break,
                    ev = run.next_event() => if ev.is_none() { break },
                }
            }

            for (i, text) in texts.iter().enumerate() {
                run.nodes[0]
                    .cmd_tx
                    .send(NodeCommand::SendGroupMessage {
                        send_id: format!("g{i}"),
                        group_id: group_id.clone(),
                        plaintext: text.as_bytes().to_vec(),
                    })
                    .await
                    .expect("send");
            }
            let mut received = 0;
            let mut stamps = BTreeSet::new();
            let deadline = tokio::time::sleep(Duration::from_millis(120_000));
            tokio::pin!(deadline);
            while received < texts.len() || stamps.len() < texts.len() {
                tokio::select! {
                    _ = &mut deadline => break,
                    ev = run.next_event() => match ev {
                        Some((who, _, NodeEvent::GroupMessageReceived { .. })) if who.0 == 1 => {
                            received += 1;
                        }
                        Some((who, _, NodeEvent::GroupCopyStatus { msg_ts_ms, .. })) if who.0 == 0 => {
                            stamps.insert(msg_ts_ms);
                        }
                        Some(_) => {}
                        None => break,
                    },
                }
            }
            let _ = run.shutdown().await;
            Burst { received, stamps }
        })
}

#[test]
fn a_burst_of_one_text_to_a_group_arrives_as_many_times_as_it_was_sent() {
    assert_eq!(burst(&["hello"; 3]).received, 3);
}

/// The control: different texts in the same burst all arrive, so a loss in
/// the test above is the shared key, not the burst. The owner's copy
/// statuses name a message by its stamp alone, so here the stamp must tell
/// the three apart too.
#[test]
fn a_burst_of_different_texts_to_a_group_arrives_whole_under_three_stamps() {
    let out = burst(&["hello0", "hello1", "hello2"]);
    assert_eq!(
        (out.received, out.stamps.len()),
        (3, 3),
        "(received, stamps)"
    );
}
