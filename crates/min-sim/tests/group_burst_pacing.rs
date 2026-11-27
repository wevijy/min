// SPDX-License-Identifier: Apache-2.0
//! `GROUP-BURST-OVERFLOWS-RADIO-QUEUE`: the add-burst fan-out
//! (`node.rs::dispatch_group_meta_fields`) must not send its packet to every
//! recipient of one burst in the same virtual instant.
//!
//! **Why this test exists.** Under `start_paused(true)`, virtual time only
//! advances when every task is parked on a real timer; a plain
//! `for ... { send_opportunistic(...).await }` with no `sleep` never yields
//! to a timer, so every recipient of one burst lands in the transmitter
//! queue (32 frames on BLE) at the same virtual millisecond. This is a
//! mechanism-level unit test, isolated from the noisier downstream
//! statistical effect (queue drops, messages delivered) that
//! `group_msgs_probe` measures.
//!
//! **Scene.** `scenarios/group_air_cost.toml` verbatim (the scene already
//! used for the acceptance measurement of this backlog line): owner 0
//! invites members 1, 2, 3 in one `group_create` at t=40000ms. Members join
//! one at a time as their `kp_resp` arrives, so the burst grows: member 1's
//! add has 0 existing targets (1 send, no gap to check), member 2's add has
//! 1 existing target (1 gap), member 3's add has 2 existing targets (2
//! gaps) — giving three checkable gaps across the run.
//!
//! **Instrument.** The node reports each burst send in a `debug!` line
//! whose message starts with "F6 add-burst:" (a Russian literal, see line 92) carrying
//! `new_epoch`; a counting subscriber timestamps each occurrence with
//! `tokio::time::Instant::now()` (paused-clock-aware) and groups them by
//! epoch — one epoch per `add_member` call, so sends of the SAME burst are
//! exactly the sends sharing one epoch.

use min_node::config::Config;
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SpawnArgs};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::Duration;

const SCENARIO: &str = include_str!("../scenarios/group_air_cost.toml");

/// Nominal pacing is 20ms (`GROUP_BURST_FANOUT_PACING` in `node.rs`); the
/// floor here is intentionally looser so the test asserts the mechanism
/// (a real gap exists) rather than coupling to the exact constant.
const EXPECTED_PACING_FLOOR: Duration = Duration::from_millis(15);

static EVENTS: Mutex<Vec<(u64, tokio::time::Instant)>> = Mutex::new(Vec::new());

#[derive(Default)]
struct BurstLine {
    message: String,
    new_epoch: Option<u64>,
}

impl tracing::field::Visit for BurstLine {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        }
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if field.name() == "new_epoch" {
            self.new_epoch = Some(value);
        }
    }
}

/// Timestamps every add-burst send, keyed by the epoch of the `add_member`
/// call that produced it.
struct BurstTimeline;

impl tracing::Subscriber for BurstTimeline {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        meta.target().starts_with("min_node")
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        Some(tracing::level_filters::LevelFilter::DEBUG)
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = BurstLine::default();
        event.record(&mut line);
        if line.message.contains("F6 add-burst: one burst packet sent") {
            if let Some(epoch) = line.new_epoch {
                EVENTS
                    .lock()
                    .unwrap()
                    .push((epoch, tokio::time::Instant::now()));
            }
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Successive recipients of the SAME add-burst are paced apart in virtual
/// time; they do not all land at the same virtual instant.
#[test]
fn add_burst_recipients_are_paced_apart() {
    tracing::subscriber::set_global_default(BurstTimeline).expect("the only subscriber");
    let loaded = load_scenario_str(SCENARIO).expect("scene parses");
    let duration_ms = loaded.scenario.duration_ms;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(async {
            let config_fn = |_id: NodeId| {
                let mut c = Config::default();
                min_sim::met_by_announce(&mut c);
                c
            };
            let mut run = spawn_scenario(SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            })
            .expect("scene starts");
            let _ = tokio::time::timeout(Duration::from_millis(duration_ms), async {
                while run.next_event().await.is_some() {}
            })
            .await;
            run.shutdown().await
        });

    let events = EVENTS.lock().unwrap().clone();
    assert!(
        !events.is_empty(),
        "precondition: no add-burst send happened, the scene did not exercise the path"
    );

    // Group by epoch, preserving arrival order — one epoch = one add_member
    // call = one burst.
    let mut by_epoch: BTreeMap<u64, Vec<tokio::time::Instant>> = BTreeMap::new();
    for (epoch, t) in &events {
        by_epoch.entry(*epoch).or_default().push(*t);
    }

    let multi_recipient_bursts: Vec<_> = by_epoch.values().filter(|v| v.len() >= 2).collect();
    assert!(
        !multi_recipient_bursts.is_empty(),
        "precondition: no burst in this run had more than one recipient, there is \
         nothing to pace ({} total sends across {} epochs)",
        events.len(),
        by_epoch.len()
    );

    let mut checked_gaps = 0u64;
    for times in &multi_recipient_bursts {
        for pair in times.windows(2) {
            let gap = pair[1].duration_since(pair[0]);
            checked_gaps += 1;
            assert!(
                gap >= EXPECTED_PACING_FLOOR,
                "two recipients of the same add-burst were sent {gap:?} apart, \
                 expected at least {EXPECTED_PACING_FLOOR:?} — the burst fan-out \
                 is not paced"
            );
        }
    }
    assert!(checked_gaps > 0, "no intra-burst gap was actually checked");
}
