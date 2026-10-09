// SPDX-License-Identifier: Apache-2.0
//! `SIM-INTERFACE-NO-DROPPED-FRAMES`: the group-meta fragment retry of
//! `min-node` (`GROUP_META_FRAG_SEND_RETRIES`) executed end to end in the
//! simulator.
//!
//! **Why this scene exists.** The retry fires only when a fragment reached no
//! one AND `Transport::dropped_frames()` grew across that send. `SimInterface`
//! answered with the trait default `0`, so the branch was unreachable in every
//! sim scene. Measured 2026-09-13 on `fd15cd41` with a temporary counting
//! probe, `group_air_cost.toml`, 20 runs: the BLE transmitter queue cut 61% of
//! the fragments (mean 220 of 360 per run) in 20 of 20 runs, and the retry ran
//! 0 times in all of them.
//!
//! **Scene.** Two pre-acquainted nodes on a lossless link (`loss_p = 0`,
//! `reorder_p = 0`) over the BLE medium with a short transmitter queue. The
//! owner invites node 1; the Welcome is cut into more parts than the queue
//! holds, and all parts are offered in the same virtual instant, so the queue
//! overflows by construction. The link is lossless so that nothing but the
//! queue can decide whether the Welcome left.
//!
//! **Instrument.** The node reports each segmented send in a `debug!` line
//! (the log-message literal checked at line 87) with a `retries` field; a counting subscriber
//! sums it. Two preconditions make a zero readable: at least one segmented
//! send happened, and the queue cut at least one frame.

use min_node::config::Config;
use min_sim::{load_scenario_str, spawn_scenario, NodeId, SpawnArgs};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Transmitter queue of the scene. Well below the part count of a Welcome
/// (about twenty), so its tail is cut whenever the parts arrive together.
const QUEUE_DEPTH: usize = 8;
/// Group formation starts after a few announce rounds.
const FORM_AT_MS: u64 = 20_000;
/// End of the scene: formation plus enough ticks for the node metric mirror.
const SCENE_MS: u64 = 40_000;
const OWNER: usize = 0;

static SEGMENTED_SENDS: AtomicU64 = AtomicU64::new(0);
static FRAGMENT_RETRIES: AtomicU64 = AtomicU64::new(0);

/// Counts segmented group-meta sends and their retries from `min_node` logs.
struct RetryCounter;

#[derive(Default)]
struct SegmentedLine {
    message: String,
    retries: u64,
}

impl tracing::field::Visit for SegmentedLine {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        }
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        if field.name() == "retries" {
            self.retries = value;
        }
    }
}

impl tracing::Subscriber for RetryCounter {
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
        let mut line = SegmentedLine::default();
        event.record(&mut line);
        if line.message.contains("групповая мета нарезана") {
            SEGMENTED_SENDS.fetch_add(1, Ordering::Relaxed);
            FRAGMENT_RETRIES.fetch_add(line.retries, Ordering::Relaxed);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

fn scene_toml() -> String {
    format!(
        r#"
schema_version = 1
name = "queue_drop_retry"
seed = 1
nodes = 2
duration_ms = {SCENE_MS}

[topology]
kind = "full_mesh"

[link]
preset = "ble"
loss_p = 0.0
reorder_p = 0.0

[medium]
preset = "ble"
queue_depth = {QUEUE_DEPTH}

[workload]
kind = "none"

[[schedule]]
at_ms = {FORM_AT_MS}
action = "group_create"
node = 0
members = [1]
name = "queue-drop-retry"

[node_config]
known_peers = [[0, 1], [1, 0]]
"#
    )
}

/// A fragment the transmitter queue cut is retried: the node sees
/// `dropped_frames()` grow and sends the part again.
#[test]
fn a_fragment_cut_by_the_transmitter_queue_is_retried() {
    tracing::subscriber::set_global_default(RetryCounter).expect("the only subscriber");
    let loaded = load_scenario_str(&scene_toml()).expect("scene parses");
    let report = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("paused runtime")
        .block_on(async {
            let config_fn = |_id: NodeId| {
                let mut c = Config::default();
                c.announce.self_interval_secs = 5;
                c
            };
            let mut run = spawn_scenario(SpawnArgs {
                scenario: &loaded.scenario,
                config_fn: &config_fn,
            })
            .expect("scene starts");
            let _ = tokio::time::timeout(Duration::from_millis(SCENE_MS), async {
                while run.next_event().await.is_some() {}
            })
            .await;
            run.shutdown().await
        });

    let segmented = SEGMENTED_SENDS.load(Ordering::Relaxed);
    let retries = FRAGMENT_RETRIES.load(Ordering::Relaxed);
    let queue_drops = report.medium.as_ref().map_or(0, |m| m.queue_drops);
    let owner_dropped = report.node_metrics[OWNER].transport_dropped_frames;
    let seen = format!(
        "segmented={segmented} retries={retries} queue_drops={queue_drops} \
         owner_transport_dropped_frames={owner_dropped}"
    );

    assert!(
        segmented >= 1,
        "precondition: no segmented group-meta send happened, the scene did not \
         exercise the path ({seen})"
    );
    assert!(
        queue_drops > 0,
        "precondition: the transmitter queue cut nothing, there was nothing to \
         retry ({seen})"
    );
    assert!(
        retries > 0,
        "the queue cut fragments but the node retried none of them: \
         `dropped_frames()` did not grow for the node ({seen})"
    );
    assert!(
        owner_dropped > 0,
        "the node metric mirror of `dropped_frames()` stayed at zero ({seen})"
    );
}
