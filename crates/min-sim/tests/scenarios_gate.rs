// SPDX-License-Identifier: Apache-2.0
//! Gate over the whole scene set: properties that must hold for EVERY file in
//! `scenarios/`, not only for the one someone looked at.
//!
//! Introduced 2026-08-02 (`SIM-RADIO-WITHOUT-MEDIUM`). The concrete reason: four
//! of the five radio scenes were run **without a `[medium]` section**, i.e. on a
//! channel with an infinite air — no airtime, no CSMA, no collisions, no queue of the
//! transmitter. Among them `announce_storm_lora`, whose own question is phrased as
//! "offered utilization of the radio channel vs N" (it cannot be answered physically
//! without an air model), and `ble_secure_1_1`, on which the headline figure
//! `SIM-FIND-13-S4` was taken.
//!
//! The warning mechanism DID work: `run_scenario` printed "radio-
//! preset without a [medium] section — capacity figures are unreliable" on each such
//! run. But it printed to stderr, while the measurements were taken from stdout, and the warning
//! was never read once in the whole track. Hence the rule: a property of the set is guarded by
//! a test, not by a message.

use std::fs;
use std::path::PathBuf;

use min_sim::load_scenario_str;

/// All `scenarios/*.toml` together with their contents.
fn all_scenarios() -> Vec<(String, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("scenarios");
    let mut out: Vec<(String, String)> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "toml"))
        .map(|p| {
            let name = p
                .file_stem()
                .expect("name present")
                .to_string_lossy()
                .into_owned();
            (name, fs::read_to_string(&p).expect("scene is readable"))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(
        !out.is_empty(),
        "scene directory is empty — the test guards nothing"
    );
    out
}

/// A radio scene without `[medium]` measures the capacity of a channel that does not exist.
#[test]
fn every_radio_scenario_declares_a_medium() {
    let offenders: Vec<String> = all_scenarios()
        .into_iter()
        .filter_map(|(name, text)| {
            let loaded = load_scenario_str(&text)
                .unwrap_or_else(|e| panic!("scene {name} does not parse: {e}"));
            (loaded.is_radio_scene() && loaded.scenario.medium.is_none()).then_some(name)
        })
        .collect();
    assert!(
        offenders.is_empty(),
        "radio preset without a [medium] section — airtime in the model is infinite, and any \
         busy/collision/queue figures from these scenes are unreliable: {offenders:?}. \
         Either add [medium] (preset = ble|wifi_adhoc|lora), or change \
         the link preset to a wired one, if the scene is really not about radio."
    );
}

/// The reverse side of the same gate: the predicate itself must select someone.
/// If `is_radio` ever becomes always-false, the test above passes on an empty
/// set and turns into decoration — exactly the failure because of which the
/// warning in stderr saved nobody.
#[test]
fn the_radio_predicate_actually_selects_something() {
    let (radio, wired): (Vec<_>, Vec<_>) = all_scenarios()
        .into_iter()
        .map(|(name, text)| {
            let loaded = load_scenario_str(&text).expect("scene parses");
            (name, loaded.is_radio_scene())
        })
        .partition(|(_, radio)| *radio);
    assert!(
        !radio.is_empty(),
        "no scene is recognised as radio — the is_radio predicate is broken, \
         and the gate above checks emptiness"
    );
    assert!(
        !wired.is_empty(),
        "ALL scenes are recognised as radio — the is_radio predicate lost its discriminating \
         power (wired tcp_lan/tcp_wan must not fall into it)"
    );
}

/// A geometric scene WITHOUT `[radio.link]` — a hole the set does not
/// show (`SIM-SCENARIOS-GATE-BLIND-TO-MISSING-RADIO-LINK`).
///
/// With `topology.kind = "positions"` `default_link` is overwritten by
/// `radio.link`, which is `#[serde(default)]`: without the section it resolves to
/// [`min_sim::LinkModel::ideal`] — `bandwidth_bps = u64::MAX`,
/// `mtu_policy = Drop`. The predicate `Fragment || bandwidth_bps <= 1_000_000`
/// is false on it ⇒ the scene was exempt from the `[medium]` requirement, and the
/// runner's warning (under the same predicate) stayed silent.
///
/// Instrument of the finding: the trial scene got all edges with `bandwidth_bps` and
/// `mtu` = `u64::MAX` and `latency_ms = 0`, `medium` was absent from `summary.json`,
/// no warning was printed — although the distance losses
/// applied (p = 0.053 / 0.183). So the scene **by its numbers looked like real radio**
/// and produced capacity figures (delivery 0.450, p95 8250 ms) on a channel with
/// infinite bandwidth.
///
/// The scene lives in the test, not in `scenarios/`, because there is no point putting such a
/// scene in the tree: its only job is to turn red if the predicate stops seeing it again.
/// The second test of the gate does not catch it either — it checks the non-emptiness of the
/// parts of the partition over the PRESENT set.
#[test]
fn a_geometric_scene_without_radio_link_is_still_a_radio_scene() {
    const GEOMETRIC_WITHOUT_LINK: &str = r#"
schema_version = 1
name = "geo_without_radio_link"
seed = 1
nodes = 6
duration_ms = 1000

[topology]
kind = "positions"

[radio]
max_range_m = 30.0
layout = "uniform_disc"
radius_m = 20.0
"#;
    let loaded = load_scenario_str(GEOMETRIC_WITHOUT_LINK).expect("scene parses");

    // Execution evidence: the path that produces the hole is really taken —
    // `[radio.link]` is absent, and default_link became an ideal channel.
    assert!(
        loaded.positions.is_some(),
        "the scene must be geometric, otherwise the test guards the wrong path"
    );
    assert!(
        !loaded.scenario.default_link.is_radio(),
        "the predicate on the link must be FALSE — that is the gap; if it became \
         true, `[radio.link]` stopped being `serde(default)`, and the finding \
         must be re-read"
    );
    assert_eq!(loaded.scenario.medium, None, "the scene has no [medium]");

    assert!(
        loaded.is_radio_scene(),
        "the scene declares [radio], i.e. measures radio: without [medium] the air in \
         the model is infinite, and the capacity figures are unreliable — the gate must \
         see it"
    );

    // Discriminating power of the second half of the predicate: a wired scene without
    // `[radio]` does not become a radio scene.
    const WIRED: &str = r#"
schema_version = 1
name = "wired"
seed = 1
nodes = 2
duration_ms = 1000

[topology]
kind = "line"

[link]
preset = "tcp_lan"
"#;
    let wired = load_scenario_str(WIRED).expect("scene parses");
    assert!(!wired.is_radio_scene(), "tcp_lan cannot be radio");
}

/// TASK-742: every scene whose workload sends delivers something on its
/// default arm. Since TASK-592 a node sends no personal announce and answers
/// on no permanent address unless the scene says so, so a scene that names
/// neither the keys nor `known_peers` measured strangers who never meet:
/// `life_*` and `ble_sparse` delivered 0 on 30 seeds of 30 while their
/// comments quoted numbers from other code. Seeds [`FIRST_SEEDS`] until one
/// delivers, the whole scene; scenes that declare
/// `delivery_is_metric = false` are out.
/// Execution note: the count of scenes run is asserted.
///
/// [`KNOWN_ZERO`] names the scenes that deliver 0 for another reason, each
/// with its reason; the guard fails as well when a named scene delivers
/// again, so the list cannot go stale.
#[tokio::test(start_paused = true)]
async fn every_campaign_scene_delivers() {
    use min_sim::{run_once, RunOnceArgs, TraceLevel, Workload};
    let mut zero = Vec::new();
    let mut known_and_delivers = Vec::new();
    let mut ran = 0;
    for (name, text) in all_scenarios() {
        let mut loaded = load_scenario_str(&text).expect("scene parses");
        let Workload::Uniform { .. } = loaded.scenario.workload else {
            continue;
        };
        if !loaded.scenario.delivery_is_metric {
            continue;
        }
        // Runs are not deterministic from run to run (`life_train` seed 1
        // gave 0 and 12 of 48), so a scene has up to three seeds to deliver.
        let (mut sent, mut delivered) = (0, 0);
        for seed in FIRST_SEEDS {
            loaded.scenario.seed = seed;
            let out = run_once(RunOnceArgs {
                loaded: &loaded,
                trace: TraceLevel::Off,
            })
            .await
            .unwrap_or_else(|e| panic!("scene {name} does not run: {e}"));
            let e2e = out.summary.e2e.expect("workload set");
            sent += e2e.sent;
            delivered += e2e.delivered;
            if delivered > 0 {
                break;
            }
        }
        let known = KNOWN_ZERO.iter().any(|(n, _)| *n == name);
        if delivered == 0 && !known {
            zero.push(format!("{name} (sent {sent})"));
        }
        if delivered > 0 && known {
            known_and_delivers.push(name);
        }
        ran += 1;
    }
    assert!(ran >= 20, "execution note: {ran} scenes ran");
    assert!(
        zero.is_empty(),
        "scenes that deliver nothing on their default arm: {zero:?}. Give the \
         nodes a way to meet: `personal_announce = true` and \
         `answers_permanent = true` in [node_config], or `known_peers`"
    );
    assert!(
        known_and_delivers.is_empty(),
        "named in KNOWN_ZERO but delivering: {known_and_delivers:?}; take them off the list"
    );
}

/// The seeds [`every_campaign_scene_delivers`] tries, in order.
const FIRST_SEEDS: std::ops::RangeInclusive<u64> = 1..=3;

/// Scenes that deliver 0 on their default arm for a reason of their own,
/// not for strangers that never meet.
const KNOWN_ZERO: &[(&str, &str)] = &[(
    "prop_peer_sync_transit",
    "TASK-742 finding: the envelope reaches both peer nodes (stored at 1 \
     and 3) and never R(4), 5 seeds of 5; delivered 1 in 30 of 30 on \
     2026-09-21 (TASK-110). No test pinned the positive arm.",
)];

/// TASK-742 measurement bench, run by hand: `SCENE=<file stem>` and
/// `SEEDS=<n>` (default 10), seeds `1..=n` on the scene's default arm; prints
/// each seed's delivery and the median with its quartiles.
/// `cargo nextest run --workspace --no-capture --run-ignored only -E 'package(min-sim) & test(measure_scene_delivery)'`
#[tokio::test(start_paused = true)]
#[ignore = "measurement bench, prints"]
#[allow(clippy::print_stdout)]
async fn measure_scene_delivery() {
    use min_sim::{run_once, RunOnceArgs, TraceLevel};
    let name = std::env::var("SCENE").expect("SCENE=<file stem>");
    let seeds: u64 = std::env::var("SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("scenarios")
        .join(format!("{name}.toml"));
    let text = fs::read_to_string(&path).expect("scene file");
    let mut ratios = Vec::new();
    for seed in 1..=seeds {
        let mut loaded = load_scenario_str(&text).expect("scene parses");
        loaded.scenario.seed = seed;
        let out = run_once(RunOnceArgs {
            loaded: &loaded,
            trace: TraceLevel::Off,
        })
        .await
        .expect("scene runs");
        let e2e = out.summary.e2e.expect("workload set");
        let lat = e2e.latency.map(|l| (l.p50_ms, l.p95_ms));
        println!(
            "{name} seed {seed}: delivery {:.3} ({} of {}), failed {}, p50/p95 ms {lat:?}",
            e2e.delivery_ratio, e2e.delivered, e2e.sent, e2e.failed
        );
        ratios.push(e2e.delivery_ratio);
    }
    ratios.sort_by(f64::total_cmp);
    let q = |f: f64| ratios[((ratios.len() - 1) as f64 * f).round() as usize];
    println!(
        "{name}: {seeds} seeds, delivery median {:.3} [q1 {:.3} .. q3 {:.3}], min {:.3}, max {:.3}",
        q(0.5),
        q(0.25),
        q(0.75),
        ratios[0],
        ratios[ratios.len() - 1]
    );
}
