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
