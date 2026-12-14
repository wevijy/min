// SPDX-License-Identifier: Apache-2.0
//! TASK-745: a scene's break is heard as late as the field hears it.
use crate::runner::{run_once, RunOnceArgs, TraceLevel};
use crate::scenario_file::load_scenario_str;
use crate::trace::TraceEvent;

/// When the scene cuts its edge.
const CUT_MS: u64 = 10_000;

/// Two nodes, one edge over `medium` (a `[medium]` block, or none for the
/// TCP default); `cut` at [`CUT_MS`] (`link_down` of the edge, or
/// `node_offline` of node 1) and, if `back_ms` is set, the edge raised
/// again then.
fn scene(medium: &str, cut: &str, back_ms: Option<u64>) -> String {
    let back = back_ms.map_or_else(String::new, |at| {
        format!("[[schedule]]\nat_ms = {at}\naction = \"link_up\"\na = 0\nb = 1\n")
    });
    format!(
        r#"
schema_version = 1
name = "detection"
seed = 1
nodes = 2
duration_ms = 60000

[topology]
kind = "line"

[link]
preset = "tcp_lan"

{medium}
[workload]
kind = "none"

[[schedule]]
at_ms = {CUT_MS}
{cut}

{back}
"#
    )
}

/// The scene's `link_down` trace moments: when the ends heard the break.
async fn heard_at(text: &str) -> Vec<u64> {
    let loaded = load_scenario_str(text).expect("scene parses");
    let out = run_once(RunOnceArgs {
        loaded: &loaded,
        trace: TraceLevel::Events,
    })
    .await
    .expect("scene runs");
    out.trace
        .iter()
        .filter(|r| matches!(r.event, TraceEvent::LinkDown { .. }))
        .map(|r| r.t)
        .collect()
}

/// TASK-745 (decision): a cut edge is heard after its interface's
/// detection delay, not at once: TCP after the write timeout, AutoInterface
/// after its peering timeout, BLE after the supervision timeout. Until then
/// a node sends into the edge and loses what it sends. An edge back within
/// the delay was never heard to go.
#[tokio::test(start_paused = true)]
async fn a_drop_is_detected_after_its_interface_delay() {
    const LINK_DOWN: &str = "action = \"link_down\"\na = 0\nb = 1";
    const AUTO: &str = "[medium]\npreset = \"wifi_adhoc\"\nedge_kind = \"auto\"\n";
    let mut heard = Vec::new();
    for (kind, medium) in [
        ("tcp", ""),
        ("auto", AUTO),
        ("ble", "[medium]\npreset = \"ble\"\nedge_kind = \"ble\"\n"),
    ] {
        heard.push((kind, heard_at(&scene(medium, LINK_DOWN, None)).await));
    }
    let offline = heard_at(&scene(AUTO, "action = \"node_offline\"\nnode = 1", None)).await;
    heard.push(("auto, node offline", offline));
    let back = heard_at(&scene(AUTO, LINK_DOWN, Some(CUT_MS + 5_000))).await;
    heard.push(("auto, back after 5 s", back));
    assert_eq!(
        heard,
        vec![
            ("tcp", vec![CUT_MS + 30_000]),
            ("auto", vec![CUT_MS + 22_000]),
            ("ble", vec![CUT_MS + 5_000]),
            ("auto, node offline", vec![CUT_MS + 22_000]),
            ("auto, back after 5 s", vec![]),
        ],
        "(interface, link_down heard at ms)"
    );
}
