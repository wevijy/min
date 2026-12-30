// SPDX-License-Identifier: Apache-2.0
//! The measurement for `IFAC-SEGMENT-CHOSEN-AT-RANDOM`: what the NODE receives on
//! the Android path when `config.toml` has two IFAC segments.
//!
//! The instrument is set on `NodeApi::load_config_reporting` — exactly the
//! function through which the config arrives in `prepare_node` and in
//! `ble_power_mode`. The question is not "does it crash" but "which config arrived": it
//! catches ANY parse error and substitutes it with the default, so the refusal
//! of `load_or_default` does not propagate upward.
//!
//! ⚠️ **The fallback is the same, but it no longer stays silent.** The fork
//! `FFI-CONFIG-ERRORS-SWALLOWED` was decided on 2026-09-01: option 3,
//! "say it in the interface"; fail-closed rejected ("refusing to start
//! at all — may be the wrong fix"). So the default substitution
//! remains, and the third half of the arm requires that on the SAME scene the fact
//! of substitution is visible from outside — via [`NodeApi::config_fallback`].
//! If the message is removed, the arm turns red.
//!
//! **Measurement on the tree of 2026-08-24, 10 runs per state:**
//!
//! | state | `branch` | `delivered_sections` | `ifac` | runs |
//! |---|---|---|---|---|
//! | before `validate_ifac` | `Ok`  | 2 | `on` (segment chosen by a coin toss) | 10/10 |
//! | after              | `Err` | 0 | `off` (all IFAC removed)         | 10/10 |
//!
//! **Contrast with `min-cli` (`main.rs:185`):** there the same refusal goes through
//! `?`, and the node does NOT start. The discriminator was removed by the control on ONE
//! segment —
//! with one config it passes through and the crash happens later, on the missing
//! identity; with two, the crash happens at the config gate. That is,
//! the cure reaches its goal on the CLI and does not reach it on Android.
//!
//! **Why this is not on fire:** such a `config.toml` the app itself cannot produce.
//! `android/app/src/main/kotlin/org/min/android/NodeConfig.kt:38-54`
//! (`toml()`) emits exactly two sections — `[propagation]` and `[transport]`;
//! there is no `[interface.*]` section at all (`grep -c 'interface\.'` = 0), and
//! `write()` (`:57-58`) overwrites the file ENTIRELY via `writeText`.
//! The text is frozen on both sides: `NodeConfigTest.toml_matches_rust_contract`
//! and `min_node::config::tests::android_writer_toml_parses`. Without root,
//! `filesDir` cannot be edited from outside.
use super::*;

/// Scene: two interfaces, both with IFAC enabled.
const TWO_IFAC_SEGMENTS: &str = r#"
[interface.wlan0]
mode = "full"
network_name = "alpha"
passphrase = "SECRET-ALPHA"

[interface.eth0]
mode = "full"
network_name = "bravo"
passphrase = "SECRET-BRAVO"
"#;

#[test]
fn android_load_path_with_two_ifac_segments() {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "min-ffi-two-ifac-{}-{}.toml",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::write(&path, TWO_IFAC_SEGMENTS).expect("write scene");

    // Half 1 — which branch the loader will pick.
    let raw = min_node::config::Config::load_or_default(&path);
    let branch = if raw.is_err() { "Err" } else { "Ok" };

    // Half 2 — what ACTUALLY arrived at the node.
    let (delivered, fallback) = NodeApi::load_config_reporting(&path);
    let sections = delivered.interface.len();
    let ifac = if matches!(delivered.resolve_ifac(), Ok(Some(_))) {
        "on"
    } else {
        "off"
    };

    // The scene note — by the TEXT of the file, not via parsing: `min-ffi` does not
    // pull in `toml`, and adding a dependency for the sake of a measurement is not allowed. The
    // same
    // text is parsed into two IFAC sections by hand in `min-node`
    // (`config::tests::ifac_segments`); here it is recorded that exactly this scene
    // landed on disk.
    let scene_sections = TWO_IFAC_SEGMENTS.matches("[interface.").count();
    let scene_ifac_material = TWO_IFAC_SEGMENTS.matches("network_name = ").count();
    let on_disk = std::fs::read_to_string(&path).expect("read back");
    let _ = std::fs::remove_file(&path);

    // Half 3 — whether the substitution fact is visible from outside (the decision,
    // option 3). Before 2026-09-01 there was nothing to look at here.
    let reported = fallback
        .as_ref()
        .map(|f| f.kind.as_str())
        .unwrap_or("<silent>");

    println!(
        "FFI-ARM branch={branch} delivered_sections={sections} ifac={ifac} \
             reported={reported} \
             scene_sections={scene_sections} scene_ifac_material={scene_ifac_material}"
    );
    assert_eq!(on_disk, TWO_IFAC_SEGMENTS, "the wrong scene landed on disk");
    assert_eq!(scene_sections, 2, "scene must carry two sections");
    assert_eq!(
        scene_ifac_material, 2,
        "both sections must carry IFAC material"
    );

    // One-sided: the chain is asserted exactly in the measured fallback
    // `Err` -> default -> IFAC removed. If someone makes `min-ffi`
    // fail-closed (or returns `warn`+file) — the arm turns red, and the fallback
    // will have to be changed LOOKING AT the measurement, not silently.
    assert_eq!(
        branch, "Err",
        "two IFAC segments must be rejected by the loader"
    );
    assert_eq!(
        sections, 0,
        "Err branch replaces the config with the default — no sections remain"
    );
    assert_eq!(ifac, "off", "measured landing: IFAC removed entirely");
    assert!(
        matches!(delivered.resolve_ifac(), Ok(None)),
        "IFAC context on a substituted default must be None"
    );
    assert_eq!(
        reported, "unsupported",
        "substitution must be reported outward, not only in warn!"
    );
    let fallback = fallback.expect("checked by the line above");
    assert!(
        fallback.path.contains("min-ffi-two-ifac"),
        "message must name the file in question: {}",
        fallback.path
    );
    assert!(
        !fallback.detail.contains("SECRET-"),
        "technical reason must not carry a passphrase: {}",
        fallback.detail
    );
}

/// The red arm of option 3, entirely via the PRODUCTION path: `NodeApi` with this
/// file in `config_dir`, loaded via the production exports
/// (`new` → `load_config`, then `ble_power_mode`), reading via
/// the exported `config_fallback`.
///
/// Asserts the EXECUTION of the transition, not the absence of a crash: four
/// states, two of which must differ, and a CONTROL — a node over
/// a valid config must stay silent. Without a control, "said" is indistinguishable from
/// "shouts always". Before the cure the middle step gave `None`, that is
/// it matched the control.
#[test]
fn the_node_says_out_loud_that_it_ignored_the_config() {
    let broken = scene_dir("broken");
    std::fs::write(broken.join("config.toml"), TWO_IFAC_SEGMENTS).expect("write scene");
    let control = scene_dir("control");
    std::fs::write(control.join("config.toml"), "[transport]\nmode = \"on\"\n")
        .expect("write control");

    let api = NodeApi::new(broken.to_string_lossy().into_owned(), None).expect("NodeApi");
    // Step 1 — the node has not been started yet, but the question "were my
    // settings applied" already has an answer.
    let at_construction = api.config_fallback().map(|f| f.kind);
    // Step 2 — the production export, it re-reads the config itself.
    let _ = api.ble_power_mode();
    let after_load = api.config_fallback().map(|f| f.kind);

    // Step 3 — the user fixed the file, leaving one segment.
    std::fs::write(
        broken.join("config.toml"),
        "[interface.wlan0]\nmode = \"full\"\n",
    )
    .expect("fix scene");
    let _ = api.ble_power_mode();
    let after_fix = api.config_fallback().map(|f| f.kind);

    // Control — a separate node over a valid config.
    let ok_api = NodeApi::new(control.to_string_lossy().into_owned(), None).expect("NodeApi");
    let control_kind = ok_api.config_fallback().map(|f| f.kind);

    let _ = std::fs::remove_dir_all(&broken);
    let _ = std::fs::remove_dir_all(&control);

    println!(
        "FFI-ARM cfg-visible steps=4 at_construction={at_construction:?} \
             after_load={after_load:?} after_fix={after_fix:?} control={control_kind:?}"
    );

    assert_eq!(
        at_construction.as_deref(),
        Some("unsupported"),
        "node started on defaults and must say so outward"
    );
    assert_eq!(
        after_load.as_deref(),
        Some("unsupported"),
        "reloading the same file must give the same answer"
    );
    assert_eq!(
        after_fix, None,
        "a fixed file must clear the message, otherwise the banner stays forever"
    );
    assert_eq!(
        control_kind, None,
        "control: over a valid config the instrument must stay silent"
    );
}

/// The scene directory. A separate one for each state — `NodeApi` holds the path,
/// not the content, and two scenes in one directory would interfere with each other.
fn scene_dir(tag: &str) -> std::path::PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "min-ffi-cfgsay-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("scene dir");
    dir
}
