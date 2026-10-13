// SPDX-License-Identifier: Apache-2.0
//! `NODE-CONFIG-ERRORS-UNTYPED`: can the CALLING side tell apart
//! an everyday typo in `config.toml` from a config that asks for
//! something unsupported — by the VALUE of the error, not by a substring of its text.
//!
//! The discriminator is needed BEFORE the fork `FFI-CONFIG-ERRORS-SWALLOWED`:
//! fail-closed on all errors immediately runs into "an everyday typo must not
//! block the node from starting", while `warn`+default leaves the measured
//! regression (`ifac_two_segment_android_path_tests`). This arm does NOT
//! decide the fork and does NOT touch the fallback: it shows exactly what there
//! now is to decide it with.
//!
//! The instrument is set on `NodeApi::config_error_kind` — the same function through
//! which the production `load_config_reporting` prints `kind` in `warn!`, and
//! puts it into [`ConfigFallback::kind`] for the screen. That is,
//! the arm measures the production parse, not its own copy of `match`.
use super::*;
use min_node::config::ConfigError;

/// Input 1 — **a typo**: the section is named `[trasnport]`. The file is valid
/// TOML, but `deny_unknown_fields` rejects it: exactly an everyday slip
/// of the fingers, because of which the node is not obliged to refuse to start.
const TYPO_SCENE: &str = "[trasnport]\nmode = \"on\"\n";

/// Input 2 — **unsupported**: two IFAC segments. Not a single typo,
/// the file parses in full, but asks for what the node cannot do
/// (`Config::validate_ifac`, `3c56ab7`).
const UNSUPPORTED_SCENE: &str = r#"
[interface.wlan0]
mode = "full"
network_name = "alpha"

[interface.eth0]
mode = "full"
network_name = "bravo"
"#;

/// Control — a valid config. Without it, "both inputs gave Err" is not distinguishable
/// from a broken instrument (for example a miss by path: a nonexistent path
/// `load_or_default` returns `Ok(default)`).
const VALID_SCENE: &str = "[transport]\nmode = \"on\"\n";

fn write_scene(tag: &str, body: &str) -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "min-ffi-cfgkind-{tag}-{}-{}.toml",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::write(&path, body).expect("write scene");
    path
}

/// Run the scene through the production loader and classify it with the production
/// discriminator. `Ok` is returned as `"ok"`, so that the control is counted by the same
/// counter as the refusals.
fn kind_of(tag: &str, body: &str) -> &'static str {
    let path = write_scene(tag, body);
    let loaded = min_node::config::Config::load_or_default(&path);
    let _ = std::fs::remove_file(&path);
    match loaded {
        Ok(_) => "ok",
        Err(e) => NodeApi::config_error_kind(&e),
    }
}

#[test]
fn caller_tells_typo_from_unsupported() {
    let typo = kind_of("typo", TYPO_SCENE);
    let unsupported = kind_of("unsupported", UNSUPPORTED_SCENE);
    let control = kind_of("valid", VALID_SCENE);

    println!("ARM cfg-kind scenes=3 typo={typo} unsupported={unsupported} control={control}");

    assert_eq!(control, "ok", "control: a valid config must load");
    assert_eq!(typo, "malformed", "typo in the file");
    assert_eq!(
        unsupported, "unsupported",
        "the file asks for something the node cannot do"
    );
    assert_ne!(
        typo, unsupported,
        "no discriminator: two different cases are indistinguishable to the caller"
    );
}

/// The discriminator must work by VALUE, not by text. The arm takes
/// the variant directly: changing the wording of the message does not affect it.
#[test]
fn discriminator_is_the_variant_not_the_text() {
    let path = write_scene("variant", UNSUPPORTED_SCENE);
    let err = min_node::config::Config::load_or_default(&path)
        .expect_err("two IFAC segments must be rejected");
    let _ = std::fs::remove_file(&path);

    let matched = matches!(err, ConfigError::Unsupported { .. });
    println!("ARM cfg-kind variant matched={matched}");
    assert!(
        matched,
        "variant `Unsupported` does not reach the caller: {err}"
    );
}
