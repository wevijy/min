// SPDX-License-Identifier: Apache-2.0
use super::*;

/// `FFI-RELEASE-LOGS-TO-LOGCAT`: the release build puts no level at all into logcat.
/// Both branches are checked explicitly — `cfg!(debug_assertions)`
/// under `cargo test` is always `true`, so the inline `if` in
/// `init_android_tracing` would be untestable by any host test.
#[test]
fn release_default_filter_is_off() {
    assert_eq!(
        android_log_filter_default(false),
        "off",
        "release default must silence logcat entirely"
    );
}

/// Scene check: the dev branch is NOT silenced — otherwise the test above would pass
/// on a constant that is the same for both builds.
#[test]
fn dev_default_filter_keeps_discovery_diagnostics() {
    let dev = android_log_filter_default(true);
    assert!(
        dev.contains("min_transport=debug") && dev.contains("min_node=debug"),
        "dev default lost discovery diagnostics: {dev}"
    );
    assert_ne!(
        dev,
        android_log_filter_default(false),
        "branches must differ"
    );
}
