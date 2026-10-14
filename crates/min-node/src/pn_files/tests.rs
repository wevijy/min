// SPDX-License-Identifier: Apache-2.0
use super::*;

const GIB: u64 = 1 << 30;

fn node() -> PropagationConfig {
    PropagationConfig {
        enabled: true,
        file_quota_bytes: 4 * GIB,
        max_file_bytes: GIB,
        file_disk_reserve_bytes: 2 * GIB,
        ..Default::default()
    }
}

#[test]
fn a_node_that_holds_no_files_refuses_before_size_or_disk() {
    let mut off = node();
    off.enabled = false;
    assert_eq!(admit(&off, 1, 17, Some(100 * GIB)), Err(PnFileRefusal::Off));
    let mut no_quota = node();
    no_quota.file_quota_bytes = 0;
    assert_eq!(
        admit(&no_quota, 1, 17, Some(100 * GIB)),
        Err(PnFileRefusal::Off)
    );
    let mut no_limit = node();
    no_limit.max_file_bytes = 0;
    assert_eq!(
        admit(&no_limit, 1, 17, Some(100 * GIB)),
        Err(PnFileRefusal::Off)
    );
    assert_eq!(
        admit(&node(), 1, 17, Some(100 * GIB)),
        Ok(()),
        "live control"
    );
}

#[test]
fn the_per_file_limit_is_inclusive() {
    assert_eq!(admit(&node(), GIB, GIB + 16, Some(100 * GIB)), Ok(()));
    assert_eq!(
        admit(&node(), GIB + 1, GIB + 17, Some(100 * GIB)),
        Err(PnFileRefusal::TooBig)
    );
}

#[test]
fn the_disk_guard_keeps_the_reserve_whatever_the_quota_says() {
    let sealed = 100;
    let free = 2 * GIB + sealed;
    assert_eq!(
        admit(&node(), 84, sealed, Some(free)),
        Ok(()),
        "exactly the reserve left"
    );
    assert_eq!(
        admit(&node(), 84, sealed, Some(free - 1)),
        Err(PnFileRefusal::Full)
    );
    assert_eq!(
        admit(&node(), 84, sealed, None),
        Err(PnFileRefusal::Full),
        "an unreadable disk is no room"
    );
}

#[test]
fn free_disk_is_read_through_a_missing_directory() {
    let missing = std::env::temp_dir().join("min-pn-files-not-there/deeper");
    assert!(!missing.exists());
    let free = free_disk_bytes(&missing).expect("temp dir's file system reads");
    assert!(free > 0, "a writable temp dir has room: {free}");
}

/// The defaults side by side: a file at the default per-file limit passes,
/// one byte more does not, and the quota counts sealed bytes, so three
/// whole files at the limit fit the default quota and a fourth does not.
#[test]
fn the_default_quota_holds_three_files_at_the_default_limit() {
    use crate::config::{DEFAULT_FILE_QUOTA_BYTES, DEFAULT_MAX_FILE_BYTES};
    use min_crypto::file_seal::{sealed_len, FILE_CHUNK_LEN};
    let defaults = PropagationConfig {
        enabled: true,
        ..Default::default()
    };
    let at_limit = sealed_len(DEFAULT_MAX_FILE_BYTES, FILE_CHUNK_LEN);
    let free = Some(100 * GIB);
    assert_eq!(
        admit(&defaults, DEFAULT_MAX_FILE_BYTES, at_limit, free),
        Ok(())
    );
    assert_eq!(
        admit(&defaults, DEFAULT_MAX_FILE_BYTES + 1, at_limit + 1, free),
        Err(PnFileRefusal::TooBig)
    );
    assert!(3 * at_limit <= DEFAULT_FILE_QUOTA_BYTES);
    assert!(4 * at_limit > DEFAULT_FILE_QUOTA_BYTES);
}
