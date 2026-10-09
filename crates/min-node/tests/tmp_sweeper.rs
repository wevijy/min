// SPDX-License-Identifier: Apache-2.0
//! `TEST-TMPDIR-LEFTOVERS`: sweeping leftovers of PAST runs.
//!
//! The scene is isolated — the sweeper receives the root as an explicit argument, so
//! the test never touches the real `/tmp` and does not depend on neighboring sessions.
//!
//! Both halves of the sweeper are checked separately, because it has them
//! two, and they come from different places: **prefix** (what is ours at all) and
//! **time cutoff** (what is already dead). A guard that knows only one,
//! would report green after erasing a foreign or a live entry.

mod common;

use std::time::{Duration, SystemTime};

use common::{sweep_stale_scene_dirs, tmp_db, TMP_LEFTOVER_TTL};

/// Own root for the scene: take a directory that `tmp_db` already made
/// unconditionally unique, and work inside it.
fn scratch_root() -> std::path::PathBuf {
    let db = tmp_db("sweeper");
    db.parent().unwrap().to_path_buf()
}

fn touch_dir(root: &std::path::Path, name: &str) -> std::path::PathBuf {
    let p = root.join(name);
    std::fs::create_dir_all(p.join("nested")).unwrap();
    std::fs::write(p.join("nested").join("messages.db"), b"x").unwrap();
    p
}

fn touch_file(root: &std::path::Path, name: &str) -> std::path::PathBuf {
    let p = root.join(name);
    std::fs::write(&p, b"x").unwrap();
    p
}

#[test]
fn sweeper_takes_our_stale_entries_and_leaves_everything_else() {
    let root = scratch_root();

    let stale_dir = touch_dir(&root, "min-somescene-1-2-3");
    let stale_file = touch_file(&root, "min-store-sec9-1-2-locked.db");
    let foreign_dir = touch_dir(&root, "systemd-private-something");
    let foreign_file = touch_file(&root, "unrelated.db");

    // --- arm 1: cutoff in the FUTURE ⇒ everything is dead by time, so
    // the only remaining discriminator is the prefix.
    let removed = sweep_stale_scene_dirs(&root, SystemTime::now() + Duration::from_secs(3600));
    assert_eq!(
        removed, 2,
        "the sweeper must take exactly our two entries (directory and file), it took {removed}"
    );
    assert!(!stale_dir.exists(), "our directory was not removed");
    assert!(!stale_file.exists(), "our file was not removed");
    assert!(foreign_dir.exists(), "a FOREIGN directory was erased");
    assert!(foreign_file.exists(), "a FOREIGN file was erased");

    // --- arm 2: our entries in place, cutoff in the PAST ⇒ nothing is dead.
    let stale_dir = touch_dir(&root, "min-somescene-1-2-3");
    let stale_file = touch_file(&root, "min-store-sec9-1-2-locked.db");
    let removed = sweep_stale_scene_dirs(&root, SystemTime::now() - Duration::from_secs(3600));
    assert_eq!(
        removed, 0,
        "the sweeper took a fresh entry: the time cutoff does not work (took {removed})"
    );
    assert!(
        stale_dir.exists(),
        "a FRESH directory was removed — a clue to the failure"
    );
    assert!(stale_file.exists(), "a FRESH file was removed");

    // The default cutoff is one day: the sweeper does not see the evidence of
    // today's failure by construction.
    assert_eq!(TMP_LEFTOVER_TTL, Duration::from_secs(24 * 60 * 60));

    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn sweeper_survives_a_root_that_is_not_there() {
    let root = scratch_root();
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(
        sweep_stale_scene_dirs(&root, SystemTime::now()),
        0,
        "the cleanup must not be allowed to fail a green test"
    );
}
