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
        "сборщик обязан взять ровно два наших входа (каталог и файл), взял {removed}"
    );
    assert!(!stale_dir.exists(), "наш каталог не убран");
    assert!(!stale_file.exists(), "наш файл не убран");
    assert!(foreign_dir.exists(), "стёрт ЧУЖОЙ каталог");
    assert!(foreign_file.exists(), "стёрт ЧУЖОЙ файл");

    // --- arm 2: our entries in place, cutoff in the PAST ⇒ nothing is dead.
    let stale_dir = touch_dir(&root, "min-somescene-1-2-3");
    let stale_file = touch_file(&root, "min-store-sec9-1-2-locked.db");
    let removed = sweep_stale_scene_dirs(&root, SystemTime::now() - Duration::from_secs(3600));
    assert_eq!(
        removed, 0,
        "сборщик взял свежее: отсечка по времени не работает (взял {removed})"
    );
    assert!(stale_dir.exists(), "убран СВЕЖИЙ каталог — улика падения");
    assert!(stale_file.exists(), "убран СВЕЖИЙ файл");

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
        "уборка не имеет права ронять зелёный тест"
    );
}
