// SPDX-License-Identifier: Apache-2.0
//! `TEST-TMPDIR-LEFTOVERS`: подметание остатков ПРОШЛЫХ прогонов.
//!
//! Сцена изолированная — сборщик получает корень явным аргументом, поэтому
//! настоящий `/tmp` тест не трогает и от соседних сессий не зависит.
//!
//! Проверяются обе половины сборщика по отдельности, потому что у него их
//! две и живут они из разных мест: **префикс** (что вообще наше) и
//! **отсечка по времени** (что уже мертво). Страж, знающий только одну,
//! отчитался бы зелёным, стерев чужое либо живое.

mod common;

use std::time::{Duration, SystemTime};

use common::{sweep_stale_scene_dirs, tmp_db, TMP_LEFTOVER_TTL};

/// Свой корень под сцену: берём каталог, который `tmp_db` уже сделал
/// безусловно уникальным, и работаем внутри него.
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

    // --- рука 1: отсечка в БУДУЩЕМ ⇒ по времени мертво всё, значит
    // единственный оставшийся различитель — префикс.
    let removed = sweep_stale_scene_dirs(&root, SystemTime::now() + Duration::from_secs(3600));
    assert_eq!(
        removed, 2,
        "сборщик обязан взять ровно два наших входа (каталог и файл), взял {removed}"
    );
    assert!(!stale_dir.exists(), "наш каталог не убран");
    assert!(!stale_file.exists(), "наш файл не убран");
    assert!(foreign_dir.exists(), "стёрт ЧУЖОЙ каталог");
    assert!(foreign_file.exists(), "стёрт ЧУЖОЙ файл");

    // --- рука 2: наши входы на месте, отсечка в ПРОШЛОМ ⇒ ничего не мертво.
    let stale_dir = touch_dir(&root, "min-somescene-1-2-3");
    let stale_file = touch_file(&root, "min-store-sec9-1-2-locked.db");
    let removed = sweep_stale_scene_dirs(&root, SystemTime::now() - Duration::from_secs(3600));
    assert_eq!(
        removed, 0,
        "сборщик взял свежее: отсечка по времени не работает (взял {removed})"
    );
    assert!(stale_dir.exists(), "убран СВЕЖИЙ каталог — улика падения");
    assert!(stale_file.exists(), "убран СВЕЖИЙ файл");

    // Отсечка по умолчанию — сутки: улику сегодняшнего падения сборщик не
    // видит по построению.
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
