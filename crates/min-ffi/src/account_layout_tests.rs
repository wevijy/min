// SPDX-License-Identifier: Apache-2.0
//! TASK-699: the identity files live in the account directory, so a restore
//! swaps one directory as a whole; an account on the earlier layout
//! (`<hashed stem>.identity` and `.seed` in `config_dir`) is moved in on its
//! first use. A crash anywhere in either leaves one whole account.
use super::*;
use std::collections::BTreeMap;
use std::path::Path;

const NAME: &str = "alice";
const DEK: [u8; 32] = [0x3C; 32];
/// The account a restore replaces.
const OLD_ENTROPY: [u8; mnemonic::PHRASE_ENTROPY_LEN] = [0x51; mnemonic::PHRASE_ENTROPY_LEN];
/// The account in the copy.
const NEW_ENTROPY: [u8; mnemonic::PHRASE_ENTROPY_LEN] = [0x29; mnemonic::PHRASE_ENTROPY_LEN];
const OLD_PREKEYS: &[u8] = b"old prekeys";

fn scene_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-account-layout-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("scene dir");
    dir
}

/// The bytes of a current store keyed with [`DEK`] that says which side it
/// is in a table of its own.
fn db_of_side(scratch: &Path, side: &str) -> Vec<u8> {
    let path = scratch.join(format!("source-{side}.db"));
    let store = min_store::Store::open(&path, Some(DEK)).expect("create");
    store
        .test_execute_batch(&format!(
            "CREATE TABLE side_marker (side TEXT); INSERT INTO side_marker VALUES ('{side}');"
        ))
        .expect("mark the side");
    drop(store);
    min_store::db_snapshot_bytes(&path, Some(&DEK)).expect("snapshot")
}

fn content(entropy: &[u8; mnemonic::PHRASE_ENTROPY_LEN], db: Vec<u8>) -> BackupContent {
    let (sign_seed, enc_seed) = mnemonic::derive_seeds(entropy);
    let id = PrivateIdentity::from_seeds(sign_seed, enc_seed);
    BackupContent {
        identity: build_identity_info(NAME, &id, None).expect("identity info"),
        name: NAME.into(),
        dek: DEK.to_vec(),
        entropy: entropy.to_vec(),
        db,
    }
}

fn identity_hash(entropy: &[u8; mnemonic::PHRASE_ENTROPY_LEN]) -> [u8; ADDRESS_LEN] {
    let (sign_seed, enc_seed) = mnemonic::derive_seeds(entropy);
    PrivateIdentity::from_seeds(sign_seed, enc_seed).hash()
}

/// Every entry under `dir` by its relative path, with the SHA-256 of a
/// file's bytes; a directory maps to an empty string.
fn tree(dir: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).expect("read dir") {
            let path = entry.expect("dir entry").path();
            let rel = path
                .strip_prefix(root)
                .expect("under root")
                .to_string_lossy()
                .into_owned();
            if path.is_dir() {
                out.insert(rel, String::new());
                walk(root, &path, out);
            } else {
                let bytes = std::fs::read(&path).expect("read file");
                out.insert(rel, hex::encode(Sha256::digest(&bytes)));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// Where the earlier layout kept the identity files of [`NAME`].
fn old_layout_paths(config: &Path) -> (PathBuf, PathBuf) {
    let stem = hashed_stem(&name_salt(config).expect("salt"), NAME);
    (
        config.join(format!("{stem}.{IDENTITY_EXT}")),
        config.join(format!("{stem}.{SEED_EXT}")),
    )
}

/// Put the identity files of [`NAME`] back where a build before TASK-699
/// kept them, dropping an account directory that is left empty, as such a
/// build would have left it.
fn to_old_layout(config: &Path) {
    let (old_id, old_seed) = old_layout_paths(config);
    let dir = config.join(NAME);
    for (file, old) in [
        (ACCOUNT_IDENTITY_FILE, &old_id),
        (ACCOUNT_SEED_FILE, &old_seed),
    ] {
        if dir.join(file).exists() {
            std::fs::rename(dir.join(file), old).expect("to the old layout");
        }
    }
    if std::fs::read_dir(&dir).is_ok_and(|mut d| d.next().is_none()) {
        std::fs::remove_dir(&dir).expect("drop the empty account dir");
    }
    assert!(
        old_id.is_file() && old_seed.is_file(),
        "the scene: the identity files are on the old layout"
    );
}

/// What a crashed restore or migration may leave in `config`.
fn leftovers(config: &Path) -> Vec<String> {
    std::fs::read_dir(config)
        .expect("config")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| {
            [
                RESTORE_STAGED_EXT,
                RESTORE_REPLACED_EXT,
                RESTORE_DISCARDED_EXT,
            ]
            .iter()
            .any(|ext| n.ends_with(&format!(".{ext}")))
        })
        .collect()
}

/// A crash: unwinds without running any cleanup the code would run on an
/// error, and without the panic hook's noise.
struct Crash;

/// The account the swap replaces, under `config`: a restore of the old
/// copy, a sidecar a running node keeps beside its database and, on
/// `old_layout`, the identity files where earlier builds kept them.
fn old_account(config: &Path, scratch: &Path, old_layout: bool) {
    let old = content(&OLD_ENTROPY, db_of_side(scratch, "old"));
    apply_restore(&config.to_string_lossy(), &old, false, |_, _| Ok(())).expect("old account");
    let db_path = config.join(NAME).join(STORE_DB_FILE);
    std::fs::write(
        min_store::own_prekeys::own_prekeys_path_for(&db_path),
        OLD_PREKEYS,
    )
    .expect("prekeys");
    if old_layout {
        to_old_layout(config);
    }
}

/// Restore the new copy over the account under `config`, crashing right
/// after the `cut`-th step that changes the disk (never with `None`).
/// Returns the steps that ran, in order.
fn restore_cut(config: &Path, scratch: &Path, cut: Option<usize>) -> Vec<LayoutStep> {
    let new = content(&NEW_ENTROPY, db_of_side(scratch, "new"));
    let mut steps = Vec::new();
    let mut changes = 0;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        apply_restore_with(
            &config.to_string_lossy(),
            &new,
            true,
            |_, _| Ok(()),
            &mut |step| {
                steps.push(step.clone());
                if step.changes_disk() {
                    changes += 1;
                    if Some(changes) == cut {
                        std::panic::resume_unwind(Box::new(Crash));
                    }
                }
            },
        )
    }));
    match (cut, outcome) {
        (None, Ok(done)) => {
            done.expect("the uncut restore");
        }
        (Some(_), Err(crash)) if crash.is::<Crash>() => {}
        (cut, other) => panic!("cut {cut:?}: the restore ended with {other:?}"),
    }
    steps
}

/// What a node start finds under `config`: the side its identity, its seed
/// and its database come from, and whether the sidecar is still there.
fn start_and_read(config: &Path) -> Result<(String, String, String, bool), FfiError> {
    let side_of_hash = |hash: [u8; ADDRESS_LEN]| {
        if hash == identity_hash(&OLD_ENTROPY) {
            "old"
        } else if hash == identity_hash(&NEW_ENTROPY) {
            "new"
        } else {
            "a third"
        }
        .to_string()
    };
    let api = NodeApi::new(config.to_string_lossy().into_owned(), Some(DEK.to_vec()))?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let (me, store, _) = rt.block_on(api.prepare_node(NAME))?;
    let id_side = side_of_hash(me.hash());
    let db_side = store
        .test_query_rows("SELECT side FROM side_marker")
        .map_err(FfiError::from)?
        .concat()
        .concat();
    drop(store);
    let phrase = api.identity_mnemonic(NAME.into())?;
    let seed_side = if phrase == mnemonic::entropy_to_phrase(&OLD_ENTROPY) {
        "old"
    } else if phrase == mnemonic::entropy_to_phrase(&NEW_ENTROPY) {
        "new"
    } else {
        "a third"
    }
    .to_string();
    let db_path = api.store_path(NAME)?;
    let prekeys = std::fs::read(min_store::own_prekeys::own_prekeys_path_for(&db_path))
        .is_ok_and(|bytes| bytes == OLD_PREKEYS);
    drop(api);
    Ok((id_side, seed_side, db_side, prekeys))
}

/// TASK-699 AC#2: a restore crashed right after any step that changes the
/// disk, the next node start finds one whole account, the old or the new:
/// its identity, seed and database from one side, the sidecar kept, and
/// nothing of the restore left beside it. The steps are enumerated by an
/// uncut run; every one of them is cut once, over an account on the
/// current layout and over one on the layout before TASK-699.
#[test]
#[allow(clippy::print_stderr)] // the count of cuts is the proof they ran, printed on green too
fn a_restore_cut_at_any_step_leaves_one_whole_account() {
    let mut wrong = Vec::new();
    let mut ends = BTreeMap::<String, usize>::new();
    let mut exercised = 0;
    for old_layout in [false, true] {
        let layout = if old_layout {
            "old layout"
        } else {
            "current layout"
        };
        let enumerate = scene_dir("cut-count");
        let (config, scratch) = (enumerate.join("config"), enumerate.join("scratch"));
        std::fs::create_dir_all(&scratch).expect("scratch");
        old_account(&config, &scratch, old_layout);
        let steps: Vec<LayoutStep> = restore_cut(&config, &scratch, None)
            .into_iter()
            .filter(LayoutStep::changes_disk)
            .collect();
        let uncut = start_and_read(&config);
        let _ = std::fs::remove_dir_all(&enumerate);
        match uncut {
            Ok((id, seed, db, true)) if [&id, &seed, &db] == ["new"; 3] => {}
            other => wrong.push(format!("{layout}, uncut: {other:?}")),
        }

        for (k, step) in steps.iter().enumerate() {
            let dir = scene_dir("cut");
            let (config, scratch) = (dir.join("config"), dir.join("scratch"));
            std::fs::create_dir_all(&scratch).expect("scratch");
            old_account(&config, &scratch, old_layout);
            restore_cut(&config, &scratch, Some(k + 1));
            exercised += 1;
            let found = start_and_read(&config);
            let left = leftovers(&config);
            let _ = std::fs::remove_dir_all(&dir);
            let at = format!("{layout}, cut {}/{} after {step:?}", k + 1, steps.len());
            match found {
                Ok((id, seed, db, true)) if id == seed && seed == db && left.is_empty() => {
                    *ends.entry(format!("{layout}: {id}")).or_default() += 1;
                }
                other => wrong.push(format!("{at}: {other:?}, left {left:?}")),
            }
        }
    }
    eprintln!("cuts exercised: {exercised}, whole accounts found: {ends:?}");
    assert!(
        wrong.is_empty(),
        "{} of {exercised} cuts (and the uncut controls) leave no whole account:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    for side in [
        "current layout: old",
        "current layout: new",
        "old layout: old",
        "old layout: new",
    ] {
        assert!(
            ends.get(side).is_some_and(|n| *n > 0),
            "no cut ended on {side}: {ends:?}"
        );
    }
}

/// TASK-699 point 3: every step of a restore that changes the disk is made
/// durable before the next one: an fsync of each directory whose entries
/// it changed follows it. Checked on a restore over an account on each
/// layout, so the migration's steps are in it too.
#[test]
fn every_step_of_a_restore_is_fsynced_before_the_next() {
    let mut wrong = Vec::new();
    let mut checked = 0;
    for old_layout in [false, true] {
        let dir = scene_dir("fsync");
        let (config, scratch) = (dir.join("config"), dir.join("scratch"));
        std::fs::create_dir_all(&scratch).expect("scratch");
        old_account(&config, &scratch, old_layout);
        let steps = restore_cut(&config, &scratch, None);
        let _ = std::fs::remove_dir_all(&dir);
        for (i, step) in steps.iter().enumerate() {
            let parent = |p: &PathBuf| p.parent().expect("parent").to_path_buf();
            let mut touched = match step {
                LayoutStep::Renamed(from, to) => vec![parent(from), parent(to)],
                LayoutStep::Created(p) | LayoutStep::Staged(p) | LayoutStep::Removed(p) => {
                    vec![parent(p)]
                }
                LayoutStep::Synced(_) => continue,
            };
            touched.dedup();
            checked += 1;
            let synced: Vec<&PathBuf> = steps[i + 1..]
                .iter()
                .take_while(|s| !s.changes_disk())
                .filter_map(|s| match s {
                    LayoutStep::Synced(d) => Some(d),
                    _ => None,
                })
                .collect();
            for dir in touched {
                if !synced.contains(&&dir) {
                    wrong.push(format!("{step:?}: {} not synced", dir.display()));
                }
            }
        }
    }
    assert!(checked >= 8, "the restores ran {checked} steps");
    assert!(
        wrong.is_empty(),
        "{} of {checked} steps not made durable:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// TASK-699: an account created by a build before the layout change, with
/// its identity and seed in `config_dir`, opens after the upgrade as it
/// was: the same identity, the same phrase, the same store. Its files have
/// moved into the account directory, and a second open changes nothing.
/// Both with a store directory and without one (an identity whose node
/// never started).
#[test]
fn an_old_layout_account_still_opens_after_upgrade() {
    let mut wrong = Vec::new();
    for with_store in [true, false] {
        let dir = scene_dir("upgrade");
        let config = dir.join("config");
        let before =
            NodeApi::new(config.to_string_lossy().into_owned(), Some(DEK.to_vec())).expect("api");
        let made = before
            .identity_create(NAME.into(), false)
            .expect("identity");
        if with_store {
            before
                .open_store(NAME)
                .and_then(|s| {
                    s.test_execute_batch(
                        "CREATE TABLE side_marker (side TEXT); \
                         INSERT INTO side_marker VALUES ('old');",
                    )
                    .map_err(FfiError::from)
                })
                .expect("a store with a marker");
        }
        drop(before);
        to_old_layout(&config);
        let (old_id, old_seed) = old_layout_paths(&config);

        let after = NodeApi::new(config.to_string_lossy().into_owned(), Some(DEK.to_vec()))
            .expect("api after the upgrade");
        let loaded = after.identity_load(NAME.into());
        let phrase = after.identity_mnemonic(NAME.into());
        let marker = with_store.then(|| {
            after
                .open_store(NAME)
                .and_then(|s| {
                    s.test_query_rows("SELECT side FROM side_marker")
                        .map_err(FfiError::from)
                })
                .map(|rows| rows.concat().concat())
        });
        let moved = (
            config.join(NAME).join(ACCOUNT_IDENTITY_FILE).is_file(),
            config.join(NAME).join(ACCOUNT_SEED_FILE).is_file(),
            old_id.exists(),
            old_seed.exists(),
        );
        let settled = tree(&config);
        let again = after
            .identity_load(NAME.into())
            .map(|i| i.identity_hash_hex);
        let unchanged = tree(&config) == settled;
        drop(after);
        let _ = std::fs::remove_dir_all(&dir);

        let tag = if with_store {
            "with a store"
        } else {
            "no store"
        };
        match loaded {
            Ok(i) if i.identity_hash_hex == made.identity_hash_hex => {}
            other => wrong.push(format!("{tag}: identity {other:?}")),
        }
        if phrase.as_ref().ok() != made.mnemonic.as_ref() {
            wrong.push(format!("{tag}: phrase {phrase:?}"));
        }
        if let Some(m) = &marker {
            if m.as_deref().ok() != Some("old") {
                wrong.push(format!("{tag}: store {m:?}"));
            }
        }
        if moved != (true, true, false, false) {
            wrong.push(format!(
                "{tag}: (new id, new seed, old id, old seed) present = {moved:?}"
            ));
        }
        if again.ok() != Some(made.identity_hash_hex.clone()) || !unchanged {
            wrong.push(format!("{tag}: a second open changed something"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// TASK-699: the move of an account from the earlier layout, cut right
/// after any step that changes the disk, is finished by the next use of
/// the name: the account opens with its identity and phrase, its files on
/// the current layout and none on the old. With a store directory and
/// without one (the move then creates the account directory).
#[test]
fn a_migration_cut_at_any_step_still_starts() {
    let mut wrong = Vec::new();
    let mut exercised = 0;
    for with_store in [true, false] {
        let scene = |tag: &str| {
            let dir = scene_dir(tag);
            let config = dir.join("config");
            let api = NodeApi::new(config.to_string_lossy().into_owned(), Some(DEK.to_vec()))
                .expect("api");
            let made = api.identity_create(NAME.into(), false).expect("identity");
            if with_store {
                api.open_store(NAME).expect("store");
            }
            drop(api);
            to_old_layout(&config);
            (dir, config, made)
        };
        let migrate = |config: &Path, cut: Option<usize>| {
            let mut steps = Vec::new();
            let mut changes = 0;
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _turn = account_layout_turn();
                settle_account(config, NAME, &mut |step| {
                    if step.changes_disk() {
                        steps.push(step.clone());
                        changes += 1;
                        if Some(changes) == cut {
                            std::panic::resume_unwind(Box::new(Crash));
                        }
                    }
                })
                .map(drop)
            }));
            match (cut, outcome) {
                (None, Ok(Ok(()))) => {}
                (Some(_), Err(crash)) if crash.is::<Crash>() => {}
                (cut, other) => panic!("cut {cut:?}: the move ended with {other:?}"),
            }
            steps
        };
        let (dir, config, _) = scene("migrate-count");
        let steps = migrate(&config, None);
        let _ = std::fs::remove_dir_all(&dir);
        let tag = if with_store {
            "with a store"
        } else {
            "no store"
        };
        if steps.len() < 2 {
            wrong.push(format!("{tag}: the move took {steps:?}"));
        }
        for (k, step) in steps.iter().enumerate() {
            let (dir, config, made) = scene("migrate-cut");
            migrate(&config, Some(k + 1));
            exercised += 1;
            let (old_id, old_seed) = old_layout_paths(&config);
            let api = NodeApi::new(config.to_string_lossy().into_owned(), Some(DEK.to_vec()))
                .expect("api after the cut");
            let loaded = api.identity_load(NAME.into()).map(|i| i.identity_hash_hex);
            let phrase = api.identity_mnemonic(NAME.into());
            drop(api);
            let on_disk = (
                config.join(NAME).join(ACCOUNT_IDENTITY_FILE).is_file(),
                config.join(NAME).join(ACCOUNT_SEED_FILE).is_file(),
                old_id.exists(),
                old_seed.exists(),
            );
            let _ = std::fs::remove_dir_all(&dir);
            let whole = loaded.as_ref().ok() == Some(&made.identity_hash_hex)
                && phrase.as_ref().ok() == made.mnemonic.as_ref()
                && on_disk == (true, true, false, false);
            if !whole {
                wrong.push(format!(
                    "{tag}, cut {}/{} after {step:?}: {loaded:?}, phrase ok {}, \
                     (new id, new seed, old id, old seed) = {on_disk:?}",
                    k + 1,
                    steps.len(),
                    phrase.as_ref().ok() == made.mnemonic.as_ref()
                ));
            }
        }
    }
    assert!(exercised >= 4, "cuts exercised: {exercised}");
    assert!(
        wrong.is_empty(),
        "{} of {exercised} cuts:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
