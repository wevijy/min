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

/// TASK-755: the directory account `name` lives in, found by its nickname.
fn account_dir(config: &Path, name: &str) -> PathBuf {
    let _turn = account_layout_turn();
    settle_account(config, name, Some(&DEK), false, &mut |_| {})
        .expect("settle")
        .dir
}

/// Put the identity files of [`NAME`] back where a build before TASK-699
/// kept them, and its store in the directory named by the name, dropping
/// an account directory that is left empty, as such a build would have
/// left it.
fn to_old_layout(config: &Path) {
    let (old_id, old_seed) = old_layout_paths(config);
    let dir = account_dir(config, NAME);
    for (file, old) in [
        (ACCOUNT_IDENTITY_FILE, &old_id),
        (ACCOUNT_SEED_FILE, &old_seed),
    ] {
        if dir.join(file).exists() {
            std::fs::rename(dir.join(file), old).expect("to the old layout");
        }
    }
    let _ = std::fs::remove_file(dir.join(ACCOUNT_NAME_FILE));
    if std::fs::read_dir(&dir).is_ok_and(|mut d| d.next().is_none()) {
        std::fs::remove_dir(&dir).expect("drop the empty account dir");
    } else {
        std::fs::rename(&dir, config.join(NAME)).expect("the store to the name's dir");
    }
    assert!(
        old_id.is_file() && old_seed.is_file(),
        "the scene: the identity files are on the old layout"
    );
}

/// Where the account a restore replaces is on disk.
#[derive(Clone, Copy, Debug)]
enum Layout {
    /// TASK-755: in a directory named by its id.
    Current,
    /// TASK-699: in a directory named by its name.
    NameDir,
    /// Before TASK-699: key and seed under the name's hashed stem, the
    /// store in the name's directory.
    StemFiles,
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
/// `layout`, where earlier builds kept it.
fn old_account(config: &Path, scratch: &Path, layout: Layout) {
    let old = content(&OLD_ENTROPY, db_of_side(scratch, "old"));
    apply_restore(&config.to_string_lossy(), &old, false, |_, _| Ok(())).expect("old account");
    let db_path = account_dir(config, NAME).join(STORE_DB_FILE);
    std::fs::write(
        min_store::own_prekeys::own_prekeys_path_for(&db_path),
        OLD_PREKEYS,
    )
    .expect("prekeys");
    match layout {
        Layout::Current => {}
        Layout::NameDir => {
            let dir = account_dir(config, NAME);
            std::fs::remove_file(dir.join(ACCOUNT_NAME_FILE)).expect("drop the nickname");
            std::fs::rename(dir, config.join(NAME)).expect("to the name's directory");
        }
        Layout::StemFiles => to_old_layout(config),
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
/// current layout and over one on each layout before it ([`Layout`]).
#[test]
#[allow(clippy::print_stderr)] // the count of cuts is the proof they ran, printed on green too
fn a_restore_cut_at_any_step_leaves_one_whole_account() {
    let mut wrong = Vec::new();
    let mut ends = BTreeMap::<String, usize>::new();
    let mut exercised = 0;
    for old_layout in [Layout::Current, Layout::NameDir, Layout::StemFiles] {
        let layout = format!("{old_layout:?}");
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
        "Current: old",
        "Current: new",
        "NameDir: old",
        "NameDir: new",
        "StemFiles: old",
        "StemFiles: new",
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
    for old_layout in [Layout::Current, Layout::NameDir, Layout::StemFiles] {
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
                LayoutStep::Created(p)
                | LayoutStep::Staged(p)
                | LayoutStep::Written(p)
                | LayoutStep::Removed(p) => vec![parent(p)],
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
            account_dir(&config, NAME)
                .join(ACCOUNT_IDENTITY_FILE)
                .is_file(),
            account_dir(&config, NAME).join(ACCOUNT_SEED_FILE).is_file(),
            old_id.exists() || config.join(NAME).exists(),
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
                "{tag}: (new id, new seed, old id or name dir, old seed) present = {moved:?}"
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
                settle_account(config, NAME, Some(&DEK), false, &mut |step| {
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
                account_dir(&config, NAME)
                    .join(ACCOUNT_IDENTITY_FILE)
                    .is_file(),
                account_dir(&config, NAME).join(ACCOUNT_SEED_FILE).is_file(),
                old_id.exists() || config.join(NAME).exists(),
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

/// TASK-699 review: settling a name may wait for a restore, which holds
/// [`ACCOUNT_LAYOUT`] throughout, and may fsync, rename and remove. An
/// async call does it on the blocking pool, never on the async worker:
/// with the turn held elsewhere, a timer on the same single-thread runtime
/// still fires on time. Three shapes of async call: the node start, a
/// store-direct action, and a call that opens the store itself.
#[test]
fn an_async_call_settles_its_name_off_the_worker() {
    const HOLD: std::time::Duration = std::time::Duration::from_millis(1_500);
    const TIMER: std::time::Duration = std::time::Duration::from_millis(200);
    let dir = scene_dir("off-worker");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(DEK.to_vec())).expect("api");
    api.identity_create(NAME.into(), false).expect("identity");
    let file_id = hex::encode([0u8; min_crypto::file_seal::FILE_ID_LEN]);
    let mut late = Vec::new();
    for call in ["prepare_node", "account_state_get", "file_info"] {
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (never_tx, never_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _turn = account_layout_turn();
            held_tx.send(()).expect("held");
            // Held for HOLD: nothing is ever sent on this channel.
            let _ = never_rx.recv_timeout(HOLD);
        });
        held_rx.recv().expect("the turn is held");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let started = std::time::Instant::now();
        rt.block_on(async {
            let _ = match call {
                "prepare_node" => {
                    tokio::time::timeout(TIMER, async { api.prepare_node(NAME).await.map(drop) })
                        .await
                }
                "account_state_get" => {
                    tokio::time::timeout(TIMER, async {
                        api.account_state_get(NAME.into(), "k".into())
                            .await
                            .map(drop)
                    })
                    .await
                }
                _ => {
                    tokio::time::timeout(TIMER, async {
                        api.file_info(NAME.into(), file_id.clone()).await.map(drop)
                    })
                    .await
                }
            };
        });
        let took = started.elapsed();
        holder.join().expect("holder");
        drop(never_tx);
        drop(rt);
        if took >= HOLD - TIMER {
            late.push(format!("{call}: the timer fired after {took:?}"));
        }
    }
    drop(api);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        late.is_empty(),
        "the worker was blocked:\n{}",
        late.join("\n")
    );
}

/// TASK-699 review: no async fn of this crate resolves a name on the
/// worker, directly or through a sync helper that does. Every call of a
/// resolver in an async fn must sit inside a `spawn_blocking(…)`. Counted
/// over the crate's own sources; the count of async fns read is the proof
/// the scan ran.
#[test]
fn no_async_fn_settles_a_name_on_the_worker() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    let mut stack = vec![src];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("src") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs")
                && !path.to_string_lossy().ends_with("_tests.rs")
            {
                files.push(path);
            }
        }
    }
    files.sort();
    // (file, line, enclosing fn, async, called names outside spawn_blocking)
    let mut calls: Vec<(String, usize, String, bool, Vec<String>)> = Vec::new();
    let mut async_fns = std::collections::BTreeSet::new();
    let fn_re = |line: &str| -> Option<(bool, String)> {
        let t = line.trim_start();
        let t = t
            .strip_prefix("pub(super) ")
            .or_else(|| t.strip_prefix("pub(crate) "))
            .or_else(|| t.strip_prefix("pub "))
            .unwrap_or(t);
        let (is_async, t) = match t.strip_prefix("async ") {
            Some(rest) => (true, rest),
            None => (false, t),
        };
        let name: String = t
            .strip_prefix("fn ")?
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        Some((is_async, name))
    };
    for file in &files {
        let text = std::fs::read_to_string(file).expect("source");
        let mut current = (false, String::new());
        let mut blocking_depth: i64 = 0;
        for (i, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            if let Some(found) = fn_re(line) {
                current = found;
                if current.0 {
                    async_fns.insert(format!("{}::{}", file.display(), current.1));
                }
                continue;
            }
            let mut outside = String::new();
            let mut rest = line;
            if blocking_depth == 0 {
                if let Some(at) = rest.find("spawn_blocking(") {
                    outside.push_str(&rest[..at]);
                    rest = &rest[at + "spawn_blocking(".len()..];
                    blocking_depth = 1;
                } else {
                    outside.push_str(rest);
                    rest = "";
                }
            }
            for c in rest.chars() {
                if blocking_depth > 0 {
                    blocking_depth += match c {
                        '(' => 1,
                        ')' => -1,
                        _ => 0,
                    };
                } else {
                    outside.push(c);
                }
            }
            let names: Vec<String> = outside
                .split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '('))
                .filter_map(|w| w.split_once('(').map(|(n, _)| n.to_string()))
                .filter(|n| !n.is_empty())
                .collect();
            if !names.is_empty() {
                calls.push((
                    file.display().to_string(),
                    i + 1,
                    current.1.clone(),
                    current.0,
                    names,
                ));
            }
        }
    }
    let mut resolvers: std::collections::BTreeSet<String> = [
        "account_paths",
        "settle_account",
        "identity_file_path",
        "seed_file_path",
        "store_path",
        "identity_path",
        "seed_path",
        "open_store",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    loop {
        let more: Vec<String> = calls
            .iter()
            .filter(|(_, _, f, is_async, names)| {
                !is_async && !resolvers.contains(f) && names.iter().any(|n| resolvers.contains(n))
            })
            .map(|(_, _, f, _, _)| f.clone())
            .collect();
        if more.is_empty() {
            break;
        }
        resolvers.extend(more);
    }
    let wrong: Vec<String> = calls
        .iter()
        .filter(|(_, _, _, is_async, _)| *is_async)
        .flat_map(|(file, line, f, _, names)| {
            names
                .iter()
                .filter(|n| resolvers.contains(*n))
                .map(move |n| format!("{file}:{line} async {f} -> {n}"))
        })
        .collect();
    assert!(async_fns.len() >= 50, "async fns read: {}", async_fns.len());
    assert!(
        wrong.is_empty(),
        "{} calls on the worker in {} async fns read:\n{}",
        wrong.len(),
        async_fns.len(),
        wrong.join("\n")
    );
}

/// TASK-699 review: the backup's files written into the staging files
/// directory are made durable before the swap begins: an fsync of that
/// directory comes before the account is staged.
#[test]
fn the_restored_files_are_fsynced_before_the_swap() {
    let dir = scene_dir("files-fsync");
    let (config, scratch) = (dir.join("config"), dir.join("scratch"));
    std::fs::create_dir_all(&scratch).expect("scratch");
    let new = content(&NEW_ENTROPY, db_of_side(&scratch, "new"));
    let mut files_dir = None;
    let mut steps = Vec::new();
    let outcome = apply_restore_with(
        &config.to_string_lossy(),
        &new,
        false,
        |files, _| {
            std::fs::create_dir_all(files).map_err(|e| FfiError::Io(e.to_string()))?;
            std::fs::write(files.join("0011.sealed"), b"a restored file")
                .map_err(|e| FfiError::Io(e.to_string()))?;
            files_dir = Some(files.to_path_buf());
            Ok(())
        },
        &mut |step| steps.push(step.clone()),
    );
    let _ = std::fs::remove_dir_all(&dir);
    outcome.expect("the restore");
    let files_dir = files_dir.expect("the files were restored");
    let staged = steps
        .iter()
        .position(|s| matches!(s, LayoutStep::Staged(_)))
        .expect("staged");
    assert!(
        steps[..staged].contains(&LayoutStep::Synced(files_dir.clone())),
        "{} not synced before {:?}; steps: {steps:?}",
        files_dir.display(),
        steps[staged]
    );
}

// ── TASK-747: a rename leaves no key files under the old name ──────────

/// Where the earlier layout kept the identity files of `name`.
fn stem_paths(config: &Path, name: &str) -> (PathBuf, PathBuf) {
    let stem = hashed_stem(&name_salt(config).expect("salt"), name);
    (
        config.join(format!("{stem}.{IDENTITY_EXT}")),
        config.join(format!("{stem}.{SEED_EXT}")),
    )
}

/// What a stray left beside the account under [`NAME`]'s stem is.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Stray {
    /// A copy of the account's own key and seed (a build before TASK-699
    /// that ran over the account).
    SameKey,
    /// Another key and its seed.
    OtherKey,
}

/// An account [`NAME`] with `stray` beside it under the old stem; the
/// account's info and, for [`Stray::OtherKey`], the other key's.
fn account_with_stray(config: &Path, stray: Stray) -> (IdentityInfo, Option<IdentityInfo>) {
    let api = NodeApi::new(config.to_string_lossy().into_owned(), Some(DEK.to_vec())).expect("api");
    let made = api.identity_create(NAME.into(), false).expect("identity");
    let (old_id, old_seed) = stem_paths(config, NAME);
    let other = match stray {
        Stray::SameKey => {
            // Found once: a settle would take the first copy in.
            let dir = account_dir(config, NAME);
            for (file, to) in [
                (ACCOUNT_IDENTITY_FILE, &old_id),
                (ACCOUNT_SEED_FILE, &old_seed),
            ] {
                std::fs::copy(dir.join(file), to).expect("copy");
            }
            None
        }
        Stray::OtherKey => {
            let carol = api.identity_create("carol".into(), false).expect("carol");
            let carol_dir = account_dir(config, "carol");
            for (file, to) in [
                (ACCOUNT_IDENTITY_FILE, &old_id),
                (ACCOUNT_SEED_FILE, &old_seed),
            ] {
                std::fs::rename(carol_dir.join(file), to).expect("move");
            }
            std::fs::remove_dir_all(carol_dir).expect("carol dir");
            Some(carol)
        }
    };
    (made, other)
}

/// Every key on disk under `config` that opens with [`DEK`]: the account
/// files of each directory and the stem files, as identity hashes.
fn keys_on_disk(config: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(config).expect("config") {
        let path = e.expect("entry").path();
        let file = if path.is_dir() {
            path.join(ACCOUNT_IDENTITY_FILE)
        } else if path.extension().is_some_and(|x| x == IDENTITY_EXT) {
            path
        } else {
            continue;
        };
        if let Ok(id) = NodeApi::read_identity_with_dek(&file, Some(DEK)) {
            out.push(id.public().hex_hash());
        }
    }
    out.sort();
    out
}

/// TASK-747 AC#1: a rename leaves no key file under the old name's stem.
/// M's scene (TASK-731): the account on the current layout, its key and
/// seed also under the old stem in `config_dir`, as a build before
/// TASK-699 leaves them. A copy of the account's own key goes; another key
/// is kept, TASK-755: in a directory of its own under an id and no
/// nickname, not under any stem. Either way the account opens under
/// the new name with its key and phrase.
#[test]
fn a_rename_leaves_no_old_key_files() {
    let mut wrong = Vec::new();
    for stray in [Stray::SameKey, Stray::OtherKey] {
        let dir = scene_dir("rename-stray");
        let config = dir.join("config");
        let (made, other) = account_with_stray(&config, stray);
        let (old_id, old_seed) = stem_paths(&config, NAME);
        assert!(
            old_id.is_file() && old_seed.is_file(),
            "the scene: {stray:?} under the old stem"
        );
        let api =
            NodeApi::new(config.to_string_lossy().into_owned(), Some(DEK.to_vec())).expect("api");
        let renamed = api.identity_rename(NAME.into(), "bob".into());
        let loaded = api.identity_load("bob".into()).map(|i| i.identity_hash_hex);
        let phrase = api.identity_mnemonic("bob".into());
        drop(api);
        let (new_id, new_seed) = stem_paths(&config, "bob");
        let left = (old_id.exists(), old_seed.exists());
        let carried = (new_id.exists(), new_seed.exists());
        let parked = std::fs::read_dir(&config)
            .expect("config")
            .map(|e| e.expect("entry").path())
            .filter(|p| {
                p.join(ACCOUNT_IDENTITY_FILE).is_file()
                    && p.join(ACCOUNT_SEED_FILE).is_file()
                    && read_account_name(p, Some(&DEK)).is_none()
            })
            .count();
        let keys = keys_on_disk(&config);
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(e) = renamed {
            wrong.push(format!("{stray:?}: rename {e:?}"));
        }
        if left != (false, false) {
            wrong.push(format!(
                "{stray:?}: under the old stem (key, seed) = {left:?}"
            ));
        }
        if loaded.as_ref().ok() != Some(&made.identity_hash_hex)
            || phrase.as_ref().ok() != made.mnemonic.as_ref()
        {
            wrong.push(format!(
                "{stray:?}: bob opens {loaded:?}, phrase ok {}",
                phrase.as_ref().ok() == made.mnemonic.as_ref()
            ));
        }
        if carried != (false, false) {
            wrong.push(format!(
                "{stray:?}: under the new stem (key, seed) = {carried:?}"
            ));
        }
        let want_parked = usize::from(stray == Stray::OtherKey);
        if parked != want_parked {
            wrong.push(format!(
                "{stray:?}: {parked} directories with a key and no nickname, want {want_parked}"
            ));
        }
        let mut want_keys = vec![made.identity_hash_hex.clone()];
        want_keys.extend(other.map(|o| o.identity_hash_hex));
        want_keys.sort();
        if keys != want_keys {
            wrong.push(format!(
                "{stray:?}: keys on disk {keys:?}, want {want_keys:?}"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// TASK-747 AC#1: a rename cut right after any step that changes the disk
/// loses no key: the account opens under the old name or the new with its
/// key and phrase, and every key that was on disk still opens from it.
#[test]
fn a_rename_cut_at_any_step_loses_no_key() {
    let mut wrong = Vec::new();
    let mut exercised = 0;
    for stray in [Stray::SameKey, Stray::OtherKey] {
        let rename = |config: &Path, cut: Option<usize>| {
            let api = NodeApi::new(config.to_string_lossy().into_owned(), Some(DEK.to_vec()))
                .expect("api");
            let mut steps = Vec::new();
            let mut changes = 0;
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                api.identity_rename_with(NAME.into(), "bob".into(), &mut |step| {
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
                (cut, other) => panic!("cut {cut:?}: the rename ended with {other:?}"),
            }
            steps
        };
        let dir = scene_dir("rename-count");
        let config = dir.join("config");
        account_with_stray(&config, stray);
        let steps = rename(&config, None);
        let _ = std::fs::remove_dir_all(&dir);
        if steps.len() < 2 {
            wrong.push(format!("{stray:?}: the rename took {steps:?}"));
        }
        for (k, step) in steps.iter().enumerate() {
            let dir = scene_dir("rename-cut");
            let config = dir.join("config");
            let (made, other) = account_with_stray(&config, stray);
            let before = keys_on_disk(&config);
            rename(&config, Some(k + 1));
            exercised += 1;
            let api = NodeApi::new(config.to_string_lossy().into_owned(), Some(DEK.to_vec()))
                .expect("api");
            let opens = [NAME, "bob"].into_iter().find(|name| {
                api.identity_load((*name).into())
                    .is_ok_and(|i| i.identity_hash_hex == made.identity_hash_hex)
                    && api.identity_mnemonic((*name).into()).ok() == made.mnemonic
            });
            drop(api);
            let after = keys_on_disk(&config);
            let _ = std::fs::remove_dir_all(&dir);
            let lost: Vec<_> = before.iter().filter(|k| !after.contains(k)).collect();
            if opens.is_none() || !lost.is_empty() {
                wrong.push(format!(
                    "{stray:?}, cut {}/{} after {step:?}: account opens under {opens:?}, keys lost {lost:?}",
                    k + 1,
                    steps.len()
                ));
            }
            let _ = other;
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
