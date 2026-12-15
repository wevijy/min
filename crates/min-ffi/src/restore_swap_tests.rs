// SPDX-License-Identifier: Apache-2.0
//! TASK-684 (plan `user-data-migration.md` §5 M2): a restore that fails
//! leaves the account it was replacing as it found it. The new database
//! and its files are built and opened beside the live store, and take its
//! place only once all of that succeeded.
use super::*;
use std::collections::BTreeMap;
use std::path::Path;

const NAME: &str = "alice";
const DEK: [u8; 32] = [0x6B; 32];
const ENTROPY: [u8; mnemonic::PHRASE_ENTROPY_LEN] = [0x29; mnemonic::PHRASE_ENTROPY_LEN];

fn scene_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-restore-swap-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("scene dir");
    dir
}

/// The bytes of a store keyed with [`DEK`] whose schema says `version`.
fn db_at_schema(scratch: &Path, version: i64) -> Vec<u8> {
    let path = scratch.join(format!("source-{version}.db"));
    let store = min_store::Store::open(&path, Some(DEK)).expect("create");
    store
        .test_execute_batch(&format!(
            "INSERT OR IGNORE INTO schema_version (version) VALUES ({version});\
             PRAGMA user_version = {version};"
        ))
        .expect("stage the schema");
    drop(store);
    min_store::db_snapshot_bytes(&path, Some(&DEK)).expect("snapshot")
}

fn content(db: Vec<u8>) -> BackupContent {
    let (sign_seed, enc_seed) = mnemonic::derive_seeds(&ENTROPY);
    let id = PrivateIdentity::from_seeds(sign_seed, enc_seed);
    BackupContent {
        identity: build_identity_info(NAME, &id, None).expect("identity info"),
        name: NAME.into(),
        dek: DEK.to_vec(),
        entropy: ENTROPY.to_vec(),
        db,
    }
}

/// Every file under `dir` by its relative path, with the SHA-256 of its
/// bytes; a directory maps to an empty string.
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

/// AC#1: a copy from a newer Min, restored with `force`, is refused with
/// the TASK-683 kind, and every byte of the account it would have replaced
/// is still there: the database, its WAL and shared memory, the sidecars
/// next to it, its files, the identity, the seed and the salt.
#[test]
fn a_restore_that_fails_leaves_the_old_data_intact() {
    let dir = scene_dir("fails");
    let config = dir.join("config");
    let scratch = dir.join("scratch");
    std::fs::create_dir_all(&scratch).expect("scratch");
    let config_s = config.to_string_lossy().into_owned();

    // The account in place: a restore of a current copy, then what a
    // running node leaves beside its database.
    let current = content(db_at_schema(&scratch, min_store::LATEST_SCHEMA_VERSION));
    apply_restore(&config_s, &current, false, |_, _| Ok(())).expect("the old account");
    let db_path = account_dir(&config).join("messages.db");
    let id = account_dir(&config)
        .file_name()
        .expect("id")
        .to_string_lossy()
        .into_owned();
    let side = |suffix: &str| {
        let mut p = db_path.clone().into_os_string();
        p.push(suffix);
        PathBuf::from(p)
    };
    for (suffix, bytes) in [
        ("-wal", &b"old wal"[..]),
        ("-shm", b"old shm"),
        (min_store::own_prekeys::OWN_PREKEYS_SUFFIX, b"old prekeys"),
        (
            min_store::pair_secrets::PAIR_SECRETS_SUFFIX,
            b"old pair secrets",
        ),
    ] {
        std::fs::write(side(suffix), bytes).expect("old sidecar");
    }
    let files_dir = min_store::files::files_dir_for(&db_path);
    std::fs::create_dir_all(&files_dir).expect("old files dir");
    std::fs::write(files_dir.join("0011.sealed"), b"old sealed file").expect("old file");
    let before = tree(&config);
    for must in [
        "messages.db",
        "messages.db-wal",
        "messages.db-shm",
        "messages.db-files/0011.sealed",
    ] {
        let must = format!("{id}/{must}");
        assert!(before.contains_key(&must), "the scene holds {must}");
    }

    let newer = content(db_at_schema(&scratch, min_store::LATEST_SCHEMA_VERSION + 1));
    let outcome = apply_restore(&config_s, &newer, true, |_, _| Ok(()));

    let after = tree(&config);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        matches!(outcome, Err(FfiError::NeedsNewerApp(_))),
        "a copy from a newer Min: {outcome:?}"
    );
    let changed: Vec<String> = before
        .keys()
        .chain(after.keys())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter(|k| before.get(*k) != after.get(*k))
        .map(|k| match (before.get(k), after.get(k)) {
            (Some(_), None) => format!("gone: {k}"),
            (None, Some(_)) => format!("new: {k}"),
            _ => format!("changed: {k}"),
        })
        .collect();
    assert!(
        changed.is_empty(),
        "{} of {} entries differ:\n{}",
        changed.len(),
        before.len(),
        changed.join("\n")
    );
}

/// An account restored from a current copy under `config`, with a sidecar
/// a running node leaves beside its database and one more entry. Returns
/// its database path.
fn account(config: &Path, scratch: &Path) -> PathBuf {
    let current = content(db_at_schema(scratch, min_store::LATEST_SCHEMA_VERSION));
    apply_restore(&config.to_string_lossy(), &current, false, |_, _| Ok(())).expect("account");
    let db_path = account_dir(config).join(STORE_DB_FILE);
    std::fs::write(
        min_store::own_prekeys::own_prekeys_path_for(&db_path),
        b"old prekeys",
    )
    .expect("prekeys");
    std::fs::write(with_ext(&db_path, "old-only"), b"old").expect("marker");
    db_path
}

/// TASK-755: the directory of account [`NAME`] in `config`, named by its id.
fn account_dir(config: &Path) -> PathBuf {
    let _turn = account_layout_turn();
    settle_account(config, NAME, Some(&DEK), false, &mut |_| {})
        .expect("settle")
        .dir
}

/// What the restore stages in `config` for [`NAME`]: `<id>.<ext>`.
fn staged_dir(config: &Path, ext: &str) -> PathBuf {
    with_ext(&account_dir(config), ext)
}

/// A restore over an account replaces the database family and carries the
/// rest of the store directory into the new one, as the restore in place
/// kept it; nothing it staged is left.
#[test]
fn a_restore_over_an_account_keeps_its_sidecars() {
    let dir = scene_dir("keeps");
    let (config, scratch) = (dir.join("config"), dir.join("scratch"));
    std::fs::create_dir_all(&scratch).expect("scratch");
    let db_path = account(&config, &scratch);
    let old_db = std::fs::read(&db_path).expect("old db");

    let again = content(db_at_schema(&scratch, min_store::LATEST_SCHEMA_VERSION));
    let outcome = apply_restore(&config.to_string_lossy(), &again, true, |_, _| Ok(()));

    let new_db = std::fs::read(&db_path);
    let prekeys = std::fs::read(min_store::own_prekeys::own_prekeys_path_for(&db_path));
    let marker = with_ext(&db_path, "old-only").exists();
    let leftovers: Vec<String> = std::fs::read_dir(&config)
        .expect("config")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(RESTORE_STAGED_EXT) || n.ends_with(RESTORE_REPLACED_EXT))
        .collect();
    let _ = std::fs::remove_dir_all(&dir);
    outcome.expect("the restore");
    assert_ne!(
        new_db.expect("new db"),
        old_db,
        "the database is the copy's"
    );
    assert_eq!(
        prekeys.expect("prekeys"),
        b"old prekeys",
        "the sidecar is kept"
    );
    assert!(marker, "every other entry is kept");
    assert!(leftovers.is_empty(), "staging left: {leftovers:?}");
}

/// A restore that died between its two renames left the old store under
/// `.replaced` and no store directory; the next restore puts it back
/// before anything else, so failing again it still leaves the old account
/// whole, and a leftover staging directory is dropped.
#[test]
fn a_swap_cut_between_its_renames_is_undone_by_the_next_restore() {
    let dir = scene_dir("cut");
    let (config, scratch) = (dir.join("config"), dir.join("scratch"));
    std::fs::create_dir_all(&scratch).expect("scratch");
    account(&config, &scratch);
    let before = tree(&config);
    let live = account_dir(&config);
    let replaced = staged_dir(&config, RESTORE_REPLACED_EXT);
    let staging = staged_dir(&config, RESTORE_STAGED_EXT);
    std::fs::rename(live, &replaced).expect("the first rename");
    std::fs::create_dir_all(&staging).expect("staging");
    std::fs::write(staging.join(STORE_DB_FILE), b"half a new store").expect("half");

    let newer = content(db_at_schema(&scratch, min_store::LATEST_SCHEMA_VERSION + 1));
    let outcome = apply_restore(&config.to_string_lossy(), &newer, true, |_, _| Ok(()));

    let after = tree(&config);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        matches!(outcome, Err(FfiError::NeedsNewerApp(_))),
        "a copy from a newer Min: {outcome:?}"
    );
    assert_eq!(after, before, "the old account is back as it was");
}

/// Names under `config` a restore leaves behind it.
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

/// Where a crashed swap stopped.
enum Cut {
    /// After the old store went to `.replaced` and its sidecars into the
    /// staging directory, and an app start then made a fresh `<name>/`
    /// with an empty database, as `store_path` and `Store::open` do.
    BeforeSecondRenameThenAppStart,
    /// After the staging directory became `<name>`.
    AfterSecondRename,
}

/// An account under `config` and a swap of it cut at `cut`. Returns the
/// tree of `config` before the swap began.
fn cut_swap(config: &Path, scratch: &Path, cut: Cut) -> BTreeMap<String, String> {
    account(config, scratch);
    let before = tree(config);
    let live = account_dir(config);
    let replaced = staged_dir(config, RESTORE_REPLACED_EXT);
    let staging = staged_dir(config, RESTORE_STAGED_EXT);
    std::fs::create_dir_all(&staging).expect("staging");
    std::fs::write(staging.join(STORE_DB_FILE), b"half a new store").expect("half");
    std::fs::rename(&live, &replaced).expect("the first rename");
    let prekeys = format!(
        "{STORE_DB_FILE}{}",
        min_store::own_prekeys::OWN_PREKEYS_SUFFIX
    );
    for carried in [prekeys, format!("{STORE_DB_FILE}.old-only")] {
        std::fs::rename(replaced.join(&carried), staging.join(&carried)).expect("carry");
    }
    match cut {
        Cut::BeforeSecondRenameThenAppStart => {
            std::fs::create_dir_all(&live).expect("store_path");
            min_store::Store::open(live.join(STORE_DB_FILE), Some(DEK)).expect("fresh store");
        }
        Cut::AfterSecondRename => std::fs::rename(&staging, &live).expect("second rename"),
    }
    before
}

/// `.replaced` is there only while the swap has not passed its point of
/// no return, so the identity on disk is still the old one: whatever
/// `<name>` holds, the old store goes back, and a copy that fails then
/// leaves the old account whole.
#[test]
fn a_cut_swap_rolls_back_whatever_the_store_dir_holds() {
    for (tag, cut) in [
        ("app start", Cut::BeforeSecondRenameThenAppStart),
        ("second rename", Cut::AfterSecondRename),
    ] {
        let dir = scene_dir("cut-back");
        let (config, scratch) = (dir.join("config"), dir.join("scratch"));
        std::fs::create_dir_all(&scratch).expect("scratch");
        let before = cut_swap(&config, &scratch, cut);

        let newer = content(db_at_schema(&scratch, min_store::LATEST_SCHEMA_VERSION + 1));
        let outcome = apply_restore(&config.to_string_lossy(), &newer, true, |_, _| Ok(()));

        let after = tree(&config);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(outcome, Err(FfiError::NeedsNewerApp(_))),
            "{tag}: a copy from a newer Min: {outcome:?}"
        );
        assert_eq!(after, before, "{tag}: the old account is back as it was");
    }
}

/// The same cut, then a good copy: it restores, the old account's
/// sidecars are in the new store directory, and nothing staged is left.
#[test]
fn a_cut_swap_then_a_good_restore_succeeds_and_leaves_nothing_staged() {
    let dir = scene_dir("cut-good");
    let (config, scratch) = (dir.join("config"), dir.join("scratch"));
    std::fs::create_dir_all(&scratch).expect("scratch");
    cut_swap(&config, &scratch, Cut::BeforeSecondRenameThenAppStart);

    let good = content(db_at_schema(&scratch, min_store::LATEST_SCHEMA_VERSION));
    let outcome = apply_restore(&config.to_string_lossy(), &good, true, |_, _| Ok(()));

    let db_path = account_dir(&config).join(STORE_DB_FILE);
    let prekeys = std::fs::read(min_store::own_prekeys::own_prekeys_path_for(&db_path));
    let opens = min_store::Store::open(&db_path, Some(DEK)).map(drop);
    let left = leftovers(&config);
    let _ = std::fs::remove_dir_all(&dir);
    outcome.expect("the restore");
    opens.expect("the restored database opens");
    assert_eq!(
        prekeys.expect("prekeys"),
        b"old prekeys",
        "the sidecar is kept"
    );
    assert!(left.is_empty(), "staging left: {left:?}");
}

/// Names a backup refuses: each lands on a file the identity, the store or
/// a restore uses.
const RESERVED_NAMES: [&str; 19] = [
    ".alice",
    ".identity_salt",
    ".restore-staging",
    "..x",
    "bob.identity",
    "bob.seed",
    "bob.IDENTITY",
    "bob.identity_salt",
    "bob.restoring",
    "bob.replaced",
    "bob.discarded",
    "bob.tmp",
    "bob-wal",
    "bob-shm",
    "bob-journal",
    "bob-files",
    "bob-pn-files",
    "bob-offline-prekeys",
    "bob-pair-secrets",
];

/// A backup may come from someone else: an account name that would land
/// on a file the identity, the store or the restore uses is refused when
/// the bundle is read, and by the restore itself, before anything is
/// written. A plain name is the control.
#[test]
fn a_backup_with_a_reserved_name_is_refused_with_nothing_changed() {
    let dir = scene_dir("reserved");
    let (config, scratch) = (dir.join("config"), dir.join("scratch"));
    std::fs::create_dir_all(&scratch).expect("scratch");
    account(&config, &scratch);
    let before = tree(&config);
    let decodes = |name: &str| {
        let bundle = backup_bundle_encode(&ENTROPY, &DEK, name, b"").expect("encode");
        backup_bundle_decode(&bundle).map(drop)
    };
    assert!(decodes("bob").is_ok(), "control: a plain name decodes");
    let reserved = RESERVED_NAMES;
    let mut wrong = Vec::new();
    for name in reserved {
        let decoded = decodes(name);
        let mut c = content(Vec::new());
        c.name = name.into();
        let applied = apply_restore(&config.to_string_lossy(), &c, true, |_, _| Ok(()));
        for (step, r) in [("decode", decoded), ("apply", applied.map(drop))] {
            if !matches!(r, Err(FfiError::InvalidArgument(_))) {
                wrong.push(format!("{name} {step}: {r:?}"));
            }
        }
    }
    let after = tree(&config);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        wrong.is_empty(),
        "{} of {} not refused:\n{}",
        wrong.len(),
        reserved.len() * 2,
        wrong.join("\n")
    );
    assert_eq!(after, before, "nothing changed on disk");
}

/// A store directory that is a symlink or a regular file is refused, the
/// link's target and everything under `config` untouched.
#[test]
fn a_store_dir_that_is_not_a_directory_is_refused_and_untouched() {
    let dir = scene_dir("link");
    let (config, scratch) = (dir.join("config"), dir.join("scratch"));
    let target = dir.join("target");
    std::fs::create_dir_all(&scratch).expect("scratch");
    std::fs::create_dir_all(&target).expect("target");
    account(&config, &scratch);
    std::fs::write(target.join("precious"), b"not the store's").expect("precious");
    std::fs::write(target.join(STORE_DB_FILE), b"not a store either").expect("db");
    std::os::unix::fs::symlink(&target, config.join("bob")).expect("symlink");
    std::fs::write(config.join("carol"), b"a file").expect("regular file");
    let before = (tree(&config), tree(&target));

    let mut wrong = Vec::new();
    for name in ["bob", "carol"] {
        let mut c = content(db_at_schema(&scratch, min_store::LATEST_SCHEMA_VERSION));
        c.name = name.into();
        let outcome = apply_restore(&config.to_string_lossy(), &c, true, |_, _| Ok(()));
        if outcome.is_ok() {
            wrong.push(format!("{name}: restored"));
        }
    }
    let still_a_link = std::fs::symlink_metadata(config.join("bob"))
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let after = (tree(&config), tree(&target));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{wrong:?}");
    assert!(still_a_link, "the symlink is still a symlink");
    assert_eq!(after, before, "nothing changed, the link's target included");
}

/// TASK-699 AC#3: `identity_create` takes a name exactly when a backup
/// would: one predicate decides both. A refused name writes nothing. The
/// plain names are the control that creating works at all.
#[test]
fn an_identity_name_a_backup_refuses_is_refused_at_create() {
    let dir = scene_dir("create-names");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(DEK.to_vec())).expect("api");
    let plain = ["bob", "a..b", "Алиса", "x.identity.y", "carol-wall"];
    let mut wrong = Vec::new();
    let mut created = 0;
    for name in RESERVED_NAMES.iter().chain(plain.iter()) {
        let backs_up = validate_backup_name(name).is_ok();
        let before = tree(&dir);
        let outcome = api.identity_create((*name).to_string(), false);
        created += usize::from(outcome.is_ok());
        match (backs_up, &outcome) {
            (true, Ok(_)) => {}
            (false, Err(FfiError::InvalidArgument(_))) if tree(&dir) == before => {}
            (false, Err(FfiError::InvalidArgument(_))) => {
                wrong.push(format!("{name:?}: refused, but the disk changed"))
            }
            _ => wrong.push(format!(
                "{name:?}: backup {}, create {:?}",
                if backs_up { "takes it" } else { "refuses it" },
                outcome.as_ref().map(|_| "ok")
            )),
        }
    }
    drop(api);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        wrong.is_empty(),
        "{} of {} names disagree:\n{}",
        wrong.len(),
        RESERVED_NAMES.len() + plain.len(),
        wrong.join("\n")
    );
    assert_eq!(created, plain.len(), "control: every plain name creates");
}

/// TASK-699: the new name of a rename is a name an account is created
/// under, so the backup's rule refuses it there too; the account keeps its
/// name and loads. A plain new name is the control.
#[test]
fn a_rename_to_a_name_a_backup_refuses_is_refused() {
    let dir = scene_dir("rename-names");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(DEK.to_vec())).expect("api");
    api.identity_create("bob".into(), false).expect("bob");
    let mut wrong = Vec::new();
    for name in RESERVED_NAMES {
        let outcome = api.identity_rename("bob".into(), name.to_string());
        if !matches!(outcome, Err(FfiError::InvalidArgument(_))) {
            wrong.push(format!("{name:?}: {:?}", outcome.map(|i| i.name)));
        }
    }
    let kept = api.identity_load("bob".into()).map(drop);
    let control = api
        .identity_rename("bob".into(), "carol".into())
        .map(|i| i.name);
    drop(api);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        wrong.is_empty(),
        "{} of {} not refused:\n{}",
        wrong.len(),
        RESERVED_NAMES.len(),
        wrong.join("\n")
    );
    kept.expect("bob still loads");
    assert_eq!(control.expect("control: a plain rename"), "carol");
}

/// TASK-731 AC#2: the app keeps `config.toml` and `logs` in `config_dir`
/// beside the accounts, and an account directory is named by the account.
/// An account named like either would take the node's config or the logs'
/// place, so the one rule refuses both names, in any case: at create, at
/// rename and in a backup. Names that only look alike are the control.
#[test]
fn names_of_app_files_are_refused() {
    // TASK-747: and `profileInstalled`, androidx profileinstaller's file.
    let app_files = [
        "config.toml",
        "CONFIG.TOML",
        "logs",
        "Logs",
        "profileInstalled",
        "PROFILEINSTALLED",
    ];
    let plain = [
        "config",
        "config.toml.old",
        "my-logs",
        "logs2",
        "profile",
        "profileInstalled2",
    ];
    let dir = scene_dir("app-files");
    let api = NodeApi::new(dir.to_string_lossy().into_owned(), Some(DEK.to_vec())).expect("api");
    api.identity_create("bob".into(), false).expect("bob");
    let mut wrong = Vec::new();
    for name in app_files {
        let before = tree(&dir);
        let created = api.identity_create(name.to_string(), false).map(drop);
        let renamed = api
            .identity_rename("bob".into(), name.to_string())
            .map(drop);
        let bundle = backup_bundle_encode(&ENTROPY, &DEK, name, b"").expect("encode");
        let decoded = backup_bundle_decode(&bundle).map(drop);
        for (step, r) in [
            ("create", created),
            ("rename", renamed),
            ("backup", decoded),
        ] {
            if !matches!(r, Err(FfiError::InvalidArgument(_))) {
                wrong.push(format!("{name:?} {step}: {r:?}"));
            }
        }
        if tree(&dir) != before {
            wrong.push(format!("{name:?}: refused, but the disk changed"));
        }
    }
    let taken: Vec<_> = plain
        .iter()
        .filter(|name| validate_backup_name(name).is_ok())
        .collect();
    drop(api);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        wrong.is_empty(),
        "{} of {} checks wrong:\n{}",
        wrong.len(),
        app_files.len() * 4,
        wrong.join("\n")
    );
    assert_eq!(
        taken.len(),
        plain.len(),
        "control: names that only look alike are taken"
    );
}

/// TASK-731 AC#1: the screen says why a name is refused before the user
/// presses "Create", so the rule answers with its reason. Every name the
/// rule refuses gets one, and names an ending the way Min writes it: the
/// longest one that matches, so `x-pn-files` names `-pn-files`, not the
/// `-files` inside it. A name the rule takes gets none.
#[test]
fn a_refused_name_is_given_its_reason() {
    use NameRefusal::*;
    let ending = |e: &str| ReservedEnding { ending: e.into() };
    let long = "я".repeat(MAX_IDENTITY_NAME_BYTES);
    let expected: Vec<(&str, NameRefusal)> = vec![
        ("", Empty),
        ("a/b", Separator),
        ("a\\b", Separator),
        ("..", LeadingDot),
        (".alice", LeadingDot),
        (
            long.as_str(),
            TooLong {
                max_bytes: MAX_IDENTITY_NAME_BYTES as u32,
            },
        ),
        ("x-files", ending("-files")),
        ("My-Journal", ending("-journal")),
        ("x-pn-files", ending("-pn-files")),
        ("bob.IDENTITY", ending(".identity")),
        ("bob.identity_salt", ending(".identity_salt")),
        ("config.toml", AppFile),
        ("LOGS", AppFile),
        ("profileInstalled", AppFile),
    ];
    let mut wrong = Vec::new();
    for (name, want) in &expected {
        let got = identity_name_refusal((*name).to_string());
        if got.as_ref() != Some(want) {
            wrong.push(format!("{name:?}: want {want:?}, got {got:?}"));
        }
    }
    for name in RESERVED_NAMES {
        if identity_name_refusal(name.to_string()).is_none() {
            wrong.push(format!("{name:?}: reserved, but no reason"));
        }
    }
    for name in ["bob", "a..b", "Алиса", "x.identity.y", "carol-wall"] {
        if let Some(r) = identity_name_refusal(name.to_string()) {
            wrong.push(format!("{name:?}: a plain name, refused as {r:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} names wrong:\n{}",
        wrong.len(),
        expected.len() + RESERVED_NAMES.len() + 5,
        wrong.join("\n")
    );
}
