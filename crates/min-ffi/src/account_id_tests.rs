// SPDX-License-Identifier: Apache-2.0
//! TASK-755: an account lives on disk under a permanent random local id;
//! its name is only a nickname kept inside it. A rename changes the
//! nickname alone, no file or directory name holds the name, its hash or a
//! value of the key, and an account on an earlier layout (the name's
//! directory, TASK-699; the name's hashed stem, before it) moves to its id
//! with no key lost wherever the move is cut.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const NAME: &str = "alice";
const DEK: [u8; 32] = [0x5D; 32];
const ENTROPY: [u8; mnemonic::PHRASE_ENTROPY_LEN] = [0x37; mnemonic::PHRASE_ENTROPY_LEN];
/// The file an account keeps its nickname in; a literal here, so the test
/// reads the same on a build that has none.
const NAME_FILE: &str = "account.name";

fn scene_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "min-ffi-account-id-{tag}-{}-{}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir_all(&dir).expect("scene dir");
    dir
}

fn api(config: &Path) -> Arc<NodeApi> {
    NodeApi::new(config.to_string_lossy().into_owned(), Some(DEK.to_vec())).expect("api")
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

fn top_entries(config: &Path) -> BTreeSet<String> {
    std::fs::read_dir(config)
        .map(|d| {
            d.map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// An account `name` made by `identity_create`, with a store holding a
/// marker when `with_store`; its info and the directory it was made in.
fn create(config: &Path, name: &str, with_store: bool) -> (IdentityInfo, PathBuf) {
    let before = top_entries(config);
    let api = api(config);
    let made = api.identity_create(name.into(), false).expect("identity");
    if with_store {
        api.open_store(name)
            .and_then(|s| {
                s.test_execute_batch(
                    "CREATE TABLE side_marker (side TEXT); INSERT INTO side_marker VALUES ('kept');",
                )
                .map_err(FfiError::from)
            })
            .expect("a store with a marker");
    }
    drop(api);
    let new: Vec<String> = top_entries(config).difference(&before).cloned().collect();
    let dirs: Vec<&String> = new.iter().filter(|n| config.join(n).is_dir()).collect();
    assert_eq!(dirs.len(), 1, "the scene: one directory made, got {new:?}");
    (made, config.join(dirs[0]))
}

/// The account directory `dir` put where TASK-699 kept it: named `name`,
/// with no nickname file.
fn to_name_dir(config: &Path, name: &str, dir: &Path) {
    let _ = std::fs::remove_file(dir.join(NAME_FILE));
    let named = config.join(name);
    if dir != named {
        std::fs::rename(dir, &named).expect("to the name's directory");
    }
}

/// Where a build before TASK-699 kept the key and seed of `name`.
fn stem_paths(config: &Path, name: &str) -> (PathBuf, PathBuf) {
    let stem = hashed_stem(&name_salt(config).expect("salt"), name);
    (
        config.join(format!("{stem}.{IDENTITY_EXT}")),
        config.join(format!("{stem}.{SEED_EXT}")),
    )
}

/// The account directory `dir` put where a build before TASK-699 kept it:
/// the key and seed under the name's hashed stem in `config`, the store
/// (if any) in the name's directory.
fn to_stem_files(config: &Path, name: &str, dir: &Path) {
    let (old_id, old_seed) = stem_paths(config, name);
    std::fs::rename(dir.join(ACCOUNT_IDENTITY_FILE), &old_id).expect("key to the stem");
    std::fs::rename(dir.join(ACCOUNT_SEED_FILE), &old_seed).expect("seed to the stem");
    let _ = std::fs::remove_file(dir.join(NAME_FILE));
    if std::fs::read_dir(dir).is_ok_and(|mut d| d.next().is_none()) {
        std::fs::remove_dir(dir).expect("drop the empty dir");
    } else {
        to_name_dir(config, name, dir);
    }
}

/// Every key on disk under `config` that opens with [`DEK`]: the key of
/// each directory and the stem files, as identity hashes.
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

/// The entries under `config` whose own name holds any of `forbidden`, in
/// any case, and how many entry names were read.
fn names_holding(config: &Path, forbidden: &[String]) -> (Vec<String>, usize) {
    let mut found = Vec::new();
    let entries = tree(config);
    for rel in entries.keys() {
        let part = Path::new(rel)
            .file_name()
            .expect("an entry name")
            .to_string_lossy()
            .to_lowercase();
        let held: BTreeSet<&String> = forbidden
            .iter()
            .filter(|f| part.contains(&f.to_lowercase()))
            .collect();
        if !held.is_empty() {
            found.push(format!("{rel} holds {held:?}"));
        }
    }
    (found, entries.len())
}

/// What a name or a key may not leave in a file name: the name, its hashed
/// stem (if the salt is there), and the key's hashes and public key, whole
/// and by their first 8 bytes.
fn forbidden_for(config: &Path, name: &str, info: &IdentityInfo) -> Vec<String> {
    let mut out = vec![name.to_string()];
    if let Ok(Some(salt)) = read_name_salt(&config.join(IDENTITY_NAME_SALT_FILE)) {
        out.push(hashed_stem(&salt, name));
    }
    for hex_value in [
        &info.identity_hash_hex,
        &info.destination_hash_hex,
        &info.public_key_hex,
    ] {
        out.push(hex_value.clone());
        out.push(hex_value[..16].to_string());
    }
    out
}

fn is_id_shaped(name: &str) -> bool {
    name.len() == 32 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// TASK-755 AC#1: a rename changes the nickname alone. Every path under
/// `config` is the same before and after, every file holds the same bytes
/// but the one that keeps the nickname, and the account opens under the
/// new name with its key, phrase and store; the old name finds nothing.
#[test]
fn a_rename_changes_only_the_nickname() {
    let dir = scene_dir("rename");
    let config = dir.join("config");
    let (made, _) = create(&config, NAME, true);
    let before = tree(&config);
    let api = api(&config);
    let renamed = api.identity_rename(NAME.into(), "Ann B".into());
    let after = tree(&config);
    let loaded = api
        .identity_load("Ann B".into())
        .map(|i| i.identity_hash_hex);
    let phrase = api.identity_mnemonic("Ann B".into());
    let marker = api
        .open_store("Ann B")
        .and_then(|s| {
            s.test_query_rows("SELECT side FROM side_marker")
                .map_err(FfiError::from)
        })
        .map(|rows| rows.concat().concat());
    let old = api.identity_load(NAME.into());
    drop(api);
    let _ = std::fs::remove_dir_all(&dir);

    renamed.expect("the rename");
    let paths = |t: &BTreeMap<String, String>| t.keys().cloned().collect::<BTreeSet<_>>();
    assert_eq!(
        paths(&after),
        paths(&before),
        "a path changed in the rename"
    );
    let changed: Vec<&String> = before
        .iter()
        .filter(|(k, v)| after.get(*k) != Some(v))
        .map(|(k, _)| k)
        .collect();
    assert!(
        changed.len() == 1 && changed[0].ends_with(NAME_FILE),
        "files changed by the rename, of {}: {changed:?}",
        before.len()
    );
    assert_eq!(loaded.ok(), Some(made.identity_hash_hex), "the key");
    assert_eq!(phrase.ok(), made.mnemonic, "the phrase");
    assert_eq!(marker.ok().as_deref(), Some("kept"), "the store");
    assert!(
        matches!(old, Err(FfiError::NotFound(_))),
        "the old name: {old:?}"
    );
}

/// TASK-755 AC#2: no file or directory name under `config_dir` holds an
/// account's name, its hashed stem or a value of its key. The scene has an
/// account made here, one restored from a copy, one renamed, one on the
/// TASK-699 layout and one from before it (both opened once since). The
/// detector is checked on the scene before those two moved: it finds them.
#[test]
fn no_entry_name_holds_a_name_its_hash_or_a_key_value() {
    let dir = scene_dir("listing");
    let config = dir.join("config");
    let mut forbidden = Vec::new();
    let (made, _) = create(&config, NAME, true);
    forbidden.extend(forbidden_for(&config, NAME, &made));
    let (renamed, _) = create(&config, "bob", true);
    forbidden.extend(forbidden_for(&config, "bob", &renamed));
    let copy = {
        let (sign_seed, enc_seed) = mnemonic::derive_seeds(&ENTROPY);
        let id = PrivateIdentity::from_seeds(sign_seed, enc_seed);
        BackupContent {
            identity: build_identity_info("carol", &id, None).expect("info"),
            name: "carol".into(),
            dek: DEK.to_vec(),
            entropy: ENTROPY.to_vec(),
            db: Vec::new(),
        }
    };
    apply_restore(&config.to_string_lossy(), &copy, false, |_, _| Ok(())).expect("restore");
    forbidden.extend(forbidden_for(&config, "carol", &copy.identity));
    let (dave, dave_dir) = create(&config, "dave", true);
    to_name_dir(&config, "dave", &dave_dir);
    let (erin, erin_dir) = create(&config, "erin", true);
    to_stem_files(&config, "erin", &erin_dir);
    forbidden.extend(forbidden_for(&config, "dave", &dave));
    forbidden.extend(forbidden_for(&config, "erin", &erin));
    let (control, _) = names_holding(&config, &forbidden);

    let api = api(&config);
    let renamed_to = api.identity_rename("bob".into(), "Bob Two".into());
    forbidden.push("Bob Two".into());
    let opened: Vec<_> = [NAME, "Bob Two", "carol", "dave", "erin"]
        .into_iter()
        .map(|n| (n, api.identity_load(n.into()).map(|i| i.identity_hash_hex)))
        .collect();
    drop(api);
    let (found, read) = names_holding(&config, &forbidden);
    let accounts: Vec<String> = top_entries(&config)
        .into_iter()
        .filter(|n| config.join(n).join(ACCOUNT_IDENTITY_FILE).is_file())
        .collect();
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        control.iter().any(|f| f.starts_with("dave "))
            && control.iter().any(|f| f.contains(".identity holds")),
        "the detector misses the earlier layouts: {control:?}"
    );
    renamed_to.expect("the rename");
    let want = [
        &made.identity_hash_hex,
        &renamed.identity_hash_hex,
        &copy.identity.identity_hash_hex,
        &dave.identity_hash_hex,
        &erin.identity_hash_hex,
    ];
    for ((name, got), want) in opened.iter().zip(want) {
        assert_eq!(got.as_ref().ok(), Some(want), "{name} opens with its key");
    }
    assert!(read >= 20, "entry names read: {read}");
    assert!(
        found.is_empty(),
        "{} of {read} entry names hold what they may not:\n{}",
        found.len(),
        found.join("\n")
    );
    assert_eq!(accounts.len(), 5, "account directories: {accounts:?}");
    assert!(
        accounts.iter().all(|a| is_id_shaped(a)),
        "account directories not named by an id: {accounts:?}"
    );
}

/// TASK-755: the id is random, not derived from the key or the name: the
/// same copy restored on two devices gets two ids. Each id passes the
/// rule of names (TASK-731), as the nickname does.
#[test]
fn the_account_id_is_random_not_from_the_key() {
    let mut ids = Vec::new();
    for side in ["one", "two"] {
        let dir = scene_dir(side);
        let config = dir.join("config");
        let (sign_seed, enc_seed) = mnemonic::derive_seeds(&ENTROPY);
        let id = PrivateIdentity::from_seeds(sign_seed, enc_seed);
        let copy = BackupContent {
            identity: build_identity_info(NAME, &id, None).expect("info"),
            name: NAME.into(),
            dek: DEK.to_vec(),
            entropy: ENTROPY.to_vec(),
            db: Vec::new(),
        };
        apply_restore(&config.to_string_lossy(), &copy, false, |_, _| Ok(())).expect("restore");
        let dirs: Vec<String> = top_entries(&config)
            .into_iter()
            .filter(|n| config.join(n).is_dir())
            .collect();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(dirs.len(), 1, "{side}: {dirs:?}");
        ids.push(dirs[0].clone());
    }
    assert_ne!(ids[0], ids[1], "one key, one name, two devices: one id");
    for id in &ids {
        assert!(is_id_shaped(id), "not an id: {id:?}");
        assert_eq!(
            backup_name_refusal(id),
            None,
            "the rule of names refuses {id:?}"
        );
    }
}

/// A crash: unwinds without running any cleanup the code would run on an
/// error, and without the panic hook's noise.
struct Crash;

/// Settle `name` under `config` as the first use after an upgrade does,
/// every step that changes the disk reported to `seam`.
fn settle_with_seam(config: &Path, name: &str, seam: LayoutSeam<'_>) -> Result<(), FfiError> {
    let _turn = account_layout_turn();
    settle_account(config, name, Some(&DEK), false, seam).map(drop)
}

/// Settle [`NAME`], crashing right after the `cut`-th step that changes
/// the disk (never with `None`). Returns the steps that ran.
fn settle_cut(config: &Path, cut: Option<usize>) -> Vec<LayoutStep> {
    let mut steps = Vec::new();
    let mut changes = 0;
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        settle_with_seam(config, NAME, &mut |step| {
            if step.changes_disk() {
                steps.push(step.clone());
                changes += 1;
                if Some(changes) == cut {
                    std::panic::resume_unwind(Box::new(Crash));
                }
            }
        })
    }));
    match (cut, outcome) {
        (None, Ok(Ok(()))) => {}
        (Some(_), Err(crash)) if crash.is::<Crash>() => {}
        (cut, other) => panic!("cut {cut:?}: the move ended with {other:?}"),
    }
    steps
}

/// The earlier layouts an account moves from.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Earlier {
    /// TASK-699: the account's directory named by its name.
    NameDir { with_store: bool },
    /// Before TASK-699: key and seed under the name's hashed stem.
    StemFiles { with_store: bool },
    /// The current layout with a copy of its own key and seed under the
    /// stem, as a build before TASK-699 run over it leaves them.
    StrayCopy,
    /// The current layout with another key and seed under the stem.
    StrayOther,
}

/// [`NAME`] on the `earlier` layout under `config`: its info, and the
/// other key's for [`Earlier::StrayOther`].
fn earlier_account(config: &Path, earlier: Earlier) -> (IdentityInfo, Option<IdentityInfo>) {
    match earlier {
        Earlier::NameDir { with_store } => {
            let (made, dir) = create(config, NAME, with_store);
            to_name_dir(config, NAME, &dir);
            (made, None)
        }
        Earlier::StemFiles { with_store } => {
            let (made, dir) = create(config, NAME, with_store);
            to_stem_files(config, NAME, &dir);
            (made, None)
        }
        Earlier::StrayCopy => {
            let (made, dir) = create(config, NAME, true);
            let (old_id, old_seed) = stem_paths(config, NAME);
            std::fs::copy(dir.join(ACCOUNT_IDENTITY_FILE), old_id).expect("copy key");
            std::fs::copy(dir.join(ACCOUNT_SEED_FILE), old_seed).expect("copy seed");
            (made, None)
        }
        Earlier::StrayOther => {
            let (made, _) = create(config, NAME, true);
            let (other, other_dir) = create(config, "carol", false);
            let (old_id, old_seed) = stem_paths(config, NAME);
            std::fs::rename(other_dir.join(ACCOUNT_IDENTITY_FILE), old_id).expect("move key");
            std::fs::rename(other_dir.join(ACCOUNT_SEED_FILE), old_seed).expect("move seed");
            std::fs::remove_dir_all(other_dir).expect("drop carol's dir");
            (made, Some(other))
        }
    }
}

/// TASK-755 AC#3: an account on an earlier layout moves to its id; the
/// move cut right after any step that changes the disk loses no key and
/// is finished by the next use of the name. After it the account opens
/// with its key, phrase and store, every key on disk before still opens,
/// and no entry name holds the name, its stem or a value of the key. Every
/// step is cut once; the steps are enumerated by an uncut move.
#[test]
#[allow(clippy::print_stderr)] // the count of cuts is the proof they ran, printed on green too
fn a_move_to_the_id_cut_at_any_step_loses_no_key() {
    let mut wrong = Vec::new();
    let mut exercised = BTreeMap::<String, usize>::new();
    for earlier in [
        Earlier::NameDir { with_store: true },
        Earlier::NameDir { with_store: false },
        Earlier::StemFiles { with_store: true },
        Earlier::StemFiles { with_store: false },
        Earlier::StrayCopy,
        Earlier::StrayOther,
    ] {
        let dir = scene_dir("move-count");
        let config = dir.join("config");
        earlier_account(&config, earlier);
        let steps = settle_cut(&config, None);
        let _ = std::fs::remove_dir_all(&dir);
        if steps.len() < 2 {
            wrong.push(format!("{earlier:?}: the move took {steps:?}"));
        }
        for k in 0..=steps.len() {
            let dir = scene_dir("move-cut");
            let config = dir.join("config");
            let (made, other) = earlier_account(&config, earlier);
            let before = keys_on_disk(&config);
            let cut = (k < steps.len()).then_some(k + 1);
            settle_cut(&config, cut);
            *exercised.entry(format!("{earlier:?}")).or_default() += 1;
            let api = api(&config);
            let loaded = api.identity_load(NAME.into()).map(|i| i.identity_hash_hex);
            let phrase = api.identity_mnemonic(NAME.into());
            let marker = matches!(
                earlier,
                Earlier::NameDir { with_store: true } | Earlier::StemFiles { with_store: true }
            )
            .then(|| {
                api.open_store(NAME)
                    .and_then(|s| {
                        s.test_query_rows("SELECT side FROM side_marker")
                            .map_err(FfiError::from)
                    })
                    .map(|rows| rows.concat().concat())
            });
            drop(api);
            let after = keys_on_disk(&config);
            let mut forbidden = forbidden_for(&config, NAME, &made);
            if let Some(o) = &other {
                forbidden.extend(forbidden_for(&config, "carol", o));
            }
            let (held, _) = names_holding(&config, &forbidden);
            let _ = std::fs::remove_dir_all(&dir);
            let at = match cut {
                Some(c) => format!(
                    "{earlier:?}, cut {c}/{} after {:?}",
                    steps.len(),
                    steps[c - 1]
                ),
                None => format!("{earlier:?}, uncut"),
            };
            let lost: Vec<_> = before.iter().filter(|k| !after.contains(k)).collect();
            if loaded.as_ref().ok() != Some(&made.identity_hash_hex)
                || phrase.as_ref().ok() != made.mnemonic.as_ref()
            {
                wrong.push(format!(
                    "{at}: opens {loaded:?}, phrase ok {}",
                    phrase.as_ref().ok() == made.mnemonic.as_ref()
                ));
            }
            if let Some(m) = &marker {
                if m.as_deref().ok() != Some("kept") {
                    wrong.push(format!("{at}: store {m:?}"));
                }
            }
            if !lost.is_empty() {
                wrong.push(format!("{at}: keys lost {lost:?}"));
            }
            if !held.is_empty() {
                wrong.push(format!("{at}: names {held:?}"));
            }
        }
    }
    eprintln!("cuts exercised (with the uncut end): {exercised:?}");
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(
        exercised.values().all(|n| *n >= 3),
        "cuts exercised: {exercised:?}"
    );
}

/// Whether any file under `config` holds `needle`, and how many files were
/// read.
fn files_holding(config: &Path, needle: &[u8]) -> (Vec<String>, usize) {
    let entries = tree(config);
    let files: Vec<&String> = entries
        .iter()
        .filter(|(_, hash)| !hash.is_empty())
        .map(|(rel, _)| rel)
        .collect();
    let holding = files
        .iter()
        .filter(|rel| {
            std::fs::read(config.join(rel))
                .expect("read")
                .windows(needle.len())
                .any(|w| w == needle)
        })
        .map(|rel| (*rel).clone())
        .collect();
    (holding, files.len())
}

/// TASK-755: with a device key the nickname is sealed like the key: no
/// file under `config_dir` holds the name's bytes, after a create, a store
/// and a rename. Control: without a device key the nickname file holds the
/// name in the clear, and the detector finds it there.
#[test]
fn the_nickname_is_sealed_under_the_device_key() {
    const NICK: &str = "Nickname-Marker-755";
    const RENAMED: &str = "Renamed-Marker-755";
    let dir = scene_dir("sealed");
    let (sealed, clear) = (dir.join("sealed"), dir.join("clear"));
    create(&sealed, NICK, true);
    api(&sealed)
        .identity_rename(NICK.into(), RENAMED.into())
        .expect("rename");
    let plain = NodeApi::new(clear.to_string_lossy().into_owned(), None).expect("api");
    plain.identity_create(NICK.into(), false).expect("identity");
    drop(plain);
    let found = [NICK, RENAMED].map(|n| files_holding(&sealed, n.as_bytes()));
    let control = files_holding(&clear, NICK.as_bytes());
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        control.0.len() == 1 && control.0[0].ends_with(NAME_FILE),
        "control: the clear nickname is not found where it is: {control:?}"
    );
    for (name, (holding, read)) in [NICK, RENAMED].iter().zip(found) {
        assert!(read >= 4, "files read: {read}");
        assert!(
            holding.is_empty(),
            "{} of {read} files hold {name:?}: {holding:?}",
            holding.len()
        );
    }
}
