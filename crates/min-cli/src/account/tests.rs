// SPDX-License-Identifier: Apache-2.0
//! TASK-775: the account's layout on disk, its move from the layout of
//! earlier builds cut at every step, and two `min` processes at one name.

use super::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The scenes' account: not hex, so no id can hold it by chance.
const NAME: &str = "wonderland-alice";

/// A fresh config directory of its own; its parent is removed with
/// [`drop_scene`].
fn scene(test: &str) -> PathBuf {
    static SCENES: AtomicUsize = AtomicUsize::new(0);
    let n = SCENES.fetch_add(1, Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("min-cli-account-{}-{test}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root.join("min")
}

fn drop_scene(config: &Path) {
    let _ = std::fs::remove_dir_all(config.parent().unwrap());
}

/// What an account of an earlier build held.
#[derive(Debug, Clone, Copy)]
enum Earlier {
    /// Key, wrapper state, TLS pair, contacts and the store.
    Whole,
    /// `identity-create` alone: the key, no store yet.
    KeyOnly,
    /// A store under a name with no key (`propagation-stats` on it).
    StoreOnly,
}

/// The files of the account `name` as a build before TASK-775 laid them
/// out — `<name>.<ext>` beside the store's directory `<name>/` — and their
/// bytes, by what they are.
fn earlier_account(config: &Path, name: &str, earlier: Earlier) -> BTreeMap<&'static str, Vec<u8>> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(config)
        .unwrap();
    let mut held = BTreeMap::new();
    let side = |ext: &str| config.join(format!("{name}.{ext}"));
    if !matches!(earlier, Earlier::StoreOnly) {
        let path = side("identity");
        let me = min_identity::PrivateIdentity::generate();
        min_identity::storage::save_identity(&path, &me, true).unwrap();
        held.insert("identity", std::fs::read(&path).unwrap());
    }
    if matches!(earlier, Earlier::Whole) {
        for (what, ext) in [
            ("wrap", WRAP_EXT),
            ("tls", TLS_EXT),
            ("contacts", CONTACTS_EXT),
        ] {
            let bytes = format!("{what} {}", hex::encode(rand::random::<[u8; 16]>())).into_bytes();
            std::fs::write(side(ext), &bytes).unwrap();
            held.insert(what, bytes);
        }
    }
    if !matches!(earlier, Earlier::KeyOnly) {
        let dir = config.join(name);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .unwrap();
        let key = hex::encode(rand::random::<[u8; 32]>()).into_bytes();
        let store = rand::random::<[u8; 64]>().to_vec();
        std::fs::write(dir.join(crate::DB_KEY_FILE), &key).unwrap();
        std::fs::write(dir.join(STORE_FILE), &store).unwrap();
        held.insert("db.key", key);
        held.insert("store", store);
    }
    held
}

/// What `account` holds, by what it is, each file reached the way
/// `main.rs` reaches it.
fn held_by(account: &Account) -> BTreeMap<&'static str, Vec<u8>> {
    let identity = account.identity();
    let store = account.store();
    [
        ("identity", identity.clone()),
        ("wrap", identity.with_extension(WRAP_EXT)),
        ("tls", identity.with_extension(TLS_EXT)),
        ("contacts", identity.with_extension(CONTACTS_EXT)),
        ("store", store.clone()),
        ("db.key", store.with_file_name(crate::DB_KEY_FILE)),
    ]
    .into_iter()
    .filter_map(|(what, path)| std::fs::read(path).ok().map(|bytes| (what, bytes)))
    .collect()
}

/// Every path under `root`, relative to it, and those of them that hold
/// `name` anywhere.
fn paths_naming(root: &Path, name: &str) -> (Vec<String>, usize) {
    let mut all = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                todo.push(path.clone());
            }
            all.push(
                path.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    let seen = all.len();
    (all.into_iter().filter(|p| p.contains(name)).collect(), seen)
}

/// The bytes of every file under `root`.
fn every_file(root: &Path) -> Vec<Vec<u8>> {
    let mut files = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                todo.push(path);
            } else {
                files.push(std::fs::read(&path).unwrap());
            }
        }
    }
    files
}

/// Open account `name`, cut (a panic, as a crash) right after the
/// `cut`-th step on disk; the steps taken.
fn settle_cut(config: &Path, name: &str, cut: Option<usize>) -> Vec<Step> {
    let mut steps = Vec::new();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        Account::open_with(config, name, &mut |step| {
            steps.push(step.clone());
            if Some(steps.len()) == cut {
                panic!("cut after step {}", steps.len());
            }
        })
    }));
    if cut.is_none() {
        outcome.expect("an uncut settle does not panic").unwrap();
    }
    steps
}

/// The detector sees a name where one is: a live control for every test
/// that finds none.
#[test]
fn paths_naming_sees_a_name_that_is_there() {
    let config = scene("detector");
    earlier_account(&config, NAME, Earlier::Whole);
    let (naming, seen) = paths_naming(&config, NAME);
    drop_scene(&config);
    // `<name>.identity`, `.wrap`, `.tls`, `.contacts`, `<name>/` and the two
    // files in it.
    assert_eq!((naming.len(), seen), (7, 7), "{naming:?}");
}

/// TASK-775: a move from the layout before cut after any of its steps —
/// a crash there — leaves an account the next command opens whole: every
/// file it held, with its bytes, where the account reaches it, and no path
/// under the config directory naming it.
#[test]
fn a_move_cut_at_any_step_leaves_a_usable_account() {
    let mut wrong = Vec::new();
    let mut exercised = 0;
    for earlier in [Earlier::Whole, Earlier::KeyOnly, Earlier::StoreOnly] {
        let config = scene("cut-count");
        earlier_account(&config, NAME, earlier);
        let steps = settle_cut(&config, NAME, None);
        drop_scene(&config);
        eprintln!("{earlier:?}: the move takes {} steps", steps.len());
        if steps.len() < 2 {
            wrong.push(format!("{earlier:?}: the move took {steps:?}"));
        }
        for k in 0..=steps.len() {
            let config = scene("cut");
            let made = earlier_account(&config, NAME, earlier);
            let cut = (k < steps.len()).then_some(k + 1);
            settle_cut(&config, NAME, cut);
            exercised += 1;
            let at = match cut {
                Some(c) => format!(
                    "{earlier:?}, cut {c}/{} after {:?}",
                    steps.len(),
                    steps[c - 1]
                ),
                None => format!("{earlier:?}, uncut"),
            };
            match Account::open(&config, NAME) {
                Err(e) => wrong.push(format!("{at}: {e:#}")),
                Ok(account) => {
                    let held = held_by(&account);
                    if held != made {
                        wrong.push(format!(
                            "{at}: holds {:?}, made {:?}",
                            held.keys().collect::<Vec<_>>(),
                            made.keys().collect::<Vec<_>>()
                        ));
                    }
                    if Account::open(&config, NAME).ok() != Some(account) {
                        wrong.push(format!("{at}: a second open finds another account"));
                    }
                }
            }
            let (naming, seen) = paths_naming(&config, NAME);
            if !naming.is_empty() || seen == 0 {
                wrong.push(format!("{at}: {naming:?} of {seen} paths name the account"));
            }
            drop_scene(&config);
        }
    }
    eprintln!("cuts exercised: {exercised}");
    assert!(
        wrong.is_empty(),
        "{} wrong of {exercised} cuts:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// TASK-775: a build before run after the move — its `card-add` makes a
/// store under the name again, its `identity-create` a key beside it. The
/// account stays the one moved, nothing those files held is lost, and no
/// path names the account.
#[test]
fn files_an_older_build_left_beside_the_account_are_parked() {
    let config = scene("parked");
    let made = earlier_account(&config, NAME, Earlier::Whole);
    let account = Account::open(&config, NAME).unwrap();
    let later = earlier_account(&config, NAME, Earlier::Whole);
    let again = Account::open(&config, NAME);
    let held = again.as_ref().ok().map(held_by);
    let files = every_file(&config);
    let lost: Vec<_> = later
        .iter()
        .filter(|(_, bytes)| !files.contains(bytes))
        .map(|(what, _)| *what)
        .collect();
    let (naming, seen) = paths_naming(&config, NAME);
    let stable = Account::open(&config, NAME).ok();
    drop_scene(&config);
    assert_eq!(again.as_ref().ok(), Some(&account), "{again:?}");
    assert_eq!(held, Some(made));
    assert!(lost.is_empty(), "lost: {lost:?}");
    assert!(
        naming.is_empty(),
        "{naming:?} of {seen} paths name the account"
    );
    assert_eq!(stable, Some(account));
}

/// TASK-775: two `min` processes making one name at once — the other one
/// runs right after this one's directory is made, or right after its
/// nickname is written — end with one account: every one that succeeds got
/// it, the name opens it, and nothing else is left beside it.
#[test]
fn a_name_made_twice_at_once_is_kept_once() {
    let mut wrong = Vec::new();
    for meanwhile in ["Created", "Written"] {
        let config = scene("twice");
        std::fs::create_dir_all(&config).unwrap();
        let mut other = None;
        let first = Account::open_or_create_with(&config, NAME, &mut |step| {
            let due = match step {
                Step::Created(_) => meanwhile == "Created",
                Step::Written(_) => meanwhile == "Written",
                _ => false,
            };
            if due && other.is_none() {
                other = Some(Account::open_or_create(&config, NAME));
            }
        });
        let opened = Account::open(&config, NAME).ok();
        let entries = std::fs::read_dir(&config).map_or(0, Iterator::count);
        drop_scene(&config);
        let Some(other) = other else {
            wrong.push(format!("after {meanwhile}: the other make never ran"));
            continue;
        };
        let made: Vec<_> = [&first, &other]
            .into_iter()
            .filter_map(|r| r.as_ref().ok())
            .collect();
        if made.is_empty() || made.iter().any(|a| Some(*a) != opened.as_ref()) {
            wrong.push(format!(
                "after {meanwhile}: made {first:?} and {other:?}, the name opens {opened:?}"
            ));
        }
        if entries != 1 {
            wrong.push(format!(
                "after {meanwhile}: {entries} entries in the config dir"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// TASK-775: two `min` processes moving one account of the layout before
/// at once — the other one runs right after this one's first step — end in
/// the one account, whole, and both get it.
#[test]
fn two_moves_of_one_account_at_once_end_in_one_account() {
    let config = scene("two-moves");
    let made = earlier_account(&config, NAME, Earlier::Whole);
    let mut other = None;
    let first = Account::open_with(&config, NAME, &mut |_| {
        if other.is_none() {
            other = Some(Account::open(&config, NAME));
        }
    });
    let held = first.as_ref().ok().map(held_by);
    let (naming, seen) = paths_naming(&config, NAME);
    let stable = Account::open(&config, NAME).ok();
    drop_scene(&config);
    let other = other.expect("the other move ran");
    assert_eq!(
        first.as_ref().ok(),
        other.as_ref().ok(),
        "{first:?} / {other:?}"
    );
    assert_eq!(held, Some(made));
    assert!(
        naming.is_empty(),
        "{naming:?} of {seen} paths name the account"
    );
    assert_eq!(stable.as_ref(), first.as_ref().ok());
}

/// TASK-775: a name that is a path — empty, `.`, `..`, with a separator —
/// is refused before anything is read or made: the layout before put the
/// name into paths, so `..` would reach out of the config directory.
#[test]
fn a_name_that_is_a_path_is_refused() {
    let config = scene("refused");
    let mut taken = Vec::new();
    for name in ["", ".", "..", "a/b", "../escape"] {
        if Account::open_or_create(&config, name).is_ok() {
            taken.push(name);
        }
    }
    let (_, seen) = paths_naming(config.parent().unwrap(), "");
    drop_scene(&config);
    assert!(taken.is_empty(), "taken: {taken:?}");
    assert_eq!(seen, 0, "something was made");
}

/// TASK-775: a name that is the id of another account's directory is
/// refused, and that account keeps its name: taken as the layout before,
/// its directory would be moved or parked away from its nickname.
#[test]
fn a_name_that_is_another_accounts_id_is_refused() {
    let config = scene("id-name");
    let first = Account::open_or_create(&config, NAME).unwrap();
    let id = first.dir.file_name().unwrap().to_str().unwrap().to_owned();
    let taken = Account::open_or_create(&config, &id);
    let still = Account::open(&config, NAME).ok();
    drop_scene(&config);
    assert!(taken.is_err(), "{taken:?}");
    assert_eq!(still, Some(first));
}

/// TASK-775: a store directory of the layout before that is a symlink to
/// elsewhere (a store kept on another disk) moves with the account: the
/// link is renamed to the id, and its files stay where it points.
#[test]
fn a_symlinked_store_directory_moves_with_the_account() {
    let config = scene("symlink");
    let made = earlier_account(&config, NAME, Earlier::Whole);
    let elsewhere = config.parent().unwrap().join("elsewhere");
    std::fs::rename(config.join(NAME), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, config.join(NAME)).unwrap();
    let account = Account::open(&config, NAME);
    let held = account.as_ref().ok().map(held_by);
    let (naming, seen) = paths_naming(&config, NAME);
    let stable = Account::open(&config, NAME).ok();
    drop_scene(&config);
    assert_eq!(held, Some(made), "{account:?}");
    assert!(
        naming.is_empty(),
        "{naming:?} of {seen} paths name the account"
    );
    assert_eq!(stable.as_ref(), account.as_ref().ok());
}

/// TASK-775: staging files a crash left beside a side file of the layout
/// before (a copy of a secret under the name) go with the move, as the
/// next write of their file would have swept them.
#[test]
fn a_staging_file_an_earlier_build_left_goes_with_the_move() {
    let config = scene("leftovers");
    let made = earlier_account(&config, NAME, Earlier::Whole);
    let left = [
        format!("{NAME}.identity{}1-0", min_identity::storage::STAGING_INFIX),
        format!(
            "{NAME}.wrap{}",
            min_identity::storage::LEGACY_STAGING_SUFFIX
        ),
    ];
    for file in &left {
        std::fs::write(config.join(file), b"secret").unwrap();
    }
    let (before, _) = paths_naming(&config, NAME);
    let held = Account::open(&config, NAME).ok().map(|a| held_by(&a));
    let (naming, seen) = paths_naming(&config, NAME);
    drop_scene(&config);
    assert_eq!(before.len(), 9, "{before:?}");
    assert_eq!(held, Some(made));
    assert!(
        naming.is_empty(),
        "{naming:?} of {seen} paths name the account"
    );
}

/// TASK-775: an account's id is drawn, not derived: one name made in two
/// config directories gets two ids, neither of them the name in hex. (The
/// key is written after the account is made, so the id cannot come from
/// it.)
#[test]
fn the_account_id_is_drawn_not_derived_from_the_name() {
    let configs = [scene("drawn"), scene("drawn")];
    let ids: Vec<String> = configs
        .iter()
        .map(|config| {
            let account = Account::open_or_create(config, NAME).unwrap();
            account
                .dir
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    configs.iter().for_each(|config| drop_scene(config));
    assert_ne!(ids[0], ids[1]);
    assert!(ids.iter().all(|id| *id != hex::encode(NAME)), "{ids:?}");
}
