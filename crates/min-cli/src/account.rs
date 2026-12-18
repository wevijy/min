// SPDX-License-Identifier: Apache-2.0
//! TASK-775: where the CLI keeps an account — as the app does since
//! TASK-755 (`min-ffi`, `identity_files.rs`).
//!
//! An account lives in `<config_dir>/<id>/`: `id` is 16 random bytes in
//! hex, drawn when the account is made — not from its name (a listing would
//! give the name away) nor from its key (it would give away its address).
//! The name is the account's nickname, the file [`NAME_FILE`] inside. It is
//! in the clear: the app seals it under the device key and keeps it in the
//! clear without one, and the CLI has none — its key lies in the clear in
//! the same directory ([`min_identity::storage`]). A command finds the
//! account by reading the nicknames; nothing under `config_dir` is named by
//! the name.
//!
//! Builds before kept `<name>.identity`, `.wrap`, `.tls` and `.contacts` in
//! `config_dir` and the store in `<name>/`. The first command that names
//! the account moves them ([`settle`]); each step is durable before the
//! next, and a crash after any of them leaves the account where the next
//! command finds it and finishes the move.
//!
//! Several `min` processes may name one account at once (`run` in one
//! terminal, `card-add` in another), and the CLI has no lock between
//! processes: std's file lock is newer than the workspace's `rust-version`.
//! So every step is a rename, a create or a removal the file system does
//! whole, and a step that finds a path gone that was there a moment before
//! lost to another `min` doing the same: the settle starts over and finds
//! what the other made.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// The account's identity key, in its directory. The wrapper state, the
/// TLS pair and the contacts are this file with their extension
/// ([`WRAP_EXT`], [`TLS_EXT`], [`CONTACTS_EXT`]).
pub(crate) const IDENTITY_FILE: &str = "account.identity";
/// The account's nickname: its name, the one place it is on disk. The
/// app's file of the same name (`ACCOUNT_NAME_FILE` in `min-ffi`).
pub(crate) const NAME_FILE: &str = "account.name";
/// The account's store, in its directory.
pub(crate) const STORE_FILE: &str = "messages.db";
/// The file extension of the `n1` wrapper state, beside the key.
pub(crate) const WRAP_EXT: &str = "wrap";
/// The file extension of the TLS key and certificate, beside the key.
pub(crate) const TLS_EXT: &str = "tls";
/// The file extension of the contacts, beside the key.
pub(crate) const CONTACTS_EXT: &str = "contacts";
/// The file extension the layout before gave the key, `<name>.identity`.
const IDENTITY_EXT: &str = "identity";

/// The files the layout before kept as `<name>.<ext>` beside the store's
/// directory, in the order they move into it: the key last, so a key still
/// beside the directory says the move is not done.
const SIDE_EXTS: [&str; 4] = [CONTACTS_EXT, TLS_EXT, WRAP_EXT, IDENTITY_EXT];

/// Bytes of an account's id; its directory is named by their hex.
const ID_BYTES: usize = 16;

/// How many times a settle that lost a race to another `min` starts over.
/// Each loss means the other made progress; three in a row is no race but
/// a path that keeps going away, which is an error to report.
const SETTLE_ATTEMPTS: usize = 3;

/// One change a settle makes on disk, reported to a test seam: a cut after
/// any of them is a crash there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Step {
    /// The directory was created.
    Created(PathBuf),
    /// The first path was renamed to the second.
    Renamed(PathBuf, PathBuf),
    /// The file was written in place of any there.
    Written(PathBuf),
    /// The path was removed.
    Removed(PathBuf),
}

/// The seam [`Step`]s are reported to; production passes a no-op.
pub(crate) type Seam<'a> = &'a mut dyn FnMut(&Step);

/// An account of the CLI: its directory `<config_dir>/<id>/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Account {
    dir: PathBuf,
}

impl Account {
    /// The account `name` under `config_dir`, found by its nickname, an
    /// account of the layout before moved to its id first ([`settle`]). No
    /// account of that name is an error.
    pub(crate) fn open(config_dir: &Path, name: &str) -> Result<Self> {
        Self::open_with(config_dir, name, &mut |_| {})
    }

    /// [`Account::open`] with a test seam.
    pub(crate) fn open_with(config_dir: &Path, name: &str, seam: Seam<'_>) -> Result<Self> {
        find(config_dir, name, seam)?.with_context(|| {
            format!(
                "no account named {name:?} in {} — make one with `min identity-create --name <name>`",
                config_dir.display()
            )
        })
    }

    /// The account `name`, made with no key in it if there is none.
    pub(crate) fn open_or_create(config_dir: &Path, name: &str) -> Result<Self> {
        Self::open_or_create_with(config_dir, name, &mut |_| {})
    }

    /// [`Account::open_or_create`] with a test seam.
    pub(crate) fn open_or_create_with(
        config_dir: &Path,
        name: &str,
        seam: Seam<'_>,
    ) -> Result<Self> {
        match find(config_dir, name, seam)? {
            Some(account) => Ok(account),
            None => create(config_dir, name, seam),
        }
    }

    /// The account's identity key, [`IDENTITY_FILE`].
    pub(crate) fn identity(&self) -> PathBuf {
        self.dir.join(IDENTITY_FILE)
    }

    /// The account's store, [`STORE_FILE`].
    pub(crate) fn store(&self) -> PathBuf {
        self.dir.join(STORE_FILE)
    }
}

/// Refuse a name that is a path. The layout before put the name into
/// paths, and [`settle`] still looks there: `..` would reach out of
/// `config_dir`, an empty name would be `config_dir` itself.
fn check_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        anyhow::bail!("{name:?} is not an account name: empty, `.`, `..` or with a `/`");
    }
    Ok(())
}

/// The account `name`, settled; `None` when there is none. A settle that
/// lost a race to another `min` ([`lost_a_race`]) starts over.
fn find(config_dir: &Path, name: &str, seam: Seam<'_>) -> Result<Option<Account>> {
    check_name(name)?;
    let mut attempt = 1;
    loop {
        match settle(config_dir, name, seam) {
            Err(e) if attempt < SETTLE_ATTEMPTS && lost_a_race(&e) => attempt += 1,
            settled => return settled,
        }
    }
}

/// Whether `e` is a path found gone: another `min` moved it meanwhile.
fn lost_a_race(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    })
}

/// Settle what an earlier build, a crash or an older build run after this
/// one left for account `name`, then return the account:
///
/// 1. The account is the directory under `config_dir` whose nickname is
///    `name` ([`accounts_named`]); two of them is an error, nothing moved.
/// 2. Found, the files of the layout before beside it are an older build's
///    run after the move: they are not the account's, and are parked
///    ([`Earlier::park`]).
/// 3. Not found, files of the layout before are the account: they move
///    into a directory of its own ([`Earlier::migrate`]).
fn settle(config_dir: &Path, name: &str, seam: Seam<'_>) -> Result<Option<Account>> {
    let mut found = accounts_named(config_dir, name)?;
    if found.len() > 1 {
        anyhow::bail!(
            "{} account directories in {} carry the name {name:?}: {found:?}",
            found.len(),
            config_dir.display()
        );
    }
    let earlier = Earlier::of(config_dir, name)?;
    match found.pop() {
        Some(dir) => {
            earlier.park(config_dir, seam)?;
            Ok(Some(Account { dir }))
        }
        None if earlier.holds_an_account() => earlier.migrate(config_dir, name, seam).map(Some),
        None => {
            earlier.drop_leftovers(seam)?;
            Ok(None)
        }
    }
}

/// The directories under `config_dir` named like an id whose nickname is
/// `name`. A directory with no nickname (one being made, one parked) is
/// nobody's; a directory named `name` is the layout before, even when the
/// name looks like an id.
fn accounts_named(config_dir: &Path, name: &str) -> Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(config_dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("list {}", config_dir.display())),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("list {}", config_dir.display()))?;
        let file_name = entry.file_name();
        let Some(id) = file_name.to_str() else {
            continue;
        };
        let path = entry.path();
        if id == name || !is_id(id) || !path.is_dir() {
            continue;
        }
        let nickname = path.join(NAME_FILE);
        match std::fs::read(&nickname) {
            Ok(bytes) if bytes == name.as_bytes() => found.push(path),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("read {}", nickname.display())),
        }
    }
    Ok(found)
}

/// Make account `name`: its directory under a new id, then its nickname
/// in it, then a look whether another `min` made the name meanwhile. The
/// nickname is the claim; of two makes at once, the later to look sees the
/// other's claim and steps back, taking its own directory away. (Both may
/// step back; neither then takes the name, and making it again works.) A
/// crash before the nickname leaves an empty directory nobody's.
fn create(config_dir: &Path, name: &str, seam: Seam<'_>) -> Result<Account> {
    super::create_private_dir(config_dir)?;
    let dir = config_dir.join(new_id());
    create_dir_durably(&dir, seam)?;
    write_nickname(&dir, name, seam)?;
    let named = accounts_named(config_dir, name)?;
    if named != [dir.clone()] {
        remove_durably(&dir.join(NAME_FILE), seam)?;
        remove_empty_dir(&dir, seam);
        anyhow::bail!(
            "another `min` made an account named {name:?} at the same time; run the command again"
        );
    }
    Ok(Account { dir })
}

/// What the layout before left for a name: `<config_dir>/<name>.<ext>` of
/// each [`SIDE_EXTS`], the store's directory `<config_dir>/<name>/`, and
/// staging files of a write of a side file a crash cut.
struct Earlier {
    /// `<config_dir>/<name>`: the store's directory, the account's while it
    /// moves.
    dir: PathBuf,
    /// The side files there now, each with its file name in the account's
    /// directory, in [`SIDE_EXTS`] order.
    side: Vec<(PathBuf, PathBuf)>,
    /// Staging files a crash left beside a side file
    /// ([`min_identity::storage::STAGING_INFIX`]): a copy of a secret, and
    /// the name in a path. The write they were for never finished.
    leftovers: Vec<PathBuf>,
}

impl Earlier {
    /// What the layout before left for `name`. A directory named `name`
    /// that carries another nickname is another account's, and the name
    /// its id: refused, as moving or parking it would take that account
    /// away from its name.
    fn of(config_dir: &Path, name: &str) -> Result<Self> {
        let dir = config_dir.join(name);
        match std::fs::read(dir.join(NAME_FILE)) {
            Ok(nickname) if nickname != name.as_bytes() => anyhow::bail!(
                "{name:?} is the id of another account in {}; choose another name",
                config_dir.display()
            ),
            _ => {}
        }
        let side = SIDE_EXTS
            .iter()
            .map(|ext| {
                (
                    config_dir.join(format!("{name}.{ext}")),
                    Path::new(IDENTITY_FILE).with_extension(ext),
                )
            })
            .filter(|(from, _)| from.exists())
            .collect();
        let mut leftovers = Vec::new();
        if let Ok(entries) = std::fs::read_dir(config_dir) {
            let staged: Vec<_> = SIDE_EXTS
                .iter()
                .map(|ext| format!("{name}.{ext}"))
                .collect();
            for entry in entries {
                let entry = entry.with_context(|| format!("list {}", config_dir.display()))?;
                let file_name = entry.file_name();
                let Some(file_name) = file_name.to_str() else {
                    continue;
                };
                let left = staged.iter().any(|side| {
                    file_name.strip_prefix(side.as_str()).is_some_and(|rest| {
                        rest.starts_with(min_identity::storage::STAGING_INFIX)
                            || rest == min_identity::storage::LEGACY_STAGING_SUFFIX
                    })
                });
                if left {
                    leftovers.push(entry.path());
                }
            }
        }
        Ok(Self {
            dir,
            side,
            leftovers,
        })
    }

    /// Whether anything of an account is here: a side file, or a store's
    /// directory holding a file an account keeps.
    fn holds_an_account(&self) -> bool {
        !self.side.is_empty() || dir_holds_an_account(&self.dir)
    }

    /// Move the account into a directory of its own:
    ///
    /// 1. The store's directory `<name>/` is made if there is none (an
    ///    account with a key and no store yet).
    /// 2. Each side file is renamed into it ([`SIDE_EXTS`], the key last).
    ///    One whose place is taken there — an older build made it again
    ///    while a move was cut — is parked, not put over the other.
    /// 3. The nickname is written into it and read back.
    /// 4. The directory is renamed to a new id: one rename, so the account
    ///    is under the name or under the id, never half.
    ///
    /// A crash after step 3 leaves the directory under the name with the
    /// nickname in it; the next settle writes it again and renames.
    fn migrate(self, config_dir: &Path, name: &str, seam: Seam<'_>) -> Result<Account> {
        if !self.dir.is_dir() {
            if let Err(e) = create_dir_durably(&self.dir, seam) {
                // Another `min` moving the account made it first.
                if !self.dir.is_dir() {
                    return Err(e);
                }
            }
        }
        let mut clashing = Vec::new();
        for (from, file) in &self.side {
            let to = self.dir.join(file);
            if to.exists() {
                clashing.push((from.clone(), file.clone()));
            } else {
                rename_durably(from, &to, seam)?;
            }
        }
        park_files(config_dir, &clashing, seam)?;
        self.drop_leftovers(seam)?;
        if !dir_holds_an_account(&self.dir) {
            // The side files were moved by another `min`, into a directory
            // it has renamed to an id since; this one is made after it.
            remove_empty_dir(&self.dir, seam);
            return Err(std::io::Error::from(std::io::ErrorKind::NotFound))
                .with_context(|| format!("{} was moved meanwhile", self.dir.display()));
        }
        write_nickname(&self.dir, name, seam)?;
        let dir = config_dir.join(new_id());
        rename_durably(&self.dir, &dir, seam)?;
        Ok(Account { dir })
    }

    /// Put what an older build left beside the account out of the name's
    /// way, keeping it: the store's directory is renamed to an id with no
    /// nickname (any nickname in it removed first, or the name would carry
    /// two accounts), the side files go into another; nothing finds them by
    /// a name, nothing removes them. An empty store directory is removed.
    fn park(self, config_dir: &Path, seam: Seam<'_>) -> Result<()> {
        if dir_holds_an_account(&self.dir) {
            remove_durably(&self.dir.join(NAME_FILE), seam)?;
            rename_durably(&self.dir, &config_dir.join(new_id()), seam)?;
        } else {
            remove_empty_dir(&self.dir, seam);
        }
        park_files(config_dir, &self.side, seam)?;
        self.drop_leftovers(seam)
    }

    /// Remove the staging files a crash left, as the next write of their
    /// file would have; and an empty store directory under the name.
    fn drop_leftovers(&self, seam: Seam<'_>) -> Result<()> {
        for left in &self.leftovers {
            remove_durably(left, seam)?;
        }
        if !self.holds_an_account() {
            remove_empty_dir(&self.dir, seam);
        }
        Ok(())
    }
}

/// Whether `dir` is a directory holding a file an account keeps there.
fn dir_holds_an_account(dir: &Path) -> bool {
    let id = Path::new(IDENTITY_FILE);
    dir.is_dir()
        && [
            PathBuf::from(STORE_FILE),
            PathBuf::from(super::DB_KEY_FILE),
            PathBuf::from(NAME_FILE),
        ]
        .into_iter()
        .chain(SIDE_EXTS.iter().map(|ext| id.with_extension(ext)))
        .any(|file| dir.join(file).exists())
}

/// Move `files` (each to its file name) into a new directory under an id
/// and no nickname; none of them there, nothing is made.
fn park_files(config_dir: &Path, files: &[(PathBuf, PathBuf)], seam: Seam<'_>) -> Result<()> {
    if !files.iter().any(|(from, _)| from.exists()) {
        return Ok(());
    }
    let dir = config_dir.join(new_id());
    create_dir_durably(&dir, seam)?;
    for (from, file) in files {
        rename_durably(from, &dir.join(file), seam)?;
    }
    Ok(())
}

/// A new account id: 16 random bytes in hex.
fn new_id() -> String {
    hex::encode(rand::random::<[u8; ID_BYTES]>())
}

/// Whether `s` has the shape of an account id: lower-case hex of
/// [`ID_BYTES`].
fn is_id(s: &str) -> bool {
    s.len() == 2 * ID_BYTES && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Write `name` as the nickname of the account directory `dir`, in place
/// of any there, durably ([`min_identity::storage::write_owner_only_atomic`]),
/// and read it back: an account whose nickname does not read is one nobody
/// finds.
fn write_nickname(dir: &Path, name: &str, seam: Seam<'_>) -> Result<()> {
    let path = dir.join(NAME_FILE);
    min_identity::storage::write_owner_only_atomic(&path, name.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    seam(&Step::Written(path.clone()));
    let back = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    if back != name.as_bytes() {
        anyhow::bail!(
            "{}: the nickname written does not read back",
            path.display()
        );
    }
    Ok(())
}

/// Make the directory `dir` (owner-only; its parent must exist) and fsync
/// its parent.
fn create_dir_durably(dir: &Path, seam: Seam<'_>) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("mkdir {}", dir.display()))?;
    sync_parent(dir)?;
    seam(&Step::Created(dir.to_path_buf()));
    Ok(())
}

/// Rename `from` to `to` and fsync the directory of each end, so the step
/// is on disk before the next.
fn rename_durably(from: &Path, to: &Path, seam: Seam<'_>) -> Result<()> {
    std::fs::rename(from, to)
        .with_context(|| format!("rename {} to {}", from.display(), to.display()))?;
    sync_parent(to)?;
    if from.parent() != to.parent() {
        sync_parent(from)?;
    }
    seam(&Step::Renamed(from.to_path_buf(), to.to_path_buf()));
    Ok(())
}

/// Remove the file at `path` and fsync its directory; absent is fine.
fn remove_durably(path: &Path, seam: Seam<'_>) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("remove {}", path.display())),
    }
    sync_parent(path)?;
    seam(&Step::Removed(path.to_path_buf()));
    Ok(())
}

/// Remove `dir` if it is an empty directory. Best effort: an empty
/// directory holds nothing to lose, and one that is not empty — another
/// `min` moving files into it — stays.
fn remove_empty_dir(dir: &Path, seam: Seam<'_>) {
    let empty = std::fs::read_dir(dir).is_ok_and(|mut d| d.next().is_none());
    if empty && std::fs::remove_dir(dir).is_ok() {
        let _ = sync_parent(dir);
        seam(&Step::Removed(dir.to_path_buf()));
    }
}

/// Fsync the directory holding `path`: a rename, create or removal there
/// is durable after it.
fn sync_parent(path: &Path) -> Result<()> {
    let dir = path
        .parent()
        .with_context(|| format!("{} has no parent", path.display()))?;
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("fsync {}", dir.display()))
}

#[cfg(test)]
mod tests;
