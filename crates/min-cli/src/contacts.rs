// SPDX-License-Identifier: Apache-2.0
//! TASK-458: the CLI's contacts — the addresses whose card was taken in with
//! `card-add`. `known_destinations` cannot say it: every announce heard
//! writes a row there. Only a contact becomes the chat's peer by writing
//! first, and only a contact's files download without `/get`.
//!
//! One file next to the identity, `account.contacts`, one hex address per
//! line; read on every message, so a `card-add` in another terminal counts
//! at once in a running `run`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use min_identity::ADDRESS_LEN;

/// A contact's LXMF delivery address.
pub(crate) type Address = [u8; ADDRESS_LEN];

/// The contacts file of the identity stored at `identity_path`.
pub(crate) fn path_for(identity_path: &Path) -> PathBuf {
    identity_path.with_extension(crate::account::CONTACTS_EXT)
}

/// The contacts in `path`; none while the file does not exist. Blocking.
pub(crate) fn load(path: &Path) -> Result<HashSet<Address>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashSet::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            let bytes = hex::decode(l).ok();
            bytes
                .and_then(|b| Address::try_from(b.as_slice()).ok())
                .with_context(|| format!("{}: not an address: {l:?}", path.display()))
        })
        .collect()
}

/// Add `address` to the contacts in `path`; `false` when it is there
/// already. Blocking.
pub(crate) fn remember(path: &Path, address: &Address) -> Result<bool> {
    use std::io::Write;
    if load(path)?.contains(address) {
        return Ok(false);
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("open {}", path.display()))?;
    writeln!(file, "{}", hex::encode(address))
        .with_context(|| format!("write {}", path.display()))?;
    Ok(true)
}

#[cfg(test)]
mod tests;
