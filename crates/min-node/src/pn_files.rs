// SPDX-License-Identifier: Apache-2.0
//! TASK-336 (`plans/large-files.md` §6.1, stage S7): the rules a
//! propagation node holds files by, without the store or the disk.
//!
//! - **Off, too big, full.** A node that holds no files, a file over the
//!   per-file limit, and a file the quota has no room for are refused before
//!   a byte is uploaded; nothing held is evicted (decision 2026-10-14).
//!   The quota itself is counted by the store
//!   (`min_store::Store::pn_file_reserve`); here the per-file limit and the
//!   disk guard.
//! - **The disk guard** stands apart from the quota: an upload that would
//!   leave less than the reserve free is refused, so a quota set larger than
//!   the disk does not fill it.
//! - **How long.** [`PN_FILE_TTL`] from the upload, or [`PN_FILE_AFTER_SERVED`]
//!   after the recipient fetched the last segment, whichever comes first.

use std::path::Path;
use std::time::Duration;

use crate::config::PropagationConfig;

/// How long a node holds a file for its recipient: 7 days, as the outbox
/// keeps a message (decision 2026-10-14).
pub const PN_FILE_TTL: Duration = Duration::from_secs(7 * 24 * 3600);

/// How long a file stays after the recipient fetched its last segment: an
/// hour, so a pull that failed or a file that does not open can come again
/// (decision 2026-10-14).
pub const PN_FILE_AFTER_SERVED: Duration = Duration::from_secs(3600);

/// TASK-583: how long an unfinished upload keeps its place without writing
/// a segment: an hour. A claim costs nothing, so a claim with no bytes
/// behind it must not hold the quota for the week of [`PN_FILE_TTL`]. The
/// sender loses no file by it — it keeps its copy and uploads again from
/// the start. A starting value (decision 2026-11-26: constants are
/// started and measured later).
pub const PN_FILE_STALLED: Duration = Duration::from_secs(3600);

/// TASK-583: the share of the quota one uploader's unfinished uploads may
/// take, past its first one: a quarter.
pub const PN_FILE_UPLOADER_SHARE: u64 = 4;

/// TASK-583: the bytes `cfg`'s quota lets one uploader's unfinished
/// uploads claim ([`PN_FILE_UPLOADER_SHARE`]).
pub fn uploader_claims_bytes(cfg: &PropagationConfig) -> u64 {
    cfg.file_quota_bytes / PN_FILE_UPLOADER_SHARE
}

/// Why a node will not take a file, before the quota is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PnFileRefusal {
    /// The node does not propagate, or holds no files.
    Off,
    /// The file is over the per-file limit.
    TooBig,
    /// The quota or the disk has no room for it.
    Full,
}

/// Whether a node with `cfg` may take a file of `size` plaintext bytes and
/// `sealed_len` bytes on disk while `free_disk` bytes are free (`None` when
/// the disk could not be read: refused, since the guard cannot answer).
pub fn admit(
    cfg: &PropagationConfig,
    size: u64,
    sealed_len: u64,
    free_disk: Option<u64>,
) -> Result<(), PnFileRefusal> {
    let limit = cfg.announced_max_file_bytes();
    if !cfg.enabled || limit == 0 {
        return Err(PnFileRefusal::Off);
    }
    if size > limit {
        return Err(PnFileRefusal::TooBig);
    }
    let room = free_disk.ok_or(PnFileRefusal::Full)?;
    if room.saturating_sub(sealed_len) < cfg.file_disk_reserve_bytes {
        return Err(PnFileRefusal::Full);
    }
    Ok(())
}

/// Free bytes on the file system holding `path` (or its nearest existing
/// ancestor, since the files directory appears with the first upload), as
/// an unprivileged process may use them. `None` when it cannot be read.
pub fn free_disk_bytes(path: &Path) -> Option<u64> {
    let existing = path.ancestors().find(|p| p.exists())?;
    let stat = rustix::fs::statvfs(existing).ok()?;
    Some(stat.f_bavail.saturating_mul(stat.f_frsize))
}

#[cfg(test)]
mod tests;
