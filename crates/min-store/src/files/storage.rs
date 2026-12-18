// SPDX-License-Identifier: Apache-2.0
//! TASK-338 (plan `large-files.md` §6.1, D10): the space files take, and
//! freeing it.
//!
//! A file is **held** when its content sits on this device: sealed here, or
//! pulled whole, and not dropped since. Dropping removes the content and
//! keeps the row with its key, so a file a peer sent can be pulled again;
//! one this device sent is gone for every recipient that has not pulled it.
//!
//! A file this device sent is **pinned** while a live message carries it to
//! a peer that has not said "downloaded" (`file_acks`) and the message is
//! younger than the hold period: the recipient pulls from this copy and has
//! nowhere else to pull from. The hold bounds it, because a recipient may
//! never come back. Clearing the cache and the keep-files period spare a
//! pinned file; only "free anyway" ([`DropScope::All`]) takes it. A file a
//! propagation node holds for that peer (TASK-336) has somewhere else to be
//! pulled from, and is not pinned for it.
//!
//! TASK-813: the files of chats are the person's data, not a cache. A file
//! is **received** when this device pulled it from a peer, so it can be
//! pulled again while that peer keeps it; one sealed here (sent) has
//! nowhere to come back from. "Clear cache" takes only downloads stopped
//! half-way ([`Store::files_drop_partial`]); deleting the files of chats is
//! its own act, by origin ([`DropScope::Received`], [`DropScope::Sent`]);
//! the keep-files period takes received files only.

use min_crypto::file_seal::{self, FILE_ID_LEN};
use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use super::{
    corrupt, pulling_file_path, remove_if_present, sealed_path, TransferState, UploadState,
};
use crate::outbox::Status;
use crate::{Result, Store};

/// Which held files a drop takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropScope {
    /// The keep-files period: unpinned received files pulled whole at or
    /// before this wall-clock instant. A file pulled again after a drop
    /// starts its period over. TASK-813: never a file sealed here.
    HeldSince(i64),
    /// "Delete the files of chats": the unpinned files of chats, received
    /// and sent, that no note in Saved names.
    Unpinned,
    /// TASK-813: of [`DropScope::Unpinned`], the received files.
    Received,
    /// TASK-813: of [`DropScope::Unpinned`], the files sealed here.
    Sent,
    /// "Free anyway": pinned files too; their recipients will not get them.
    All,
}

/// Bytes and files, as one line of the storage screen counts them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FilesTally {
    /// Plaintext bytes.
    pub bytes: u64,
    /// Distinct files.
    pub files: u64,
}

/// The files of one chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatFilesUsage {
    /// The peer the chat is with.
    pub peer: [u8; ADDRESS_LEN],
    /// Every held file of the chat.
    pub held: FilesTally,
    /// Of those, the ones waiting for the peer to download them.
    pub pinned: FilesTally,
    /// TASK-813: of those, what [`DropScope::Received`] takes in this chat.
    pub received: FilesTally,
    /// TASK-813: of those, what [`DropScope::Sent`] takes in this chat.
    pub sent: FilesTally,
}

/// The space files take on this device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilesUsage {
    /// Every held file, each counted once.
    pub held: FilesTally,
    /// Of those, the pinned ones.
    pub pinned: FilesTally,
    /// TASK-813: of those, the ones a note in Saved names and that are not
    /// pinned: kept until the note goes.
    pub noted: FilesTally,
    /// TASK-813: of those, what [`DropScope::Received`] takes.
    pub received: FilesTally,
    /// TASK-813: of those, what [`DropScope::Sent`] takes.
    pub sent: FilesTally,
    /// TASK-813: downloads stopped half-way, which
    /// [`Store::files_drop_partial`] takes; `bytes` are what their partial
    /// files take on disk, not plaintext.
    pub partial: FilesTally,
    /// Per chat, largest first. A file in two chats counts in both.
    pub chats: Vec<ChatFilesUsage>,
}

/// A held file, as a backup carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldFile {
    /// The file's id, which names its sealed file.
    pub file_id: [u8; FILE_ID_LEN],
    /// Bytes its sealed file has, by the size and chunk length of its row.
    pub sealed_len: u64,
}

/// SQL condition: the content of `files` is on this device. A pull not yet
/// done holds at most a partial file, which is not counted.
fn held() -> String {
    format!(
        "files.dropped_at_ms IS NULL AND NOT EXISTS (SELECT 1 FROM file_transfers t \
         WHERE t.file_id = files.file_id AND t.state != {})",
        TransferState::Done.code()
    )
}

/// SQL condition: a live message younger than the hold (`?1` is its cutoff)
/// carries `files` to a peer that has not acknowledged it, and no
/// propagation node holds the file for that peer (TASK-336). A note in
/// Saved (TASK-457) goes to no peer, so it pins nothing; [`noted`] keeps
/// its file.
fn pinned() -> String {
    format!(
        "EXISTS (SELECT 1 FROM outbox o WHERE o.file_id = files.file_id \
         AND o.deleted_at_ms IS NULL AND o.status != '{}' AND o.created_at_ms > ?1 AND NOT EXISTS \
         (SELECT 1 FROM file_acks a WHERE a.file_id = o.file_id AND a.peer = o.dest_hash) \
         AND NOT EXISTS (SELECT 1 FROM file_uploads u WHERE u.file_id = o.file_id \
         AND u.recipient = o.dest_hash AND u.state = {}))",
        Status::Local.as_str(),
        UploadState::OnNode.code()
    )
}

/// SQL rows `(file_id, peer)`: the chats a file is in, by its live messages.
const CHATS_OF_FILES: &str = "SELECT file_id, from_hash AS peer FROM inbox \
     WHERE file_id IS NOT NULL AND deleted_at_ms IS NULL \
     UNION SELECT file_id, dest_hash FROM outbox \
     WHERE file_id IS NOT NULL AND deleted_at_ms IS NULL";

/// TASK-457: SQL condition: a note in Saved names `files`. A note's file
/// has nowhere to be pulled again from, so only "free anyway" takes it. It
/// is not pinned: pinned counts what waits for a peer.
fn noted() -> String {
    format!(
        "EXISTS (SELECT 1 FROM outbox n WHERE n.file_id = files.file_id \
         AND n.status = '{}' AND n.deleted_at_ms IS NULL)",
        Status::Local.as_str()
    )
}

/// TASK-813: SQL condition: this device pulled `files` from a peer, so it
/// can be pulled again while that peer keeps it. A file with no pull was
/// sealed here, and nothing serves it back.
const RECEIVED: &str = "EXISTS (SELECT 1 FROM file_transfers r WHERE r.file_id = files.file_id)";

/// TASK-813: SQL condition: "delete the files of chats" may take `files`:
/// a live message of a chat names it, it waits for no recipient, and no
/// note keeps it. A file sealed for a message not yet written is in no chat.
fn deletable() -> String {
    format!(
        "files.file_id IN (SELECT file_id FROM ({CHATS_OF_FILES})) AND NOT {} AND NOT {}",
        pinned(),
        noted()
    )
}

/// The scopes' SQL condition, with `?1` the hold cutoff and `?2` the
/// keep-files cutoff.
fn scope_condition(scope: DropScope) -> String {
    match scope {
        DropScope::HeldSince(_) => format!(
            "NOT {} AND NOT {} AND {RECEIVED} AND COALESCE((SELECT t.updated_at_ms \
             FROM file_transfers t WHERE t.file_id = files.file_id), files.created_at_ms) <= ?2",
            pinned(),
            noted()
        ),
        DropScope::Unpinned => deletable(),
        DropScope::Received => format!("{} AND {RECEIVED}", deletable()),
        DropScope::Sent => format!("{} AND NOT {RECEIVED}", deletable()),
        DropScope::All => "1".into(),
    }
}

impl Store {
    /// `peer` says it has `file_id` whole. Recorded only when this device
    /// sent the file to `peer` in a live message: anything else is a claim
    /// about a file `peer` was never offered. `Ok(true)` when recorded now.
    pub fn file_ack_record(
        &self,
        file_id: &[u8; FILE_ID_LEN],
        peer: &[u8; ADDRESS_LEN],
        now_ms: i64,
    ) -> Result<bool> {
        if !self.file_sent_to(file_id, peer)? {
            return Ok(false);
        }
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO file_acks (file_id, peer, at_ms) VALUES (?1, ?2, ?3)",
            params![&file_id[..], &peer[..], now_ms],
        )?;
        Ok(inserted == 1)
    }

    /// Whether a recipient said it has `file_id` whole. Files go to one
    /// peer each, so any acknowledgement is the recipient's.
    pub fn file_acked(&self, file_id: &[u8; FILE_ID_LEN]) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM file_acks WHERE file_id = ?1 LIMIT 1",
                params![&file_id[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// The space held files take, in total and per chat. `hold_cutoff_ms`
    /// is the wall-clock instant before which a sent file is no longer
    /// pinned (`now - hold`).
    pub fn files_usage(&self, hold_cutoff_ms: i64) -> Result<FilesUsage> {
        let held = held();
        let total = |condition: &str| -> Result<FilesTally> {
            let (bytes, files) = self.conn.query_row(
                &format!(
                    "SELECT COALESCE(SUM(size), 0), COUNT(*) FROM files \
                     WHERE {held} AND {condition}"
                ),
                params![hold_cutoff_ms],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )?;
            Ok(FilesTally {
                bytes: bytes as u64,
                files: files as u64,
            })
        };
        let held_total = total("?1 = ?1")?;
        let pinned_total = total(&pinned())?;
        let noted_total = total(&format!("{} AND NOT {}", noted(), pinned()))?;
        let received = scope_condition(DropScope::Received);
        let sent = scope_condition(DropScope::Sent);
        let received_total = total(&received)?;
        let sent_total = total(&sent)?;
        let mut stmt = self.conn.prepare(&format!(
            "SELECT c.peer, SUM(files.size), COUNT(*), \
             SUM(CASE WHEN p THEN files.size ELSE 0 END), SUM(p), \
             SUM(CASE WHEN rx THEN files.size ELSE 0 END), SUM(rx), \
             SUM(CASE WHEN tx THEN files.size ELSE 0 END), SUM(tx) \
             FROM (SELECT files.file_id, {} AS p, {received} AS rx, {sent} AS tx \
             FROM files WHERE {held}) h \
             JOIN files ON files.file_id = h.file_id \
             JOIN ({CHATS_OF_FILES}) c ON c.file_id = h.file_id \
             GROUP BY c.peer ORDER BY SUM(files.size) DESC, c.peer",
            pinned()
        ))?;
        let tally = |bytes: i64, files: i64| FilesTally {
            bytes: bytes as u64,
            files: files as u64,
        };
        let rows = stmt
            .query_map(params![hold_cutoff_ms], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    tally(r.get(1)?, r.get(2)?),
                    tally(r.get(3)?, r.get(4)?),
                    tally(r.get(5)?, r.get(6)?),
                    tally(r.get(7)?, r.get(8)?),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let chats = rows
            .into_iter()
            .map(|(peer, held, pinned, received, sent)| {
                Ok(ChatFilesUsage {
                    peer: peer
                        .as_slice()
                        .try_into()
                        .map_err(|_| corrupt("chat peer width"))?,
                    held,
                    pinned,
                    received,
                    sent,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let partial =
            self.partial_pulls(None)?
                .iter()
                .fold(FilesTally::default(), |sum, (_, bytes)| FilesTally {
                    bytes: sum.bytes + bytes,
                    files: sum.files + 1,
                });
        Ok(FilesUsage {
            held: held_total,
            pinned: pinned_total,
            noted: noted_total,
            received: received_total,
            sent: sent_total,
            partial,
            chats,
        })
    }

    /// TASK-813: the downloads stopped half-way, from `peer` or from
    /// anyone: each pull not done whose partial file holds bytes, with
    /// those bytes. An in-memory store has none.
    fn partial_pulls(
        &self,
        peer: Option<&[u8; ADDRESS_LEN]>,
    ) -> Result<Vec<([u8; FILE_ID_LEN], u64)>> {
        let Ok(dir) = self.files_dir() else {
            return Ok(Vec::new());
        };
        let mut stmt = self.conn.prepare(
            "SELECT file_id FROM file_transfers WHERE state != ?1 AND (?2 IS NULL OR peer = ?2)",
        )?;
        let ids = stmt
            .query_map(
                params![TransferState::Done.code(), peer.map(|p| &p[..])],
                |r| r.get::<_, Vec<u8>>(0),
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut partial = Vec::new();
        for id in ids {
            let id: [u8; FILE_ID_LEN] = id
                .as_slice()
                .try_into()
                .map_err(|_| corrupt("file_id width"))?;
            let bytes = match std::fs::metadata(pulling_file_path(&dir, &id)) {
                Ok(meta) => meta.len(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
                Err(e) => return Err(e.into()),
            };
            if bytes > 0 {
                partial.push((id, bytes));
            }
        }
        Ok(partial)
    }

    /// TASK-813, "Clear cache": remove the partial files of the downloads
    /// stopped half-way, from `peer` or from anyone. Each pull keeps its
    /// state and starts over from its first segment. Returns what was
    /// freed, as [`FilesUsage::partial`] counts it. `now_ms` is wall-clock.
    pub fn files_drop_partial(
        &self,
        peer: Option<&[u8; ADDRESS_LEN]>,
        now_ms: i64,
    ) -> Result<FilesTally> {
        let Ok(dir) = self.files_dir() else {
            return Ok(FilesTally::default());
        };
        let partial = self.partial_pulls(peer)?;
        let tx = self.conn.unchecked_transaction()?;
        for (id, _) in &partial {
            tx.execute(
                "UPDATE file_transfers SET next_segment = 0, updated_at_ms = ?2 \
                 WHERE file_id = ?1 AND state != ?3",
                params![&id[..], now_ms, TransferState::Done.code()],
            )?;
        }
        tx.commit()?;
        // The rows start over before the content goes: a crash in between
        // leaves a partial file that segment 0 overwrites.
        let mut freed = FilesTally::default();
        for (id, bytes) in partial {
            remove_if_present(&pulling_file_path(&dir, &id))?;
            freed.bytes += bytes;
            freed.files += 1;
        }
        Ok(freed)
    }

    /// Drop the content of the held files `scope` takes, in the chat with
    /// `peer` or in every chat. The rows and keys stay; a file a peer sent
    /// goes back to waiting for a tap, its pull from the start. Returns what
    /// was freed. `now_ms` and `hold_cutoff_ms` are wall-clock.
    pub fn files_drop(
        &self,
        scope: DropScope,
        peer: Option<&[u8; ADDRESS_LEN]>,
        hold_cutoff_ms: i64,
        now_ms: i64,
    ) -> Result<FilesTally> {
        let Ok(dir) = self.files_dir() else {
            return Ok(FilesTally::default());
        };
        let keep_cutoff = match scope {
            DropScope::HeldSince(cutoff) => cutoff,
            _ => i64::MIN,
        };
        let in_chat = if peer.is_some() {
            format!("AND files.file_id IN (SELECT file_id FROM ({CHATS_OF_FILES}) WHERE peer = ?3)")
        } else {
            "AND ?3 IS NULL".into()
        };
        let tx = self.conn.unchecked_transaction()?;
        let gone = {
            let mut stmt = tx.prepare(&format!(
                "UPDATE files SET dropped_at_ms = ?4 WHERE {} AND {} {in_chat} \
                 RETURNING file_id, size",
                held(),
                scope_condition(scope)
            ))?;
            let rows = stmt
                .query_map(
                    params![hold_cutoff_ms, keep_cutoff, peer.map(|p| &p[..]), now_ms],
                    |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        let mut freed = FilesTally::default();
        let mut ids = Vec::with_capacity(gone.len());
        for (id, size) in gone {
            let id: [u8; FILE_ID_LEN] = id
                .as_slice()
                .try_into()
                .map_err(|_| corrupt("file_id width"))?;
            back_to_the_tap(&tx, &id, now_ms)?;
            freed.bytes += size as u64;
            freed.files += 1;
            ids.push(id);
        }
        tx.commit()?;
        // The rows say "dropped" before the content goes: a crash in between
        // leaves a file no read opens, which the sweep removes.
        for id in &ids {
            remove_if_present(&sealed_path(&dir, id))?;
            remove_if_present(&pulling_file_path(&dir, id))?;
        }
        Ok(freed)
    }

    /// TASK-457: whether the content of `file_id` is on this device, so a
    /// note naming it opens it. `Ok(false)` for an unknown file.
    pub fn file_held(&self, file_id: &[u8; FILE_ID_LEN]) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT 1 FROM files WHERE file_id = ?1 AND {}", held()),
                params![&file_id[..]],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// The held files, which a backup carries.
    pub fn files_held(&self) -> Result<Vec<HeldFile>> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT file_id, size, chunk_len FROM files WHERE {}",
            held()
        ))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, u32>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows.into_iter()
            .map(|(id, size, chunk_len)| {
                Ok(HeldFile {
                    file_id: id
                        .as_slice()
                        .try_into()
                        .map_err(|_| corrupt("file_id width"))?,
                    sealed_len: file_seal::sealed_len(size as u64, chunk_len),
                })
            })
            .collect()
    }

    /// Mark dropped every held file whose sealed file is not on disk: a
    /// restore without the files, or one that lost some. A peer's file goes
    /// back to waiting for a tap. Returns how many were marked.
    pub fn files_mark_missing(&self, now_ms: i64) -> Result<u64> {
        let Ok(dir) = self.files_dir() else {
            return Ok(0);
        };
        let mut missing = Vec::new();
        for held in self.files_held()? {
            if !sealed_path(&dir, &held.file_id).try_exists()? {
                missing.push(held.file_id);
            }
        }
        let tx = self.conn.unchecked_transaction()?;
        for id in &missing {
            tx.execute(
                "UPDATE files SET dropped_at_ms = ?2 WHERE file_id = ?1",
                params![&id[..], now_ms],
            )?;
            back_to_the_tap(&tx, id, now_ms)?;
        }
        tx.commit()?;
        Ok(missing.len() as u64)
    }
}

/// The pull of a dropped file, if any, waits for a tap and starts over.
fn back_to_the_tap(
    tx: &rusqlite::Transaction,
    file_id: &[u8; FILE_ID_LEN],
    now_ms: i64,
) -> Result<()> {
    tx.execute(
        "UPDATE file_transfers SET state = ?2, next_segment = 0, updated_at_ms = ?3 \
         WHERE file_id = ?1",
        params![&file_id[..], TransferState::AskToDownload.code(), now_ms],
    )?;
    Ok(())
}
