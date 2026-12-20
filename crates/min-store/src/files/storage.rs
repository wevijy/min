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
//!
//! TASK-813 step 2: the files of chats count and go by kind too (photo,
//! video, voice, document, other). A file's MIME type is sealed at rest, so
//! SQL cannot group by it: the kind is decided in memory, after the column
//! is opened ([`FileKind::of`]), and no plaintext kind is stored.
//!
//! TASK-855: a picture and a voice note mostly travel inside their message
//! (its `image_bytes` / `file_bytes` columns), not in the files store, so a
//! count of the files store alone showed neither. They count in the parts
//! and kinds of the screen as files do, and a delete of chats takes them
//! the same way ([`InlinePart`]): the column goes, the message, its picture
//! type and its file name stay. Nothing serves such an attachment back: a
//! received one is gone for good, as a sent file is. `held` stays the
//! files store's alone, which is what a backup may leave out.

use std::collections::HashMap;

use min_crypto::file_seal::{self, FILE_ID_LEN};
use min_identity::ADDRESS_LEN;
use rusqlite::{params, OptionalExtension};

use super::{
    corrupt, pulling_file_path, remove_if_present, sealed_path, TransferState, UploadState,
};
use crate::cells;
use crate::outbox::Status;
use crate::{Result, Store, StoreError};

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
    /// Plaintext bytes; of an attachment inside its message
    /// ([`InlinePart`]), the bytes its sealed column takes, and those of
    /// the frame built from it while its row keeps one (TASK-858).
    pub bytes: u64,
    /// Distinct files.
    pub files: u64,
}

impl std::ops::Add for FilesTally {
    type Output = FilesTally;

    fn add(self, other: FilesTally) -> FilesTally {
        FilesTally {
            bytes: self.bytes + other.bytes,
            files: self.files + other.files,
        }
    }
}

/// TASK-813 step 2: the kinds of file the storage screen counts and
/// deletes apart, in its order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// `image/*`.
    Photo,
    /// `video/*`.
    Video,
    /// A voice note, as the sender marked it (`min:voice`), whatever its type.
    Voice,
    /// Text, PDF, office documents, e-books.
    Document,
    /// Anything else: archives, audio files, apps, unknown types.
    Other,
}

/// How many kinds [`FileKind`] has; the length of every per-kind array.
pub const FILE_KINDS: usize = 5;

/// `application/*` subtypes that are documents; the office families are
/// matched by prefix in [`FileKind::of`].
const DOCUMENT_SUBTYPES: [&str; 4] = ["pdf", "msword", "rtf", "epub+zip"];

/// Prefixes of `application/*` subtypes that are office documents.
const DOCUMENT_PREFIXES: [&str; 3] = [
    "vnd.openxmlformats-officedocument.",
    "vnd.oasis.opendocument.",
    "vnd.ms-",
];

impl FileKind {
    /// Every kind, in the screen's order; [`FilesUsage::kinds`] follows it.
    pub const ALL: [FileKind; FILE_KINDS] = [
        FileKind::Photo,
        FileKind::Video,
        FileKind::Voice,
        FileKind::Document,
        FileKind::Other,
    ];

    /// The kind of a file of type `mime`, a voice note when `voice`. The
    /// type's parameters and case do not matter.
    pub fn of(mime: &str, voice: bool) -> FileKind {
        if voice {
            return FileKind::Voice;
        }
        let essence = mime
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let (top, sub) = essence.split_once('/').unwrap_or((essence.as_str(), ""));
        match top {
            "image" => FileKind::Photo,
            "video" => FileKind::Video,
            "text" => FileKind::Document,
            "application"
                if DOCUMENT_SUBTYPES.contains(&sub)
                    || DOCUMENT_PREFIXES.iter().any(|p| sub.starts_with(p)) =>
            {
                FileKind::Document
            }
            _ => FileKind::Other,
        }
    }

    /// Where the kind stands in [`FileKind::ALL`].
    pub fn index(self) -> usize {
        self as usize
    }
}

/// TASK-813 step 2: [`KindTally`]s per kind, per chat.
type KindsByChat = HashMap<[u8; ADDRESS_LEN], [KindTally; FILE_KINDS]>;

/// TASK-813 step 2: of one kind, what [`DropScope::Received`] and
/// [`DropScope::Sent`] take.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KindTally {
    /// Received files of the kind.
    pub received: FilesTally,
    /// Sent files of the kind.
    pub sent: FilesTally,
}

impl KindTally {
    fn add(&mut self, received: bool, bytes: u64) {
        let side = if received {
            &mut self.received
        } else {
            &mut self.sent
        };
        side.bytes += bytes;
        side.files += 1;
    }
}

/// The files of one chat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatFilesUsage {
    /// The peer the chat is with.
    pub peer: [u8; ADDRESS_LEN],
    /// Every held file of the chat in the files store.
    pub held: FilesTally,
    /// Of those, the ones waiting for the peer to download them.
    pub pinned: FilesTally,
    /// TASK-813: of those, what [`DropScope::Received`] takes in this chat.
    pub received: FilesTally,
    /// TASK-813: of those, what [`DropScope::Sent`] takes in this chat.
    pub sent: FilesTally,
    /// TASK-813 step 2: [`ChatFilesUsage::received`] and
    /// [`ChatFilesUsage::sent`] by kind, in [`FileKind::ALL`] order.
    pub kinds: [KindTally; FILE_KINDS],
}

/// The space files take on this device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilesUsage {
    /// Every held file in the files store, each counted once; not the
    /// attachments inside messages ([`InlinePart`]), which the parts below
    /// count.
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
    /// TASK-813 step 2: [`FilesUsage::received`] and [`FilesUsage::sent`]
    /// by kind, in [`FileKind::ALL`] order; each file once.
    pub kinds: [KindTally; FILE_KINDS],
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

/// TASK-813 step 2: SQL value: a message marks `files` as a voice note
/// (`min:voice`), the only kind the MIME type does not tell.
const VOICE: &str =
    "(EXISTS (SELECT 1 FROM inbox v WHERE v.file_id = files.file_id AND v.voice = 1) \
     OR EXISTS (SELECT 1 FROM outbox v WHERE v.file_id = files.file_id AND v.voice = 1))";

/// TASK-855: SQL rows `(sent, id, peer, image length, file length, voice,
/// status, frame length)` of the live messages that carry an attachment
/// inside them. TASK-858: the frame is a sent row's `retry_frame`.
const INLINE_ROWS: &str = "SELECT 0, id, from_hash, length(image_bytes), length(file_bytes), \
     voice, NULL, NULL FROM inbox WHERE deleted_at_ms IS NULL \
     AND (image_bytes IS NOT NULL OR file_bytes IS NOT NULL) \
     UNION ALL SELECT 1, id, dest_hash, length(image_bytes), length(file_bytes), voice, status, \
     length(retry_frame) FROM outbox WHERE deleted_at_ms IS NULL \
     AND (image_bytes IS NOT NULL OR file_bytes IS NOT NULL)";

/// TASK-855: the column of a message an inline attachment is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InlineColumn {
    /// `image_bytes`: a picture.
    Image,
    /// `file_bytes`: a file, a voice note when the message says so.
    File,
}

impl InlineColumn {
    fn name(self) -> &'static str {
        match self {
            InlineColumn::Image => "image_bytes",
            InlineColumn::File => "file_bytes",
        }
    }
}

/// TASK-855: the part of the storage screen an inline attachment is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InlineSide {
    /// In a message received: [`DropScope::Received`] takes it.
    Received,
    /// In a message sent and delivered or handed to a propagation node:
    /// [`DropScope::Sent`] takes it.
    Sent,
    /// In a message not delivered: its resend is built from the column, so
    /// no delete of chats takes it.
    Pinned,
    /// In a note in Saved: kept until the note goes.
    Noted,
}

/// TASK-855: an attachment carried inside its message, as the storage
/// screen counts it and a delete of chats takes it.
#[derive(Debug, Clone, Copy)]
struct InlinePart {
    /// In `outbox` when `true`, else in `inbox`.
    sent: bool,
    /// The message's row id.
    row: i64,
    column: InlineColumn,
    /// The peer of the chat the message is in.
    peer: [u8; ADDRESS_LEN],
    kind: FileKind,
    side: InlineSide,
    /// The bytes its sealed column takes, and the row's built frame when
    /// this part carries it ([`Self::frame`]).
    bytes: u64,
    /// TASK-858: the row's `retry_frame` (the message built for the wire,
    /// attachments and all) goes with this part: the first attachment of a
    /// sent row that still has one carries it.
    frame: bool,
}

impl InlinePart {
    /// Whether a drop of `scope` takes it. The keep-files period and "free
    /// anyway" keep it: they free the files store only.
    fn taken_by(&self, scope: DropScope) -> bool {
        match scope {
            DropScope::Unpinned => matches!(self.side, InlineSide::Received | InlineSide::Sent),
            DropScope::Received => self.side == InlineSide::Received,
            DropScope::Sent => self.side == InlineSide::Sent,
            DropScope::HeldSince(_) | DropScope::All => false,
        }
    }
}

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
        let (mut kinds, chat_kinds) = self.deletable_by_kind(hold_cutoff_ms)?;
        let mut chats = rows
            .into_iter()
            .map(|(peer, held, pinned, received, sent)| {
                let peer: [u8; ADDRESS_LEN] = peer
                    .as_slice()
                    .try_into()
                    .map_err(|_| corrupt("chat peer width"))?;
                Ok(ChatFilesUsage {
                    peer,
                    held,
                    pinned,
                    received,
                    sent,
                    kinds: chat_kinds.get(&peer).copied().unwrap_or_default(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        // TASK-855: the attachments inside messages, in the same parts.
        let (mut pinned_total, mut noted_total) = (pinned_total, noted_total);
        let (mut received_total, mut sent_total) = (received_total, sent_total);
        for part in self.inline_parts()? {
            let one = FilesTally {
                bytes: part.bytes,
                files: 1,
            };
            let at = match chats.iter().position(|c| c.peer == part.peer) {
                Some(at) => at,
                None => {
                    chats.push(ChatFilesUsage {
                        peer: part.peer,
                        held: FilesTally::default(),
                        pinned: FilesTally::default(),
                        received: FilesTally::default(),
                        sent: FilesTally::default(),
                        kinds: [KindTally::default(); FILE_KINDS],
                    });
                    chats.len() - 1
                }
            };
            let chat = &mut chats[at];
            match part.side {
                InlineSide::Pinned => {
                    pinned_total = pinned_total + one;
                    chat.pinned = chat.pinned + one;
                }
                InlineSide::Noted => noted_total = noted_total + one,
                InlineSide::Received | InlineSide::Sent => {
                    let received = part.side == InlineSide::Received;
                    if received {
                        received_total = received_total + one;
                        chat.received = chat.received + one;
                    } else {
                        sent_total = sent_total + one;
                        chat.sent = chat.sent + one;
                    }
                    kinds[part.kind.index()].add(received, part.bytes);
                    chat.kinds[part.kind.index()].add(received, part.bytes);
                }
            }
        }
        chats.sort_by(|a, b| b.held.bytes.cmp(&a.held.bytes).then(a.peer.cmp(&b.peer)));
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
            kinds,
        })
    }

    /// TASK-813 step 2: the files the deletes of chats take
    /// ([`DropScope::Received`], [`DropScope::Sent`]), by kind: in total,
    /// each file once, and per chat. The kind needs the opened MIME
    /// column, so it is counted here, not in SQL.
    fn deletable_by_kind(
        &self,
        hold_cutoff_ms: i64,
    ) -> Result<([KindTally; FILE_KINDS], KindsByChat)> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT files.file_id, files.mime, {VOICE}, {RECEIVED}, files.size FROM files \
             WHERE {} AND {}",
            held(),
            deletable()
        ))?;
        let rows = stmt
            .query_map(params![hold_cutoff_ms], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, bool>(2)?,
                    r.get::<_, bool>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut total = [KindTally::default(); FILE_KINDS];
        let mut files = HashMap::with_capacity(rows.len());
        for (id, mime, voice, received, size) in rows {
            let kind = self.kind_of(&mime, voice)?;
            total[kind.index()].add(received, size as u64);
            files.insert(id, (kind, received, size as u64));
        }
        let mut chats = KindsByChat::new();
        let mut stmt = self.conn.prepare(CHATS_OF_FILES)?;
        let pairs = stmt
            .query_map([], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (id, peer) in pairs {
            let Some(&(kind, received, size)) = files.get(&id) else {
                continue;
            };
            let peer: [u8; ADDRESS_LEN] = peer
                .as_slice()
                .try_into()
                .map_err(|_| corrupt("chat peer width"))?;
            chats.entry(peer).or_default()[kind.index()].add(received, size);
        }
        Ok((total, chats))
    }

    /// TASK-855: every attachment carried inside a live message, with the
    /// part of the screen it is in. Reads no sealed column: the kind is the
    /// column's (a picture) or the voice mark; any other inline file is
    /// [`FileKind::Other`], its type not on the wire.
    fn inline_parts(&self) -> Result<Vec<InlinePart>> {
        let mut stmt = self.conn.prepare(INLINE_ROWS)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, bool>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, bool>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut parts = Vec::with_capacity(rows.len());
        for (sent, row, peer, image, file, voice, status, frame) in rows {
            let peer: [u8; ADDRESS_LEN] = peer
                .as_slice()
                .try_into()
                .map_err(|_| corrupt("chat peer width"))?;
            let side = match status.as_deref().map(Status::parse) {
                None => InlineSide::Received,
                Some(Some(Status::Local)) => InlineSide::Noted,
                Some(Some(
                    Status::DeliveredPacket | Status::DeliveredLxmf | Status::StoredOnNode,
                )) => InlineSide::Sent,
                Some(_) => InlineSide::Pinned,
            };
            let mut frame = frame;
            for (column, len, kind) in [
                (InlineColumn::Image, image, FileKind::Photo),
                (InlineColumn::File, file, FileKind::of("", voice)),
            ] {
                if let Some(len) = len {
                    let carried = frame.take();
                    parts.push(InlinePart {
                        sent,
                        row,
                        column,
                        peer,
                        kind,
                        side,
                        bytes: (len + carried.unwrap_or(0)) as u64,
                        frame: carried.is_some(),
                    });
                }
            }
        }
        Ok(parts)
    }

    /// The kind of a file by its sealed MIME column and its voice mark.
    fn kind_of(&self, sealed_mime: &[u8], voice: bool) -> Result<FileKind> {
        let mime = String::from_utf8(self.open_col(cells::FILES_MIME, sealed_mime)?)
            .map_err(|_| StoreError::Decrypt)?;
        Ok(FileKind::of(&mime, voice))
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
        self.drop_files(scope, None, peer, hold_cutoff_ms, now_ms)
    }

    /// TASK-813 step 2: [`Store::files_drop`] of the files of `kinds` only;
    /// what it frees of a kind is what [`FilesUsage::kinds`] counts for it.
    pub fn files_drop_kinds(
        &self,
        scope: DropScope,
        kinds: &[FileKind],
        peer: Option<&[u8; ADDRESS_LEN]>,
        hold_cutoff_ms: i64,
        now_ms: i64,
    ) -> Result<FilesTally> {
        self.drop_files(scope, Some(kinds), peer, hold_cutoff_ms, now_ms)
    }

    /// [`Store::files_drop`], of `kinds` only when given.
    fn drop_files(
        &self,
        scope: DropScope,
        kinds: Option<&[FileKind]>,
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
        let taken = format!("{} AND {} {in_chat}", held(), scope_condition(scope));
        let tx = self.conn.unchecked_transaction()?;
        let gone = match kinds {
            None => {
                let mut stmt = tx.prepare(&format!(
                    "UPDATE files SET dropped_at_ms = ?4 WHERE {taken} RETURNING file_id, size"
                ))?;
                let rows = stmt
                    .query_map(
                        params![hold_cutoff_ms, keep_cutoff, peer.map(|p| &p[..]), now_ms],
                        |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                rows
            }
            Some(kinds) => {
                // The kind is in the sealed MIME column: the candidates are
                // read and opened first, then each one of `kinds` is dropped
                // under the same condition, in the same transaction.
                let candidates = {
                    let mut stmt = tx.prepare(&format!(
                        "SELECT files.file_id, files.mime, {VOICE} FROM files \
                         WHERE {taken} AND ?4 = ?4"
                    ))?;
                    let rows = stmt
                        .query_map(
                            params![hold_cutoff_ms, keep_cutoff, peer.map(|p| &p[..]), now_ms],
                            |r| {
                                Ok((
                                    r.get::<_, Vec<u8>>(0)?,
                                    r.get::<_, Vec<u8>>(1)?,
                                    r.get::<_, bool>(2)?,
                                ))
                            },
                        )?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    rows
                };
                let mut stmt = tx.prepare(&format!(
                    "UPDATE files SET dropped_at_ms = ?4 WHERE files.file_id = ?5 AND {taken} \
                     RETURNING file_id, size"
                ))?;
                let mut rows = Vec::new();
                for (id, mime, voice) in candidates {
                    if !kinds.contains(&self.kind_of(&mime, voice)?) {
                        continue;
                    }
                    rows.extend(
                        stmt.query_map(
                            params![
                                hold_cutoff_ms,
                                keep_cutoff,
                                peer.map(|p| &p[..]),
                                now_ms,
                                &id
                            ],
                            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)),
                        )?
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                    );
                }
                rows
            }
        };
        let mut freed = FilesTally::default();
        // TASK-855: the attachments inside messages the drop takes, in the
        // same transaction; the column goes, the message stays.
        for part in self.inline_parts()? {
            if !part.taken_by(scope)
                || peer.is_some_and(|p| *p != part.peer)
                || kinds.is_some_and(|k| !k.contains(&part.kind))
            {
                continue;
            }
            let table = if part.sent { "outbox" } else { "inbox" };
            let column = part.column.name();
            // TASK-858: the frame built from the attachment goes with it.
            let frame = if part.frame {
                ", retry_frame = NULL, retry_flags = NULL"
            } else {
                ""
            };
            let dropped = tx.execute(
                &format!(
                    "UPDATE {table} SET {column} = NULL{frame} \
                     WHERE id = ?1 AND {column} IS NOT NULL"
                ),
                params![part.row],
            )?;
            if dropped == 1 {
                freed = freed
                    + FilesTally {
                        bytes: part.bytes,
                        files: 1,
                    };
            }
        }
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
