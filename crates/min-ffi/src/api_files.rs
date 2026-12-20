// SPDX-License-Identifier: Apache-2.0
//! Large-file exports of `NodeApi` (TASK-331, plan `large-files.md` §6):
//! sealing a picked file into the identity's files directory, reading a range
//! of it back, deleting it. All three open the store off the async worker; the
//! node loop is not involved, as in the other store-direct calls.

use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use min_crypto::file_seal::FILE_ID_LEN;

use super::*;

/// A file sealed into an identity's files directory (TASK-331).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportedFile {
    /// The file's id, lowercase hex (64 characters).
    pub file_id_hex: String,
    /// Plaintext size in bytes.
    pub size: u64,
}

/// What a message shows of a file it names (TASK-332): the name and type
/// the sender gave, and the plaintext size.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FileMeta {
    /// Display name.
    pub name: String,
    /// MIME type.
    pub mime: String,
    /// Plaintext size in bytes.
    pub size: u64,
    /// Where this device's download of it stands (TASK-334); `None` for a
    /// file this device sealed itself, which is whole.
    pub pull: Option<FilePull>,
    /// TASK-338: the content was cleared to free space. A file a peer sent
    /// can be downloaded again from that peer; one this device sent is gone.
    pub dropped: bool,
    /// TASK-338: the recipient of a file this device sent said it has it
    /// whole ("downloaded").
    pub peer_has_it: bool,
    /// TASK-335: what the sender attached for the bubble, if anything.
    pub preview: Option<FilePreview>,
    /// TASK-336: where the upload of a file this device sent to the
    /// propagation node stands; `None` when the message names no node.
    /// Live changes arrive as `NodeEvent::FileUpload`.
    pub upload: Option<FileUploadState>,
}

/// TASK-336: FFI mirror of `min_store::files::UploadState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FileUploadState {
    /// Named in the message; not started (by hand: waits for the tap).
    Waiting,
    /// Uploading, or waiting for the node to be reachable.
    Uploading,
    /// The node holds the whole file.
    OnNode,
    /// The node would not take it.
    Refused,
    /// Stopped by the user, or the recipient pulled directly.
    Cancelled,
}

impl From<min_store::files::UploadState> for FileUploadState {
    fn from(s: min_store::files::UploadState) -> Self {
        use min_store::files::UploadState as S;
        match s {
            S::Waiting => Self::Waiting,
            S::Pending => Self::Uploading,
            S::OnNode => Self::OnNode,
            S::Refused => Self::Refused,
            S::Cancelled => Self::Cancelled,
        }
    }
}

/// TASK-335: what a file bubble shows before the download: a small image
/// and a video's length. The wire takes an image of at most
/// `min_node::MAX_FILE_REF_PREVIEW_BYTES`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FilePreview {
    /// A video's length, in milliseconds; 0 when there is none.
    pub duration_ms: u32,
    /// The image bytes (WebP from Android); may be empty.
    pub image: Vec<u8>,
}

/// TASK-338: bytes and files, one line of the storage screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FilesTally {
    /// Plaintext bytes; of a picture or a voice note inside its message
    /// (TASK-855), the bytes its sealed column takes.
    pub bytes: u64,
    /// Distinct files.
    pub files: u64,
}

impl From<min_store::files::FilesTally> for FilesTally {
    fn from(t: min_store::files::FilesTally) -> Self {
        Self {
            bytes: t.bytes,
            files: t.files,
        }
    }
}

/// TASK-813 step 2: the kinds of file the storage screen counts and
/// deletes apart; FFI mirror of `min_store::files::FileKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FileKind {
    /// An `image` type. (Never write the type with its star in a doc
    /// here: it opens a nested comment in the generated Kotlin.)
    Photo,
    /// A `video` type.
    Video,
    /// A voice note, as its sender marked it.
    Voice,
    /// Text, PDF, office documents, e-books.
    Document,
    /// Anything else.
    Other,
}

impl From<min_store::files::FileKind> for FileKind {
    fn from(k: min_store::files::FileKind) -> Self {
        use min_store::files::FileKind as K;
        match k {
            K::Photo => Self::Photo,
            K::Video => Self::Video,
            K::Voice => Self::Voice,
            K::Document => Self::Document,
            K::Other => Self::Other,
        }
    }
}

impl From<FileKind> for min_store::files::FileKind {
    fn from(k: FileKind) -> Self {
        match k {
            FileKind::Photo => Self::Photo,
            FileKind::Video => Self::Video,
            FileKind::Voice => Self::Voice,
            FileKind::Document => Self::Document,
            FileKind::Other => Self::Other,
        }
    }
}

/// TASK-813 step 2: of one kind, what [`FilesClearScope::Received`] and
/// [`FilesClearScope::Sent`] take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct KindFilesUsage {
    /// The kind.
    pub kind: FileKind,
    /// Received files of the kind.
    pub received: FilesTally,
    /// Sent files of the kind.
    pub sent: FilesTally,
}

/// Every kind with its tallies, in the store's order (photo, video, voice,
/// document, other).
fn kinds_of(
    kinds: &[min_store::files::KindTally; min_store::files::FILE_KINDS],
) -> Vec<KindFilesUsage> {
    min_store::files::FileKind::ALL
        .iter()
        .map(|k| KindFilesUsage {
            kind: (*k).into(),
            received: kinds[k.index()].received.into(),
            sent: kinds[k.index()].sent.into(),
        })
        .collect()
}

/// TASK-338: the files of one chat.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ChatFilesUsage {
    /// The peer, LXMF address hex.
    pub peer_hash_hex: String,
    /// Every file held in the chat, in the files store.
    pub held: FilesTally,
    /// Of those, the ones waiting for the peer to download them.
    pub pinned: FilesTally,
    /// TASK-813: of those, what [`FilesClearScope::Received`] takes here.
    pub received: FilesTally,
    /// TASK-813: of those, what [`FilesClearScope::Sent`] takes here.
    pub sent: FilesTally,
    /// TASK-813 step 2: `received` and `sent` here by kind, every kind.
    pub kinds: Vec<KindFilesUsage>,
}

/// TASK-338: the space files take on this device.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FilesUsage {
    /// Every held file in the files store, each counted once: what a
    /// backup without files leaves out. TASK-855: pictures and voice notes
    /// inside messages are not in it; the parts below count them.
    pub held: FilesTally,
    /// Of those, the ones waiting for recipients.
    pub pinned: FilesTally,
    /// TASK-813: of those, the ones notes in Saved keep (not waiting).
    pub noted: FilesTally,
    /// TASK-813: of those, what [`FilesClearScope::Received`] takes.
    pub received: FilesTally,
    /// TASK-813: of those, what [`FilesClearScope::Sent`] takes.
    pub sent: FilesTally,
    /// TASK-813: downloads stopped half-way, what
    /// [`FilesClearScope::Cache`] frees; bytes on disk.
    pub partial: FilesTally,
    /// Per chat, largest first.
    pub chats: Vec<ChatFilesUsage>,
    /// TASK-813 step 2: `received` and `sent` by kind, every kind; a file
    /// in two chats counts once.
    pub kinds: Vec<KindFilesUsage>,
}

/// TASK-338: what a clear on the storage screen takes. TASK-813: the files
/// of chats are data, not a cache; a file waiting for a recipient or kept
/// by a note is not deleted here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FilesClearScope {
    /// "Clear cache": downloads stopped half-way, which start over.
    Cache,
    /// The files of chats a peer sent: they can be downloaded again while
    /// the sender keeps them.
    Received,
    /// The files of chats this device sent: gone for good.
    Sent,
    /// [`FilesClearScope::Received`] and [`FilesClearScope::Sent`] at once.
    ChatFiles,
}

/// TASK-334: a download as the store keeps it, for a bubble drawn after a
/// restart; live changes arrive as `NodeEvent::FileTransfer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FilePull {
    /// Where it stands.
    pub state: FilePullState,
    /// Plaintext bytes on disk, verified.
    pub received: u64,
}

/// TASK-334: FFI mirror of `min_store::files::TransferState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FilePullState {
    /// Recorded with its message; the download policy has not decided.
    Offered,
    /// Waits for the user's tap: over the auto-download threshold, or paused.
    AskToDownload,
    /// Being pulled.
    Downloading,
    /// Slow at the measured rate: waits for "continue".
    AskSlow,
    /// Whole; reads.
    Done,
    /// Over this device's limit, not served by the sender, or corrupt.
    Refused,
}

impl From<min_store::files::TransferState> for FilePullState {
    fn from(s: min_store::files::TransferState) -> Self {
        use min_store::files::TransferState as S;
        match s {
            S::Offered => Self::Offered,
            S::AskToDownload => Self::AskToDownload,
            S::Downloading => Self::Downloading,
            S::AskSlow => Self::AskSlow,
            S::Done => Self::Done,
            S::Refused => Self::Refused,
        }
    }
}

impl From<&min_store::files::FileTransfer> for FilePull {
    fn from(t: &min_store::files::FileTransfer) -> Self {
        Self {
            state: t.state.into(),
            received: min_node::file_pull::bytes_before(t.size, t.chunk_len, t.next_segment),
        }
    }
}

/// The device's file limits (TASK-332, `min_node::file_policy`). Android
/// holds them in its prefs and pushes them with [`NodeApi::set_file_limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FileLimits {
    /// Largest file this device sends, in bytes.
    pub max_send_bytes: u64,
    /// Largest file this device downloads, in bytes.
    pub max_download_bytes: u64,
    /// Files up to this size download without a tap, in bytes.
    pub auto_download_bytes: u64,
    /// A download whose remaining time at the measured rate is over this
    /// many seconds asks to continue.
    pub slow_eta_secs: u64,
    /// TASK-338, "Keep files": a file held this many seconds is cleared,
    /// unless waiting for a recipient; 0 keeps files forever.
    pub keep_files_secs: u64,
    /// TASK-338: a sent file waits for a recipient that has not downloaded
    /// it at most this many seconds after the message.
    pub sender_hold_secs: u64,
    /// TASK-336: when a sent file goes up to the propagation node.
    pub upload: FileUploadMode,
}

/// TASK-336: FFI mirror of `min_node::file_policy::UploadMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FileUploadMode {
    /// Right after the message goes through the node.
    Auto,
    /// As `Auto`, while this device has a peer that is not BLE.
    NotOverBle,
    /// Only when the user taps upload in the bubble.
    ButtonOnly,
    /// Never.
    Never,
}

impl From<min_node::file_policy::UploadMode> for FileUploadMode {
    fn from(m: min_node::file_policy::UploadMode) -> Self {
        use min_node::file_policy::UploadMode as M;
        match m {
            M::Auto => Self::Auto,
            M::NotOverBle => Self::NotOverBle,
            M::ButtonOnly => Self::ButtonOnly,
            M::Never => Self::Never,
        }
    }
}

impl From<FileUploadMode> for min_node::file_policy::UploadMode {
    fn from(m: FileUploadMode) -> Self {
        match m {
            FileUploadMode::Auto => Self::Auto,
            FileUploadMode::NotOverBle => Self::NotOverBle,
            FileUploadMode::ButtonOnly => Self::ButtonOnly,
            FileUploadMode::Never => Self::Never,
        }
    }
}

impl From<min_node::file_policy::FileLimits> for FileLimits {
    fn from(l: min_node::file_policy::FileLimits) -> Self {
        Self {
            max_send_bytes: l.max_send_bytes,
            max_download_bytes: l.max_download_bytes,
            auto_download_bytes: l.auto_download_bytes,
            slow_eta_secs: l.slow_eta_secs,
            keep_files_secs: l.keep_files_secs,
            sender_hold_secs: l.sender_hold_secs,
            upload: l.upload.into(),
        }
    }
}

impl From<FileLimits> for min_node::file_policy::FileLimits {
    fn from(l: FileLimits) -> Self {
        Self {
            max_send_bytes: l.max_send_bytes,
            max_download_bytes: l.max_download_bytes,
            auto_download_bytes: l.auto_download_bytes,
            slow_eta_secs: l.slow_eta_secs,
            keep_files_secs: l.keep_files_secs,
            sender_hold_secs: l.sender_hold_secs,
            upload: l.upload.into(),
        }
    }
}

/// The default file limits: what a device uses until the user changes them.
/// Kotlin reads its defaults from here, so the numbers live in one place.
#[uniffi::export]
pub fn file_limits_default() -> FileLimits {
    min_node::file_policy::FileLimits::default().into()
}

pub(super) fn parse_file_id(hex_str: &str) -> Result<[u8; FILE_ID_LEN], FfiError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| FfiError::InvalidArgument(format!("file_id not valid hex: {e}")))?;
    <[u8; FILE_ID_LEN]>::try_from(bytes.as_slice()).map_err(|_| {
        FfiError::InvalidArgument(format!(
            "file_id must be {FILE_ID_LEN} bytes, got {}",
            bytes.len()
        ))
    })
}

/// TASK-492 (5): reads `inner` while it stays within `left` bytes; one
/// byte more fails the read and sets `over`.
struct AtMost<R> {
    inner: R,
    left: u64,
    over: Arc<AtomicBool>,
}

impl<R: std::io::Read> std::io::Read for AtMost<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            // At the ceiling: the source may still end here.
            if self.inner.read(&mut [0u8; 1])? == 0 {
                return Ok(0);
            }
            self.over.store(true, Ordering::Relaxed);
            return Err(std::io::Error::other("source over the import ceiling"));
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let n = self.inner.read(&mut buf[..want])?;
        self.left -= n as u64;
        Ok(n)
    }
}

fn file_error(e: min_store::StoreError) -> FfiError {
    match e {
        min_store::StoreError::FileNotFound => FfiError::NotFound("file".into()),
        e => FfiError::from(e),
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl NodeApi {
    /// Seal the file behind `fd` into `identity`'s files directory and record
    /// it under `name` and `mime`. **Takes ownership of `fd`** and closes it in
    /// every outcome (Kotlin: `ParcelFileDescriptor.detachFd()`). The file is
    /// read and sealed on the blocking pool, two chunks in memory whatever its
    /// size. Until a message names it, the file is kept for
    /// `min_store::files::UNREFERENCED_GRACE_MS`. `preview` (TASK-335) goes
    /// into the reference; one the wire would refuse is left off, and the
    /// file imports without it.
    ///
    /// TASK-492 (5): a source longer than `max_bytes` (the send limit) is
    /// refused with `InvalidArgument` and leaves nothing sealed. Kotlin
    /// checks the size it is told before the import, but a pipe tells none
    /// (`statSize == -1`), and the seal would read it to the end.
    pub async fn file_import_fd(
        &self,
        identity: String,
        fd: i32,
        name: String,
        mime: String,
        preview: Option<FilePreview>,
        max_bytes: u64,
    ) -> Result<ImportedFile, FfiError> {
        if fd < 0 {
            return Err(FfiError::InvalidArgument(format!("fd {fd}")));
        }
        // SAFETY: the caller hands over an open descriptor it no longer owns
        // (`detachFd`), so this is its only owner and closes it on drop. Taken
        // before anything can fail, so no early return leaks it.
        #[allow(unsafe_code)]
        let source = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || {
            let dir = min_store::files::files_dir_for(&store_path);
            let over = Arc::new(AtomicBool::new(false));
            let capped = AtMost {
                inner: source,
                left: max_bytes,
                over: Arc::clone(&over),
            };
            // A refused seal removes its `.part` (`seal_into_dir`).
            let sealed = min_store::files::seal_into_dir(&dir, capped).map_err(|e| {
                if over.load(Ordering::Relaxed) {
                    FfiError::InvalidArgument(format!("file over {max_bytes} bytes"))
                } else {
                    file_error(e)
                }
            })?;
            // A failed insert leaves a sealed file no row names; the files
            // GC sweeps it after the grace.
            let preview = preview.and_then(|p| {
                let kept = min_node::FilePreview::new(p.duration_ms, p.image).map(|p| {
                    min_store::files::StoredPreview {
                        duration_ms: p.duration_ms(),
                        image: p.image().to_vec(),
                    }
                });
                if kept.is_none() {
                    tracing::warn!("TASK-335: preview over the wire cap or empty, left off");
                }
                kept
            });
            min_store::Store::open(&store_path, dek)
                .and_then(|store| {
                    store.file_insert(&sealed, &name, &mime, min_store::now_ms())?;
                    if let Some(preview) = &preview {
                        store.file_set_preview(&sealed.file_id, preview)?;
                    }
                    Ok(())
                })
                .map_err(file_error)?;
            Ok(ImportedFile {
                file_id_hex: hex::encode(sealed.file_id),
                size: sealed.size,
            })
        })
        .await
        .map_err(|e| FfiError::Io(format!("file_import_fd join: {e}")))?
    }

    /// TASK-335: the largest preview image the wire carries, in bytes, so
    /// Kotlin compresses to the same bound rather than to its own copy.
    pub fn file_preview_max_bytes(&self) -> u32 {
        min_node::MAX_FILE_REF_PREVIEW_BYTES as u32
    }

    /// Apply the device's file limits to the running node. Fire-and-forget
    /// like [`Self::set_background_resend`]: `NotRunning` is not an error,
    /// Android pushes again at the next node start.
    pub async fn set_file_limits(&self, limits: FileLimits) -> Result<(), FfiError> {
        let guard = self.state.lock().await;
        if let Some(state) = guard.as_ref() {
            state
                .commands_tx
                .try_send(CoreCommand::SetFileLimits {
                    limits: limits.into(),
                })
                .map_err(|e| match e {
                    mpsc::error::TrySendError::Full(_) => {
                        FfiError::Transport("command buffer full".to_string())
                    }
                    mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
                })?;
        }
        Ok(())
    }

    /// TASK-333: download a referenced file — the tap on its bubble, or
    /// "continue" on a slow one with `accept_slow`. Progress and the end
    /// arrive as `NodeEvent::FileTransfer`. `NotRunning` without a node:
    /// the download needs the network.
    pub async fn file_download(
        &self,
        file_id_hex: String,
        accept_slow: bool,
    ) -> Result<(), FfiError> {
        let file_id = parse_file_id(&file_id_hex)?;
        let guard = self.state.lock().await;
        let state = guard.as_ref().ok_or(FfiError::NotRunning)?;
        state
            .commands_tx
            .try_send(CoreCommand::FileDownload {
                file_id,
                accept_slow,
            })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => {
                    FfiError::Transport("command buffer full".to_string())
                }
                mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
            })
    }

    /// TASK-334: pause the download of a file (the cross on its bubble); the
    /// tap that resumes it is [`Self::file_download`]. The pull answers
    /// with `NodeEvent::FileTransfer` `AskToDownload`.
    ///
    /// TASK-502 (3): without the node `identity`'s store is written
    /// directly, so the next start does not resume the pull
    /// (`start_pulls` reads `Store::file_transfers_pending`).
    pub async fn file_pause(&self, identity: String, file_id_hex: String) -> Result<(), FfiError> {
        let file_id = parse_file_id(&file_id_hex)?;
        // Held through the store write, as `delete_message` holds it.
        let guard = self.state.lock().await;
        if let Some(running) = guard.as_ref() {
            return running.send_command(CoreCommand::FilePause { file_id });
        }
        self.store_direct(&identity, "file_pause", move |store| {
            store.file_transfer_pause(&file_id, min_store::now_ms())
        })
        .await?;
        drop(guard);
        Ok(())
    }

    /// TASK-336: upload a file this device sent to the node its message
    /// names (the bubble's button when uploads go by hand). The upload
    /// answers with `NodeEvent::FileUpload`. `NotRunning` without a node.
    pub async fn file_upload(&self, file_id_hex: String) -> Result<(), FfiError> {
        let file_id = parse_file_id(&file_id_hex)?;
        let guard = self.state.lock().await;
        let state = guard.as_ref().ok_or(FfiError::NotRunning)?;
        state
            .commands_tx
            .try_send(CoreCommand::FileUpload { file_id })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => {
                    FfiError::Transport("command buffer full".to_string())
                }
                mpsc::error::TrySendError::Closed(_) => FfiError::NotRunning,
            })
    }

    /// TASK-336: stop the upload of a file this device sent; its recipient
    /// pulls it from this device.
    ///
    /// TASK-502 (3): without the node `identity`'s store is written
    /// directly, so the next start does not resume the upload
    /// (`start_uploads` reads `Store::file_uploads_pending`).
    pub async fn file_upload_cancel(
        &self,
        identity: String,
        file_id_hex: String,
    ) -> Result<(), FfiError> {
        let file_id = parse_file_id(&file_id_hex)?;
        let guard = self.state.lock().await;
        if let Some(running) = guard.as_ref() {
            return running.send_command(CoreCommand::FileUploadCancel { file_id });
        }
        self.store_direct(&identity, "file_upload_cancel", move |store| {
            store.file_upload_cancel(&file_id, min_store::now_ms())
        })
        .await?;
        drop(guard);
        Ok(())
    }

    /// Plaintext bytes `[offset, offset + len)` of a file, decrypting only the
    /// chunks they touch; at most `min_store::files::FILE_READ_MAX` per call.
    /// `NotFound` for an unknown id.
    pub async fn file_read(
        &self,
        identity: String,
        file_id_hex: String,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, FfiError> {
        let file_id = parse_file_id(&file_id_hex)?;
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || {
            min_store::Store::open(&store_path, dek)
                .and_then(|store| store.file_read(&file_id, offset, len))
                .map_err(file_error)
        })
        .await
        .map_err(|e| FfiError::Io(format!("file_read join: {e}")))?
    }

    /// The name, type and size of a file this device imported or a message
    /// referred to (TASK-332), and where its download stands (TASK-334);
    /// `None` for an unknown id. A bubble whose history row carries
    /// `file_id_hex` reads its caption and state from here.
    pub async fn file_info(
        &self,
        identity: String,
        file_id_hex: String,
    ) -> Result<Option<FileMeta>, FfiError> {
        let file_id = parse_file_id(&file_id_hex)?;
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || {
            let store = min_store::Store::open(&store_path, dek).map_err(file_error)?;
            let Some(info) = store.file_info(&file_id).map_err(file_error)? else {
                return Ok(None);
            };
            let pull = store.file_transfer(&file_id).map_err(file_error)?;
            let peer_has_it = store.file_acked(&file_id).map_err(file_error)?;
            let upload = store.file_upload(&file_id).map_err(file_error)?;
            Ok(Some(FileMeta {
                name: info.name,
                mime: info.mime,
                size: info.size,
                pull: pull.as_ref().map(FilePull::from),
                dropped: info.dropped,
                peer_has_it,
                preview: info.preview.map(|p| FilePreview {
                    duration_ms: p.duration_ms,
                    image: p.image,
                }),
                upload: upload.map(|u| u.state.into()),
            }))
        })
        .await
        .map_err(|e| FfiError::Io(format!("file_info join: {e}")))?
    }

    /// TASK-338: the space files take, in total and per chat. `limits` is
    /// the device's own: its hold decides which sent files still wait for
    /// recipients.
    pub async fn files_usage(
        &self,
        identity: String,
        limits: FileLimits,
    ) -> Result<FilesUsage, FfiError> {
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        let limits = min_node::file_policy::FileLimits::from(limits);
        tokio::task::spawn_blocking(move || {
            let store = min_store::Store::open(&store_path, dek).map_err(file_error)?;
            let usage = store
                .files_usage(limits.hold_cutoff_ms(min_store::now_ms()))
                .map_err(file_error)?;
            Ok(FilesUsage {
                held: usage.held.into(),
                pinned: usage.pinned.into(),
                noted: usage.noted.into(),
                received: usage.received.into(),
                sent: usage.sent.into(),
                partial: usage.partial.into(),
                chats: usage
                    .chats
                    .into_iter()
                    .map(|c| ChatFilesUsage {
                        peer_hash_hex: hex::encode(c.peer),
                        held: c.held.into(),
                        pinned: c.pinned.into(),
                        received: c.received.into(),
                        sent: c.sent.into(),
                        kinds: kinds_of(&c.kinds),
                    })
                    .collect(),
                kinds: kinds_of(&usage.kinds),
            })
        })
        .await
        .map_err(|e| FfiError::Io(format!("files_usage join: {e}")))?
    }

    /// TASK-338: clear files to free space, in the chat with
    /// `peer_hash_hex` or in every chat. The messages stay; a file a peer
    /// sent shows "download again". Returns what was freed: for
    /// [`FilesClearScope::Cache`], as [`FilesUsage::partial`] counts it.
    pub async fn files_clear(
        &self,
        identity: String,
        scope: FilesClearScope,
        peer_hash_hex: Option<String>,
        limits: FileLimits,
    ) -> Result<FilesTally, FfiError> {
        let peer = peer_hash_hex.map(|h| parse_dest_hash(&h)).transpose()?;
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        let limits = min_node::file_policy::FileLimits::from(limits);
        let scope = match scope {
            FilesClearScope::Cache => None,
            FilesClearScope::Received => Some(min_store::files::DropScope::Received),
            FilesClearScope::Sent => Some(min_store::files::DropScope::Sent),
            FilesClearScope::ChatFiles => Some(min_store::files::DropScope::Unpinned),
        };
        tokio::task::spawn_blocking(move || {
            let now = min_store::now_ms();
            min_store::Store::open(&store_path, dek)
                .and_then(|store| match scope {
                    None => store.files_drop_partial(peer.as_ref(), now),
                    Some(scope) => {
                        store.files_drop(scope, peer.as_ref(), limits.hold_cutoff_ms(now), now)
                    }
                })
                .map(FilesTally::from)
                .map_err(file_error)
        })
        .await
        .map_err(|e| FfiError::Io(format!("files_clear join: {e}")))?
    }

    /// TASK-813 step 2: [`NodeApi::files_clear`] of the files of `kinds`
    /// only, received, sent or both by `scope`; what it frees of a kind is
    /// what [`FilesUsage::kinds`] shows for it. The cache has no kinds:
    /// [`FilesClearScope::Cache`] is refused, as is an empty `kinds`.
    pub async fn files_clear_kinds(
        &self,
        identity: String,
        scope: FilesClearScope,
        kinds: Vec<FileKind>,
        peer_hash_hex: Option<String>,
        limits: FileLimits,
    ) -> Result<FilesTally, FfiError> {
        let scope = match scope {
            FilesClearScope::Cache => {
                return Err(FfiError::InvalidArgument("the cache has no kinds".into()))
            }
            FilesClearScope::Received => min_store::files::DropScope::Received,
            FilesClearScope::Sent => min_store::files::DropScope::Sent,
            FilesClearScope::ChatFiles => min_store::files::DropScope::Unpinned,
        };
        if kinds.is_empty() {
            return Err(FfiError::InvalidArgument("no kind to clear".into()));
        }
        let kinds: Vec<min_store::files::FileKind> = kinds.into_iter().map(Into::into).collect();
        let peer = peer_hash_hex.map(|h| parse_dest_hash(&h)).transpose()?;
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        let limits = min_node::file_policy::FileLimits::from(limits);
        tokio::task::spawn_blocking(move || {
            let now = min_store::now_ms();
            min_store::Store::open(&store_path, dek)
                .and_then(|store| {
                    store.files_drop_kinds(
                        scope,
                        &kinds,
                        peer.as_ref(),
                        limits.hold_cutoff_ms(now),
                        now,
                    )
                })
                .map(FilesTally::from)
                .map_err(file_error)
        })
        .await
        .map_err(|e| FfiError::Io(format!("files_clear_kinds join: {e}")))?
    }

    /// Delete a file no message refers to (a compose cancelled). `false` when
    /// a message still names it or the id is unknown: the file then goes with
    /// its last message.
    pub async fn file_delete(
        &self,
        identity: String,
        file_id_hex: String,
    ) -> Result<bool, FfiError> {
        let file_id = parse_file_id(&file_id_hex)?;
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || {
            min_store::Store::open(&store_path, dek)
                .and_then(|store| store.file_delete_if_unreferenced(&file_id))
                .map_err(file_error)
        })
        .await
        .map_err(|e| FfiError::Io(format!("file_delete join: {e}")))?
    }
}
