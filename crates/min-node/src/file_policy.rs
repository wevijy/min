// SPDX-License-Identifier: Apache-2.0
//! TASK-332 (`plans/large-files.md` §4, §8): the two decisions about an
//! attachment, each in one place.
//!
//! - [`transport_for`] — whether an attachment rides inside the message or
//!   goes as a reference the receiver pulls. Nothing else chooses.
//! - [`file_policy`] — whether a file may be sent, downloaded at once, or
//!   needs the user: the device's limits ([`FileLimits`]) and the measured
//!   rate, never the interface type.

/// What the user attached. The kind is stated by the path that made the
/// attachment (camera, recorder, file picker), never guessed from a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachKind {
    /// A photo, recompressed for the chat.
    Image,
    /// A recorded voice note.
    Voice,
    /// Any file the user picked, a photo sent as a file included.
    File,
}

/// How an attachment travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// Inside the message, signed and encrypted with it.
    Inline,
    /// As a reference; the receiver pulls the sealed content.
    Reference,
    /// Refused: an inline kind over the inline cap. Loud at compose rather
    /// than dropped by the receiver's parse cap.
    TooLarge,
}

/// The inline cap: the largest attachment a receiver returns from a parse
/// (`min_lxmf::MAX_INLINE_ATTACHMENT_BYTES`).
pub const INLINE_MAX_BYTES: u64 = min_lxmf::MAX_INLINE_ATTACHMENT_BYTES as u64;

/// How an attachment of `kind` and `size` bytes travels. Image and voice
/// stay inline (small, and they reach an offline recipient with the
/// message); a file always goes by reference, whatever its size.
pub fn transport_for(kind: AttachKind, size: u64) -> Transport {
    match kind {
        AttachKind::File => Transport::Reference,
        AttachKind::Image | AttachKind::Voice if size <= INLINE_MAX_BYTES => Transport::Inline,
        AttachKind::Image | AttachKind::Voice => Transport::TooLarge,
    }
}

/// Default for the largest file sent and downloaded: 1 GiB (plan D1).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1 << 30;

/// Default auto-download threshold: 16 MiB.
pub const DEFAULT_AUTO_DOWNLOAD_BYTES: u64 = 16 << 20;

/// Default ETA above which a download asks to continue: 30 minutes.
pub const DEFAULT_SLOW_ETA_SECS: u64 = 30 * 60;

/// Default hold of a sent file a recipient has not downloaded: 30 days
/// (plan §6.1).
pub const DEFAULT_SENDER_HOLD_SECS: u64 = 30 * 24 * 60 * 60;

/// Default "Keep files": 0, files are kept until the user frees them.
pub const DEFAULT_KEEP_FILES_SECS: u64 = 0;

/// TASK-336: when a sent file is uploaded to the propagation node, so the
/// recipient can pull it while this device is away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UploadMode {
    /// Right after the message goes through the node.
    Auto,
    /// As [`UploadMode::Auto`], while this device has a peer that is not
    /// BLE: a large file over BLE holds the channel for hours.
    #[default]
    NotOverBle,
    /// Only when the user taps upload in the bubble.
    ButtonOnly,
    /// Never; the reference names no node.
    Never,
}

/// The device's file limits. Set by the user; Android holds them and pushes
/// them to the node (`NodeCommand::SetFileLimits`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileLimits {
    /// Largest file this device sends.
    pub max_send_bytes: u64,
    /// Largest file this device downloads.
    pub max_download_bytes: u64,
    /// Files up to this size download without a tap.
    pub auto_download_bytes: u64,
    /// A download whose remaining time at the measured rate is over this
    /// asks to continue.
    pub slow_eta_secs: u64,
    /// TASK-338, "Keep files": a file held this long is dropped on the GC
    /// tick unless pinned; 0 keeps files forever. TASK-813: received files
    /// only; a file this device sent has nowhere to come back from.
    pub keep_files_secs: u64,
    /// TASK-338: a sent file stays pinned for a recipient that has not
    /// downloaded it at most this long after the message.
    pub sender_hold_secs: u64,
    /// TASK-336: when a sent file goes up to the propagation node.
    pub upload: UploadMode,
}

impl FileLimits {
    /// The wall-clock instant before which a sent message no longer pins
    /// its file.
    pub fn hold_cutoff_ms(&self, now_ms: i64) -> i64 {
        now_ms.saturating_sub(secs_to_ms(self.sender_hold_secs))
    }

    /// The wall-clock instant a file held since then is dropped at; `None`
    /// when files are kept forever.
    pub fn keep_cutoff_ms(&self, now_ms: i64) -> Option<i64> {
        (self.keep_files_secs > 0).then(|| now_ms.saturating_sub(secs_to_ms(self.keep_files_secs)))
    }
}

fn secs_to_ms(secs: u64) -> i64 {
    i64::try_from(secs.saturating_mul(1000)).unwrap_or(i64::MAX)
}

impl Default for FileLimits {
    fn default() -> Self {
        Self {
            max_send_bytes: DEFAULT_MAX_FILE_BYTES,
            max_download_bytes: DEFAULT_MAX_FILE_BYTES,
            auto_download_bytes: DEFAULT_AUTO_DOWNLOAD_BYTES,
            slow_eta_secs: DEFAULT_SLOW_ETA_SECS,
            keep_files_secs: DEFAULT_KEEP_FILES_SECS,
            sender_hold_secs: DEFAULT_SENDER_HOLD_SECS,
            upload: UploadMode::default(),
        }
    }
}

/// The question put to [`file_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileQuery {
    /// May this device send a file of `size` bytes?
    Send {
        /// Plaintext size of the file.
        size: u64,
    },
    /// May this download start or go on?
    Download {
        /// Plaintext size of the file.
        size: u64,
        /// Bytes not yet downloaded; `size` before the first segment.
        remaining: u64,
        /// Measured rate in bytes per second; `None` before the first
        /// segment gives one.
        rate_bytes_per_sec: Option<u64>,
        /// The user tapped download.
        tapped: bool,
        /// The user already said to continue a slow download.
        slow_accepted: bool,
    },
}

/// What [`file_policy`] answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileDecision {
    /// Go ahead.
    Allow,
    /// Show the download button; the file is over the auto-download
    /// threshold.
    AskToDownload,
    /// Ask "about `eta_secs` — continue?"; `u64::MAX` when the measured
    /// rate is zero.
    AskSlow {
        /// Remaining time at the measured rate, in seconds.
        eta_secs: u64,
    },
    /// Over this device's limit.
    Refuse,
}

/// The one decision on whether a file is sent or downloaded. The sender is
/// refused only by its own limit; the receiver checks, in order, its limit,
/// the auto-download threshold, and the remaining time at the measured
/// rate — so a rate that drops mid-download asks again.
pub fn file_policy(query: FileQuery, limits: &FileLimits) -> FileDecision {
    match query {
        FileQuery::Send { size } if size > limits.max_send_bytes => FileDecision::Refuse,
        FileQuery::Send { .. } => FileDecision::Allow,
        FileQuery::Download {
            size,
            remaining,
            rate_bytes_per_sec,
            tapped,
            slow_accepted,
        } => {
            if size > limits.max_download_bytes {
                return FileDecision::Refuse;
            }
            if !tapped && size > limits.auto_download_bytes {
                return FileDecision::AskToDownload;
            }
            let eta_secs = rate_bytes_per_sec.map(|rate| match rate {
                0 => u64::MAX,
                rate => remaining.min(size).div_ceil(rate),
            });
            match eta_secs {
                Some(eta_secs) if !slow_accepted && eta_secs > limits.slow_eta_secs => {
                    FileDecision::AskSlow { eta_secs }
                }
                _ => FileDecision::Allow,
            }
        }
    }
}

#[cfg(test)]
mod tests;
