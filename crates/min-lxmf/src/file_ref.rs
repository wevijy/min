// SPDX-License-Identifier: Apache-2.0
//! `min:file` (TASK-332): a reference to a
//! file the sender sealed into its files directory. The message carries the
//! reference; the receiver pulls the sealed content over a Link (stage S4).
//!
//! Value — one `bin`:
//! ```text
//! FILE_REF_VER (1) | file_id (32) | file_key (32) | content_hash (32)
//! | size (8, BE) | chunk_len (4, BE) | len(name) (1) | name | len(mime) (1) | mime
//! ```
//! Nothing may trail `mime`. `file_key` opens the content, so the reference
//! travels only inside an end-to-end encrypted message.
//!
//! TASK-335: a reference with a [`FilePreview`] is version
//! [`FILE_REF_VER_PREVIEW`]: the same fields, then
//! ```text
//! | duration_ms (4, BE) | len(image) (2, BE) | image
//! ```
//! and nothing after the image. Without a preview the value is version 1,
//! byte for byte as before.
//!
//! TASK-336: a reference that names the propagation node holding the file
//! for an offline recipient is version [`FILE_REF_VER_FLAGS`]: the version 1
//! fields, then
//! ```text
//! | flags (1) | [duration_ms (4, BE) | len(image) (2, BE) | image] | [node (24) | pull_key (32)]
//! ```
//! where flag [`FLAG_PREVIEW`] carries the bracketed preview and
//! [`FLAG_HOLDER`] the [`FileHolder`]: the node's address and what the node
//! is shown for the file (TASK-935). Version 4 always names a holder; a
//! reference without one stays version 1 or 2, byte for byte. Version 3 named
//! the node without a pull key; no node serves such a file, and it is refused.

#[allow(unused_imports)]
use crate::*;

/// Version byte of the value.
pub const FILE_REF_VER: u8 = 1;

/// TASK-335: version byte of a value that carries a [`FilePreview`].
pub const FILE_REF_VER_PREVIEW: u8 = 2;

/// TASK-336: version byte of a value with a flags byte; it names a holder.
pub const FILE_REF_VER_FLAGS: u8 = 4;

/// TASK-336: a version 4 flag — a preview follows the flags.
pub const FLAG_PREVIEW: u8 = 0x01;

/// TASK-336: a version 4 flag — the holder closes the value.
pub const FLAG_HOLDER: u8 = 0x02;

/// TASK-935: length of the key a holder serves the file for, in bytes
/// (`min_crypto::file_hold::HOLD_KEY_LEN`).
pub const FILE_REF_PULL_KEY_LEN: usize = 32;

/// TASK-335: largest preview image, in bytes. A bubble thumbnail aims at
/// about 1 KB; the cap leaves room above WebP's ~570 B floor on Android.
pub const MAX_FILE_REF_PREVIEW_BYTES: usize = 2048;

/// Length of a file id, in bytes (`min_crypto::file_seal::FILE_ID_LEN`).
pub const FILE_REF_ID_LEN: usize = 32;

/// Length of a file key, in bytes (`min_crypto::file_seal::FILE_KEY_LEN`).
pub const FILE_REF_KEY_LEN: usize = 32;

/// Length of the plaintext SHA-256, in bytes.
pub const FILE_REF_HASH_LEN: usize = 32;

/// The one chunk length version 1 carries
/// (`min_crypto::file_seal::FILE_CHUNK_LEN`). A receiver sizes its pull
/// segments by it, so a reference with any other value is refused rather
/// than trusted.
pub const FILE_REF_CHUNK_LEN: u32 = 64 * 1024;

/// Longest file name, in UTF-8 bytes: its length prefix is one byte.
pub const MAX_FILE_REF_NAME_BYTES: usize = 255;

/// Longest MIME type, in bytes.
pub const MAX_FILE_REF_MIME_BYTES: usize = 127;

/// Largest size a reference may declare: 1 TiB. Far above any limit a user
/// sets, and low enough that sealed-length
/// arithmetic on it cannot overflow.
pub const MAX_FILE_REF_SIZE: u64 = 1 << 40;

/// Bytes of the value besides the name and the MIME type.
pub const FILE_REF_FIXED_LEN: usize =
    1 + FILE_REF_ID_LEN + FILE_REF_KEY_LEN + FILE_REF_HASH_LEN + 8 + 4 + 1 + 1;

/// TASK-335: what a bubble shows before the file is downloaded: a small
/// image and, for a video, its length. Built only through
/// [`FilePreview::new`], so every value in hand encodes.
#[derive(Clone, PartialEq, Eq)]
pub struct FilePreview {
    duration_ms: u32,
    image: Vec<u8>,
}

impl FilePreview {
    /// `duration_ms` 0 means "no length" (a still image). `None` when the
    /// image is over [`MAX_FILE_REF_PREVIEW_BYTES`] or the preview is empty
    /// (no length and no image).
    pub fn new(duration_ms: u32, image: Vec<u8>) -> Option<Self> {
        if image.len() > MAX_FILE_REF_PREVIEW_BYTES || (duration_ms == 0 && image.is_empty()) {
            return None;
        }
        Some(Self { duration_ms, image })
    }

    /// The length of a video, in milliseconds; 0 when there is none.
    pub fn duration_ms(&self) -> u32 {
        self.duration_ms
    }

    /// The image bytes, as the sender encoded them; may be empty.
    pub fn image(&self) -> &[u8] {
        &self.image
    }
}

/// TASK-336: the propagation node that holds the file while the sender is
/// away, and what it serves the file for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FileHolder {
    /// The node, by its propagation address.
    pub node: [u8; DESTINATION_LEN],
    /// TASK-935: the key this reference's recipient shows the node.
    pub pull_key: [u8; FILE_REF_PULL_KEY_LEN],
}

/// A reference to a sealed file. Built only through [`FileRef::new`] or
/// [`FileRef::decode`], so every value in hand encodes.
#[derive(Clone, PartialEq, Eq)]
pub struct FileRef {
    file_id: [u8; FILE_REF_ID_LEN],
    file_key: [u8; FILE_REF_KEY_LEN],
    content_hash: [u8; FILE_REF_HASH_LEN],
    size: u64,
    name: String,
    mime: String,
    preview: Option<FilePreview>,
    holder: Option<FileHolder>,
}

/// Why a reference cannot be built. Each names the field that broke.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FileRefError {
    /// The name is empty, longer than [`MAX_FILE_REF_NAME_BYTES`], or holds
    /// a path separator, a control character or a bidi control.
    #[error("file name is empty, over {MAX_FILE_REF_NAME_BYTES} B, or holds a separator, control or bidi character")]
    Name,
    /// The MIME type is empty, longer than [`MAX_FILE_REF_MIME_BYTES`], or
    /// not of the form `type/subtype` in visible ASCII.
    #[error(
        "MIME type is empty, over {MAX_FILE_REF_MIME_BYTES} B, or not visible ASCII type/subtype"
    )]
    Mime,
    /// The size is over [`MAX_FILE_REF_SIZE`]; carries it.
    #[error("file size {0} B is over the {MAX_FILE_REF_SIZE} B cap of `min:file`")]
    Size(u64),
}

fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_FILE_REF_NAME_BYTES
        && !name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control() || is_bidi_control(c))
}

/// TASK-587 item 10: the Unicode bidi controls (`Cf`, so `is_control` lets
/// them by). In a file name they reorder what the user reads:
/// `photo\u{202E}gpj.apk` shows as `photokpa.jpg`.
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn mime_ok(mime: &str) -> bool {
    !mime.is_empty()
        && mime.len() <= MAX_FILE_REF_MIME_BYTES
        && mime.bytes().all(|b| b.is_ascii_graphic())
        && mime
            .split_once('/')
            .is_some_and(|(kind, sub)| !kind.is_empty() && !sub.is_empty())
}

impl FileRef {
    /// A reference to a file sealed with [`FILE_REF_CHUNK_LEN`] chunks.
    pub fn new(
        file_id: [u8; FILE_REF_ID_LEN],
        file_key: [u8; FILE_REF_KEY_LEN],
        content_hash: [u8; FILE_REF_HASH_LEN],
        size: u64,
        name: &str,
        mime: &str,
    ) -> Result<Self, FileRefError> {
        if !name_ok(name) {
            return Err(FileRefError::Name);
        }
        if !mime_ok(mime) {
            return Err(FileRefError::Mime);
        }
        if size > MAX_FILE_REF_SIZE {
            return Err(FileRefError::Size(size));
        }
        Ok(Self {
            file_id,
            file_key,
            content_hash,
            size,
            name: name.to_owned(),
            mime: mime.to_owned(),
            preview: None,
            holder: None,
        })
    }

    /// TASK-335: the same reference with `preview`.
    pub fn with_preview(mut self, preview: Option<FilePreview>) -> Self {
        self.preview = preview;
        self
    }

    /// TASK-336: the same reference naming `holder`, the propagation node
    /// the sender uploads the file to for an offline recipient.
    pub fn with_holder(mut self, holder: Option<FileHolder>) -> Self {
        self.holder = holder;
        self
    }

    /// TASK-336: the propagation node that holds the file while the sender
    /// is away; `None` when the sender named none.
    pub fn holder(&self) -> Option<&FileHolder> {
        self.holder.as_ref()
    }

    /// The file's id: the sender's capability to serve it.
    pub fn file_id(&self) -> &[u8; FILE_REF_ID_LEN] {
        &self.file_id
    }

    /// The key the content is sealed under.
    pub fn file_key(&self) -> &[u8; FILE_REF_KEY_LEN] {
        &self.file_key
    }

    /// SHA-256 of the plaintext.
    pub fn content_hash(&self) -> &[u8; FILE_REF_HASH_LEN] {
        &self.content_hash
    }

    /// Plaintext size, in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Plaintext bytes per sealed chunk; always [`FILE_REF_CHUNK_LEN`].
    pub fn chunk_len(&self) -> u32 {
        FILE_REF_CHUNK_LEN
    }

    /// The file name the sender gave.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The MIME type the sender gave.
    pub fn mime(&self) -> &str {
        &self.mime
    }

    /// TASK-335: the preview the sender attached, if any.
    pub fn preview(&self) -> Option<&FilePreview> {
        self.preview.as_ref()
    }

    /// The `min:file` value.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FILE_REF_FIXED_LEN + self.name.len() + self.mime.len());
        out.push(match (&self.preview, &self.holder) {
            (_, Some(_)) => FILE_REF_VER_FLAGS,
            (Some(_), None) => FILE_REF_VER_PREVIEW,
            (None, None) => FILE_REF_VER,
        });
        out.extend_from_slice(&self.file_id);
        out.extend_from_slice(&self.file_key);
        out.extend_from_slice(&self.content_hash);
        out.extend_from_slice(&self.size.to_be_bytes());
        out.extend_from_slice(&FILE_REF_CHUNK_LEN.to_be_bytes());
        // Both lengths fit a byte: `new` and `decode` hold them to the caps.
        out.push(self.name.len() as u8);
        out.extend_from_slice(self.name.as_bytes());
        out.push(self.mime.len() as u8);
        out.extend_from_slice(self.mime.as_bytes());
        if self.holder.is_some() {
            let preview = if self.preview.is_some() {
                FLAG_PREVIEW
            } else {
                0
            };
            out.push(FLAG_HOLDER | preview);
        }
        if let Some(preview) = &self.preview {
            out.extend_from_slice(&preview.duration_ms.to_be_bytes());
            // Fits two bytes: `FilePreview::new` holds the image to the cap.
            out.extend_from_slice(&(preview.image.len() as u16).to_be_bytes());
            out.extend_from_slice(&preview.image);
        }
        if let Some(holder) = &self.holder {
            out.extend_from_slice(&holder.node);
            out.extend_from_slice(&holder.pull_key);
        }
        out
    }

    /// Parse a `min:file` value. `None` for another version, a chunk length
    /// other than [`FILE_REF_CHUNK_LEN`], any field [`FileRef::new`] or
    /// [`FilePreview::new`] would refuse, version 4 flags without
    /// [`FLAG_HOLDER`] or with an unknown bit, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&ver, rest) = bytes.split_first()?;
        if !matches!(
            ver,
            FILE_REF_VER | FILE_REF_VER_PREVIEW | FILE_REF_VER_FLAGS
        ) {
            return None;
        }
        let (file_id, rest) = rest.split_first_chunk::<FILE_REF_ID_LEN>()?;
        let (file_key, rest) = rest.split_first_chunk::<FILE_REF_KEY_LEN>()?;
        let (content_hash, rest) = rest.split_first_chunk::<FILE_REF_HASH_LEN>()?;
        let (size, rest) = rest.split_first_chunk::<8>()?;
        let (chunk_len, rest) = rest.split_first_chunk::<4>()?;
        if u32::from_be_bytes(*chunk_len) != FILE_REF_CHUNK_LEN {
            return None;
        }
        let (&name_len, rest) = rest.split_first()?;
        let (name, rest) = rest.split_at_checked(usize::from(name_len))?;
        let (&mime_len, rest) = rest.split_first()?;
        let (mime, rest) = rest.split_at_checked(usize::from(mime_len))?;
        let (flags, rest) = match ver {
            FILE_REF_VER => (0, rest),
            FILE_REF_VER_PREVIEW => (FLAG_PREVIEW, rest),
            _ => {
                let (&flags, rest) = rest.split_first()?;
                if flags & FLAG_HOLDER == 0 || flags & !(FLAG_HOLDER | FLAG_PREVIEW) != 0 {
                    return None;
                }
                (flags, rest)
            }
        };
        let (preview, rest) = if flags & FLAG_PREVIEW != 0 {
            let (duration_ms, rest) = rest.split_first_chunk::<4>()?;
            let (image_len, rest) = rest.split_first_chunk::<2>()?;
            let (image, rest) =
                rest.split_at_checked(usize::from(u16::from_be_bytes(*image_len)))?;
            let preview = FilePreview::new(u32::from_be_bytes(*duration_ms), image.to_vec())?;
            (Some(preview), rest)
        } else {
            (None, rest)
        };
        let (holder, rest) = if flags & FLAG_HOLDER != 0 {
            let (node, rest) = rest.split_first_chunk::<DESTINATION_LEN>()?;
            let (pull_key, rest) = rest.split_first_chunk::<FILE_REF_PULL_KEY_LEN>()?;
            let holder = FileHolder {
                node: *node,
                pull_key: *pull_key,
            };
            (Some(holder), rest)
        } else {
            (None, rest)
        };
        if !rest.is_empty() {
            return None;
        }
        Self::new(
            *file_id,
            *file_key,
            *content_hash,
            u64::from_be_bytes(*size),
            std::str::from_utf8(name).ok()?,
            std::str::from_utf8(mime).ok()?,
        )
        .ok()
        .map(|file| file.with_preview(preview).with_holder(holder))
    }
}

/// Longest `min:file` value: the fixed part plus the longest name, MIME
/// type and preview, the flags byte and a holder.
pub const MAX_FILE_REF_BYTES: u64 = (FILE_REF_FIXED_LEN
    + MAX_FILE_REF_NAME_BYTES
    + MAX_FILE_REF_MIME_BYTES
    + 1
    + 4
    + 2
    + MAX_FILE_REF_PREVIEW_BYTES
    + DESTINATION_LEN
    + FILE_REF_PULL_KEY_LEN) as u64;

/// `fields[0xFD]["min:file"]`: a capped `bin`, then [`FileRef::decode`].
pub(crate) fn parse_file_ref_slice(bytes: &[u8]) -> Option<FileRef> {
    FileRef::decode(&parse_capped_bin(bytes, MAX_FILE_REF_BYTES, true)?)
}

/// `fields[0xFD]["min:file_got"]`: exactly a file id, or nothing.
pub(crate) fn parse_file_got_slice(bytes: &[u8]) -> Option<[u8; FILE_REF_ID_LEN]> {
    parse_fixed_bin::<FILE_REF_ID_LEN>(bytes)
}

/// The image is content: only its length goes to logs.
impl std::fmt::Debug for FilePreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilePreview")
            .field("duration_ms", &self.duration_ms)
            .field("image_len", &self.image.len())
            .finish()
    }
}

/// The key stays out of logs.
impl std::fmt::Debug for FileHolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileHolder")
            .field("node", &self.node)
            .field("pull_key", &"<redacted>")
            .finish()
    }
}

/// The key stays out of logs.
impl std::fmt::Debug for FileRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileRef")
            .field("file_id", &self.file_id)
            .field("file_key", &"<redacted>")
            .field("content_hash", &self.content_hash)
            .field("size", &self.size)
            .field("name", &self.name)
            .field("mime", &self.mime)
            .field("preview", &self.preview)
            .field("holder", &self.holder)
            .finish()
    }
}

#[cfg(test)]
mod tests;
