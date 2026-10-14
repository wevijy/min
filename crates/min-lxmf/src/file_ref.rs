// SPDX-License-Identifier: Apache-2.0
//! `min:file` (TASK-332, `plans/large-files.md` §2, §3.2): a reference to a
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

#[allow(unused_imports)]
use crate::*;

/// Version byte of the value.
pub const FILE_REF_VER: u8 = 1;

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
/// sets (`plans/large-files.md` D1), and low enough that sealed-length
/// arithmetic on it cannot overflow.
pub const MAX_FILE_REF_SIZE: u64 = 1 << 40;

/// Bytes of the value besides the name and the MIME type.
pub const FILE_REF_FIXED_LEN: usize =
    1 + FILE_REF_ID_LEN + FILE_REF_KEY_LEN + FILE_REF_HASH_LEN + 8 + 4 + 1 + 1;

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
}

/// Why a reference cannot be built. Each names the field that broke.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FileRefError {
    /// The name is empty, longer than [`MAX_FILE_REF_NAME_BYTES`], or holds
    /// a path separator or a control character.
    #[error("file name is empty, over {MAX_FILE_REF_NAME_BYTES} B, or holds a separator or control character")]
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
            .any(|c| c == '/' || c == '\\' || c.is_control())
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
        })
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

    /// The `min:file` value.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FILE_REF_FIXED_LEN + self.name.len() + self.mime.len());
        out.push(FILE_REF_VER);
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
        out
    }

    /// Parse a `min:file` value. `None` for another version, a chunk length
    /// other than [`FILE_REF_CHUNK_LEN`], any field [`FileRef::new`] would
    /// refuse, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (&ver, rest) = bytes.split_first()?;
        if ver != FILE_REF_VER {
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
    }
}

/// Longest `min:file` value: the fixed part plus the longest name and MIME
/// type.
pub const MAX_FILE_REF_BYTES: u64 =
    (FILE_REF_FIXED_LEN + MAX_FILE_REF_NAME_BYTES + MAX_FILE_REF_MIME_BYTES) as u64;

/// `fields[0xFD]["min:file"]`: a capped `bin`, then [`FileRef::decode`].
pub(crate) fn parse_file_ref_slice(bytes: &[u8]) -> Option<FileRef> {
    FileRef::decode(&parse_capped_bin(bytes, MAX_FILE_REF_BYTES, true)?)
}

/// `fields[0xFD]["min:file_got"]`: exactly a file id, or nothing.
pub(crate) fn parse_file_got_slice(bytes: &[u8]) -> Option<[u8; FILE_REF_ID_LEN]> {
    parse_fixed_bin::<FILE_REF_ID_LEN>(bytes)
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
            .finish()
    }
}

#[cfg(test)]
mod tests;
