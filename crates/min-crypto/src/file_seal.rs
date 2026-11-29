// SPDX-License-Identifier: Apache-2.0
//! Sealed file, format `MNF1` (TASK-330, `plans/large-files.md` §3.1): one
//! format for a file on disk and on the wire.
//!
//! The plaintext is cut into chunks of `chunk_len` bytes; every chunk but the
//! last is full, and an empty file is one empty last chunk. Each chunk is
//! sealed on its own:
//!
//! ```text
//! key   = HKDF-SHA256(ikm = file_key, salt = "min-file-seal-v1", info = file_id)
//! nonce = file_id[..16] || chunk_index (u64 BE)                  (24 B)
//! AAD   = "MNF1" || suite_tag || file_id || chunk_index (u64 BE) || is_last (u8)
//! chunk = XChaCha20-Poly1305(key, nonce, AAD, plaintext) = ct || tag(16)
//! file  = chunk_0 || chunk_1 || ... || chunk_{n-1}
//! ```
//!
//! - **No stored nonce, computable offsets.** `file_key` is drawn for one file
//!   only, so the nonce may be the chunk index; chunk `i` starts at
//!   `i × (chunk_len + 16)`, and a range read opens only the chunks it touches
//!   (video seek without decrypting the whole file).
//! - **Order and length are under the tag.** A moved chunk fails on its index;
//!   a file cut at a chunk boundary fails because no chunk it has says
//!   `is_last`; a chunk added after the last one fails the length check
//!   against the declared size, which travels signed in the message.
//! - Built on the same XChaCha20-Poly1305 as [`crate::aead`], under the wire
//!   suite tag; aead 0.6 has no `stream` module, and no dependency is added.

use std::io::{Read, Seek, SeekFrom, Write};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN};
use crate::hkdf_kdf;
use crate::suite::CryptoSuite;

/// Format marker, first part of every chunk's AAD.
const MAGIC: [u8; 4] = *b"MNF1";
/// HKDF salt of the chunk key; names the format version.
const KEY_SALT: &[u8] = b"min-file-seal-v1";
/// Length of a file key, drawn at random for one file.
pub const FILE_KEY_LEN: usize = 32;
/// Length of a file id.
pub const FILE_ID_LEN: usize = 32;
/// Default plaintext chunk: 64 KiB.
pub const FILE_CHUNK_LEN: u32 = 64 * 1024;
/// Bytes a sealed chunk adds to its plaintext.
pub const CHUNK_OVERHEAD: u64 = AEAD_TAG_LEN as u64;
/// Bytes of `file_id` that open the nonce; the chunk index fills the rest.
const NONCE_ID_PREFIX: usize = AEAD_NONCE_LEN - 8;

/// Why a file could not be sealed or opened.
#[derive(Debug, Error)]
pub enum FileSealError {
    /// Reading the source or writing the destination failed.
    #[error("file seal I/O: {0}")]
    Io(#[from] std::io::Error),
    /// `chunk_len` is zero.
    #[error("chunk length must be positive")]
    ZeroChunkLen,
    /// A chunk failed authentication: wrong key or id, moved, cut, altered.
    #[error("chunk {index} failed authentication")]
    Decrypt {
        /// Index of the chunk that failed.
        index: u64,
    },
    /// A sealed chunk or the sealed file has the wrong length for the
    /// declared size.
    #[error("chunk {index}: {got} B where {want} B were expected")]
    Length {
        /// Index of the chunk (for the whole file: the chunk count).
        index: u64,
        /// Bytes found.
        got: u64,
        /// Bytes the declared size requires.
        want: u64,
    },
    /// The chunk index is past the last chunk of the declared size.
    #[error("chunk {index} is past the last chunk {last}")]
    NoSuchChunk {
        /// Index asked for.
        index: u64,
        /// Index of the last chunk.
        last: u64,
    },
    /// A range read reaches past the end of the file.
    #[error("range {offset}+{len} is past the file size {size}")]
    Range {
        /// First byte asked for.
        offset: u64,
        /// Bytes asked for.
        len: u64,
        /// Plaintext size of the file.
        size: u64,
    },
}

/// Number of chunks a file of `size` plaintext bytes is sealed into.
pub fn chunk_count(size: u64, chunk_len: u32) -> u64 {
    size.div_ceil(u64::from(chunk_len)).max(1)
}

/// Length of the sealed file for `size` plaintext bytes. Saturates at
/// `u64::MAX`: a storage node computes it for a size a stranger declares,
/// before its own limit (TASK-587 item 12), and no real file comes near.
pub fn sealed_len(size: u64, chunk_len: u32) -> u64 {
    size.saturating_add(chunk_count(size, chunk_len).saturating_mul(CHUNK_OVERHEAD))
}

/// Offset of sealed chunk `index` in the sealed file.
pub fn sealed_chunk_offset(index: u64, chunk_len: u32) -> u64 {
    index * (u64::from(chunk_len) + CHUNK_OVERHEAD)
}

/// The chunk cipher of one file, without its size: what sealing needs.
struct ChunkCipher {
    cipher: XChaCha20Poly1305,
    file_id: [u8; FILE_ID_LEN],
}

impl ChunkCipher {
    fn new(file_key: &[u8; FILE_KEY_LEN], file_id: &[u8; FILE_ID_LEN]) -> Self {
        let key: Zeroizing<[u8; 32]> =
            hkdf_kdf::derive_array::<32>(file_key, Some(KEY_SALT), file_id);
        Self {
            cipher: XChaCha20Poly1305::new((&*key).into()),
            file_id: *file_id,
        }
    }

    fn nonce(&self, index: u64) -> XNonce {
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce[..NONCE_ID_PREFIX].copy_from_slice(&self.file_id[..NONCE_ID_PREFIX]);
        nonce[NONCE_ID_PREFIX..].copy_from_slice(&index.to_be_bytes());
        XNonce::from(nonce)
    }

    fn aad(&self, index: u64, is_last: bool) -> Vec<u8> {
        let mut aad = Vec::with_capacity(MAGIC.len() + 1 + FILE_ID_LEN + 8 + 1);
        aad.extend_from_slice(&MAGIC);
        aad.push(CryptoSuite::XChaChaPqHybrid.tag());
        aad.extend_from_slice(&self.file_id);
        aad.extend_from_slice(&index.to_be_bytes());
        aad.push(u8::from(is_last));
        aad
    }

    fn seal(&self, index: u64, is_last: bool, plain: &[u8]) -> Vec<u8> {
        let aad = self.aad(index, is_last);
        self.cipher
            .encrypt(
                &self.nonce(index),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .expect("XChaCha20-Poly1305 encrypt (alloc) does not fail on valid inputs")
    }

    fn open(&self, index: u64, is_last: bool, sealed: &[u8]) -> Result<Vec<u8>, FileSealError> {
        let aad = self.aad(index, is_last);
        self.cipher
            .decrypt(
                &self.nonce(index),
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| FileSealError::Decrypt { index })
    }
}

/// Seal everything `src` yields into `dst`, chunk by chunk; returns the
/// plaintext size. Memory is two chunks whatever the file size: the chunk
/// being sealed and the one read ahead to learn whether it is the last.
pub fn seal_file(
    file_key: &[u8; FILE_KEY_LEN],
    file_id: &[u8; FILE_ID_LEN],
    chunk_len: u32,
    mut src: impl Read,
    mut dst: impl Write,
) -> Result<u64, FileSealError> {
    if chunk_len == 0 {
        return Err(FileSealError::ZeroChunkLen);
    }
    let cipher = ChunkCipher::new(file_key, file_id);
    let mut current = Zeroizing::new(vec![0u8; chunk_len as usize]);
    let mut ahead = Zeroizing::new(vec![0u8; chunk_len as usize]);
    let mut current_len = read_full(&mut src, &mut current)?;
    let mut index = 0u64;
    let mut size = 0u64;
    loop {
        let ahead_len = if current_len == chunk_len as usize {
            read_full(&mut src, &mut ahead)?
        } else {
            0
        };
        let is_last = ahead_len == 0;
        dst.write_all(&cipher.seal(index, is_last, &current[..current_len]))?;
        size += current_len as u64;
        if is_last {
            dst.flush()?;
            return Ok(size);
        }
        std::mem::swap(&mut current, &mut ahead);
        current_len = ahead_len;
        index += 1;
    }
}

/// Fill `buf` from `src` until it is full or `src` ends; returns the bytes read.
fn read_full(src: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match src.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Opens a sealed file of a known plaintext size: per chunk, by range, whole.
pub struct FileOpener {
    cipher: ChunkCipher,
    chunk_len: u32,
    size: u64,
}

impl FileOpener {
    /// An opener for the file `file_id` of `size` plaintext bytes.
    pub fn new(
        file_key: &[u8; FILE_KEY_LEN],
        file_id: &[u8; FILE_ID_LEN],
        chunk_len: u32,
        size: u64,
    ) -> Result<Self, FileSealError> {
        if chunk_len == 0 {
            return Err(FileSealError::ZeroChunkLen);
        }
        Ok(Self {
            cipher: ChunkCipher::new(file_key, file_id),
            chunk_len,
            size,
        })
    }

    fn last_index(&self) -> u64 {
        chunk_count(self.size, self.chunk_len) - 1
    }

    /// Plaintext length of chunk `index` under the declared size.
    fn plain_len(&self, index: u64) -> u64 {
        let start = index * u64::from(self.chunk_len);
        (self.size - start).min(u64::from(self.chunk_len))
    }

    /// Open sealed chunk `index`. Its length must be the one the declared
    /// size gives that chunk.
    pub fn open_chunk(&self, index: u64, sealed: &[u8]) -> Result<Vec<u8>, FileSealError> {
        let last = self.last_index();
        if index > last {
            return Err(FileSealError::NoSuchChunk { index, last });
        }
        let want = self.plain_len(index) + CHUNK_OVERHEAD;
        if sealed.len() as u64 != want {
            return Err(FileSealError::Length {
                index,
                got: sealed.len() as u64,
                want,
            });
        }
        self.cipher.open(index, index == last, sealed)
    }

    /// Plaintext bytes `[offset, offset + len)`, opening only the chunks
    /// they touch.
    pub fn open_range(
        &self,
        mut src: impl Read + Seek,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, FileSealError> {
        let end = offset
            .checked_add(len)
            .filter(|end| *end <= self.size)
            .ok_or(FileSealError::Range {
                offset,
                len,
                size: self.size,
            })?;
        let mut out = Vec::with_capacity(len as usize);
        if len == 0 {
            return Ok(out);
        }
        let chunk = u64::from(self.chunk_len);
        let first = offset / chunk;
        let last = (end - 1) / chunk;
        src.seek(SeekFrom::Start(sealed_chunk_offset(first, self.chunk_len)))?;
        for index in first..=last {
            let plain = self.read_chunk(&mut src, index)?;
            let start = index * chunk;
            let from = offset.saturating_sub(start) as usize;
            let to = ((end - start).min(plain.len() as u64)) as usize;
            out.extend_from_slice(&plain[from..to]);
        }
        Ok(out)
    }

    /// Open the whole sealed file from `src` into `dst`. Bytes past the last
    /// chunk are refused: the declared size is the file's length.
    pub fn open_file(&self, mut src: impl Read, mut dst: impl Write) -> Result<(), FileSealError> {
        for index in 0..=self.last_index() {
            dst.write_all(&self.read_chunk(&mut src, index)?)?;
        }
        let mut probe = [0u8; 1];
        if read_full(&mut src, &mut probe)? != 0 {
            let want = sealed_len(self.size, self.chunk_len);
            return Err(FileSealError::Length {
                index: chunk_count(self.size, self.chunk_len),
                got: want + 1,
                want,
            });
        }
        dst.flush()?;
        Ok(())
    }

    fn read_chunk(
        &self,
        src: &mut impl Read,
        index: u64,
    ) -> Result<Zeroizing<Vec<u8>>, FileSealError> {
        let want = self.plain_len(index) + CHUNK_OVERHEAD;
        let mut sealed = vec![0u8; want as usize];
        let got = read_full(src, &mut sealed)?;
        if got as u64 != want {
            return Err(FileSealError::Length {
                index,
                got: got as u64,
                want,
            });
        }
        self.open_chunk(index, &sealed).map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests;
