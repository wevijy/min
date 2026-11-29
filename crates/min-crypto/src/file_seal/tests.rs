// SPDX-License-Identifier: Apache-2.0
use std::io::{Cursor, Read};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;

use super::*;

const KEY: [u8; FILE_KEY_LEN] = [0x11; FILE_KEY_LEN];
const ID: [u8; FILE_ID_LEN] = [0x22; FILE_ID_LEN];
const CHUNK: u32 = 16;

fn plaintext(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + 3) as u8).collect()
}

fn seal(plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let size = seal_file(&KEY, &ID, CHUNK, plain, &mut out).expect("seal");
    assert_eq!(size, plain.len() as u64);
    out
}

fn open(sealed: &[u8], size: u64) -> Result<Vec<u8>, FileSealError> {
    let mut out = Vec::new();
    FileOpener::new(&KEY, &ID, CHUNK, size)?.open_file(sealed, &mut out)?;
    Ok(out)
}

fn chunk_at(sealed: &[u8], index: u64, size: u64) -> &[u8] {
    let start = sealed_chunk_offset(index, CHUNK) as usize;
    let plain = (size - index * u64::from(CHUNK)).min(u64::from(CHUNK));
    &sealed[start..start + (plain + CHUNK_OVERHEAD) as usize]
}

#[test]
fn round_trip_at_every_size_around_chunk_edges() {
    for len in [0, 1, 15, 16, 17, 31, 32, 33, 100] {
        let plain = plaintext(len);
        let sealed = seal(&plain);
        assert_eq!(
            sealed.len() as u64,
            sealed_len(len as u64, CHUNK),
            "len {len}"
        );
        assert_eq!(open(&sealed, len as u64).expect("open"), plain, "len {len}");
    }
}

#[test]
fn chunk_count_has_no_empty_tail_chunk() {
    assert_eq!(chunk_count(0, CHUNK), 1);
    assert_eq!(chunk_count(16, CHUNK), 1);
    assert_eq!(chunk_count(17, CHUNK), 2);
    assert_eq!(chunk_count(32, CHUNK), 2);
    assert_eq!(sealed_len(32, CHUNK), 32 + 2 * CHUNK_OVERHEAD);
}

/// Sealing must not depend on how the source splits its reads.
#[test]
fn short_reads_seal_the_same_bytes() {
    struct OneByte<'a>(&'a [u8]);
    impl Read for OneByte<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some((first, rest)) = self.0.split_first() else {
                return Ok(0);
            };
            buf[0] = *first;
            self.0 = rest;
            Ok(1)
        }
    }
    let plain = plaintext(50);
    let mut out = Vec::new();
    seal_file(&KEY, &ID, CHUNK, OneByte(&plain), &mut out).expect("seal");
    assert_eq!(out, seal(&plain));
}

#[test]
fn zero_chunk_len_is_refused() {
    let mut out = Vec::new();
    assert!(matches!(
        seal_file(&KEY, &ID, 0, &[][..], &mut out),
        Err(FileSealError::ZeroChunkLen)
    ));
    assert!(matches!(
        FileOpener::new(&KEY, &ID, 0, 0),
        Err(FileSealError::ZeroChunkLen)
    ));
}

#[test]
fn every_range_matches_the_plaintext() {
    let plain = plaintext(70);
    let sealed = seal(&plain);
    let opener = FileOpener::new(&KEY, &ID, CHUNK, 70).expect("opener");
    for offset in 0..=70u64 {
        for len in 0..=(70 - offset) {
            let got = opener
                .open_range(Cursor::new(&sealed), offset, len)
                .expect("range");
            let want = &plain[offset as usize..(offset + len) as usize];
            assert_eq!(got, want, "range {offset}+{len}");
        }
    }
}

/// The range read opens only the chunks it touches: a ruined chunk 0 does
/// not stop a read inside chunk 2, and the control read through chunk 0 fails.
#[test]
fn range_read_does_not_touch_other_chunks() {
    let plain = plaintext(70);
    let mut sealed = seal(&plain);
    sealed[0] ^= 1;
    let opener = FileOpener::new(&KEY, &ID, CHUNK, 70).expect("opener");
    let got = opener
        .open_range(Cursor::new(&sealed), 35, 10)
        .expect("chunk 2 alone");
    assert_eq!(got, &plain[35..45]);
    assert!(matches!(
        opener.open_range(Cursor::new(&sealed), 10, 10),
        Err(FileSealError::Decrypt { index: 0 })
    ));
}

#[test]
fn range_past_the_end_is_refused() {
    let sealed = seal(&plaintext(20));
    let opener = FileOpener::new(&KEY, &ID, CHUNK, 20).expect("opener");
    for (offset, len) in [(0, 21), (20, 1), (21, 0), (u64::MAX, 2)] {
        assert!(
            matches!(
                opener.open_range(Cursor::new(&sealed), offset, len),
                Err(FileSealError::Range { .. })
            ),
            "range {offset}+{len}"
        );
    }
}

#[test]
fn reordered_chunks_fail() {
    let plain = plaintext(48);
    let sealed = seal(&plain);
    let mut swapped = Vec::new();
    swapped.extend_from_slice(chunk_at(&sealed, 1, 48));
    swapped.extend_from_slice(chunk_at(&sealed, 0, 48));
    swapped.extend_from_slice(chunk_at(&sealed, 2, 48));
    assert_eq!(swapped.len(), sealed.len());
    assert!(matches!(
        open(&swapped, 48),
        Err(FileSealError::Decrypt { index: 0 })
    ));
}

/// Cut at a chunk boundary: with the true size the length is short; with a
/// size lied down to the cut, the new last chunk was not sealed as last.
#[test]
fn truncation_at_a_chunk_boundary_fails() {
    let plain = plaintext(48);
    let sealed = seal(&plain);
    let cut = &sealed[..sealed_chunk_offset(2, CHUNK) as usize];
    assert!(matches!(
        open(cut, 48),
        Err(FileSealError::Length { index: 2, .. })
    ));
    assert!(matches!(
        open(cut, 32),
        Err(FileSealError::Decrypt { index: 1 })
    ));
}

/// Extension: bytes past the last chunk are refused; a chunk appended under
/// a size lied up fails at the old last chunk, which was sealed as last.
#[test]
fn appended_chunk_fails() {
    let plain = plaintext(32);
    let sealed = seal(&plain);
    let mut extended = sealed.clone();
    extended.extend_from_slice(&ChunkCipher::new(&KEY, &ID).seal(2, true, &plaintext(16)));
    assert!(matches!(
        open(&extended, 32),
        Err(FileSealError::Length { index: 2, .. })
    ));
    assert!(matches!(
        open(&extended, 48),
        Err(FileSealError::Decrypt { index: 1 })
    ));
}

#[test]
fn flipped_is_last_fails() {
    let plain = plaintext(32);
    let cipher = ChunkCipher::new(&KEY, &ID);
    let mut forged = cipher.seal(0, false, &plain[..16]);
    forged.extend_from_slice(&cipher.seal(1, false, &plain[16..]));
    assert!(matches!(
        open(&forged, 32),
        Err(FileSealError::Decrypt { index: 1 })
    ));
    let mut forged = cipher.seal(0, true, &plain[..16]);
    forged.extend_from_slice(&cipher.seal(1, true, &plain[16..]));
    assert!(matches!(
        open(&forged, 32),
        Err(FileSealError::Decrypt { index: 0 })
    ));
}

#[test]
fn wrong_file_id_or_key_fails() {
    let sealed = seal(&plaintext(20));
    let mut out = Vec::new();
    let other_id = FileOpener::new(&KEY, &[0x23; FILE_ID_LEN], CHUNK, 20).expect("opener");
    assert!(matches!(
        other_id.open_file(&sealed[..], &mut out),
        Err(FileSealError::Decrypt { index: 0 })
    ));
    let other_key = FileOpener::new(&[0x12; FILE_KEY_LEN], &ID, CHUNK, 20).expect("opener");
    assert!(matches!(
        other_key.open_file(&sealed[..], &mut out),
        Err(FileSealError::Decrypt { index: 0 })
    ));
}

#[test]
fn every_flipped_bit_fails() {
    let sealed = seal(&plaintext(20));
    for byte in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[byte] ^= 0x80;
        assert!(
            matches!(open(&bad, 20), Err(FileSealError::Decrypt { .. })),
            "byte {byte}"
        );
    }
}

#[test]
fn open_chunk_checks_index_and_length() {
    let sealed = seal(&plaintext(20));
    let opener = FileOpener::new(&KEY, &ID, CHUNK, 20).expect("opener");
    assert!(matches!(
        opener.open_chunk(2, &[0; 20]),
        Err(FileSealError::NoSuchChunk { index: 2, last: 1 })
    ));
    assert!(matches!(
        opener.open_chunk(1, &sealed[sealed_chunk_offset(1, CHUNK) as usize..][..19]),
        Err(FileSealError::Length {
            index: 1,
            got: 19,
            want: 20
        })
    ));
    assert_eq!(
        opener
            .open_chunk(1, chunk_at(&sealed, 1, 20))
            .expect("chunk 1"),
        &plaintext(20)[16..]
    );
}

/// The format written out step by step with the crates directly, so that a
/// drift in the module (salt, nonce layout, AAD order) shows up here.
#[test]
fn chunks_match_the_construction_written_independently() {
    let plain = plaintext(20);
    let sealed = seal(&plain);
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"min-file-seal-v1"), &KEY)
        .expand(&ID, &mut key)
        .expect("hkdf");
    let cipher = XChaCha20Poly1305::new(&key.into());
    let mut expected = Vec::new();
    for (index, part, is_last) in [(0u64, &plain[..16], 0u8), (1, &plain[16..], 1)] {
        let mut nonce = [0u8; 24];
        nonce[..16].copy_from_slice(&ID[..16]);
        nonce[16..].copy_from_slice(&index.to_be_bytes());
        let mut aad = b"MNF1".to_vec();
        aad.push(0x02);
        aad.extend_from_slice(&ID);
        aad.extend_from_slice(&index.to_be_bytes());
        aad.push(is_last);
        expected.extend(
            cipher
                .encrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: part,
                        aad: &aad,
                    },
                )
                .expect("encrypt"),
        );
    }
    assert_eq!(sealed, expected);
}

/// Pinned bytes of a two-chunk file: a change of format must be a decision,
/// with a new magic, not a silent drift.
#[test]
fn pinned_vector() {
    let sealed = seal(&plaintext(20));
    assert_eq!(
        hex::encode(sealed),
        "4b3f04acf6f7a00ad80ccdfe847213f965e6d0b58c6f3fd61d5a5eb395dac782\
         db3ab509a3a0cba95bd69acbe4507d14feb73dec"
    );
}

/// TASK-587 item 12: a storage node computes the sealed length of a size a
/// stranger declares before its size limit; at the top of `u64` the sum
/// overflows, a panic in a debug build (tests, the simulator, dev phones).
#[test]
fn sealed_len_of_any_declared_size_does_not_panic() {
    assert!(std::panic::catch_unwind(|| sealed_len(u64::MAX, CHUNK)).is_ok());
    assert!(std::panic::catch_unwind(|| chunk_count(u64::MAX, CHUNK)).is_ok());
}
