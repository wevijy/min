// SPDX-License-Identifier: Apache-2.0
//! TASK-458: the two text carriers of a contact card, for a desktop peer.
//!
//! The card bytes are [`crate::pq_bundle_session::build_own_intro_card`]'s;
//! this module only carries them, and verifies nothing — that is
//! [`crate::pq_bundle_session::bind_verified_intro_card`]'s job, the same for
//! every carrier.
//!
//! - **Link** `min://intro?c=<card in base64url, no padding>` — the format of
//!   `IntroUri.kt` on Android.
//! - **QR frames** `MINC1:` + Base45(`total ‖ index ‖ digest ‖ chunk`) — the
//!   loop `IntroQr.kt` shows, which the phone's camera collects in any order.
//!
//! **Two codecs, one corpus.** The Android side keeps its own Kotlin codec:
//! its JVM unit tests cannot load the native library, so moving it behind FFI
//! would cost them. What keeps the two from drifting is `vectors.txt` next to
//! this file: the Rust tests here and `IntroCarrierVectorsTest.kt` both check
//! their codec against it, so the side that changes alone goes red.

use sha2::{Digest, Sha256};

/// The link's fixed head: scheme, authority and the one parameter.
pub const LINK_PREFIX: &str = "min://intro?c=";

/// Prefix and format version of a QR frame; uppercase, so the whole frame
/// stays in the QR alphanumeric mode.
pub const QR_PREFIX: &str = "MINC1:";

/// Card bytes per frame — `IntroQr.CHUNK_BYTES`: a frame within QR version 23
/// at level H on the phone, version 14 at level L in a terminal.
pub const QR_CHUNK_BYTES: usize = 420;

/// Bytes of the card's SHA-256 that name it in every frame.
pub const QR_DIGEST_LEN: usize = 8;

/// Frames per card at most — `IntroQr.MAX_FRAMES`; the reader refuses more.
pub const QR_MAX_FRAMES: usize = 24;

/// Why a card cannot be shown as QR frames.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CarrierError {
    /// Empty, or over [`QR_MAX_FRAMES`] frames of [`QR_CHUNK_BYTES`].
    #[error("a card of {0} B does not fit 1..={QR_MAX_FRAMES} QR frames")]
    CardSize(usize),
}

/// The card as a `min://intro` link.
pub fn link(card: &[u8]) -> String {
    let mut out = String::with_capacity(LINK_PREFIX.len() + card.len().div_ceil(3) * 4);
    out.push_str(LINK_PREFIX);
    base64url_encode(card, &mut out);
    out
}

/// The card bytes of a `min://intro` link, or `None` for anything else.
///
/// Reads the link `IntroUri.build` makes, by `IntroUri.parse`'s rules:
/// surrounding whitespace is ignored, other query parameters are skipped, a
/// repeated `c` is refused rather than one of two cards picked, and the value
/// must be base64url.
pub fn parse_link(raw: &str) -> Option<Vec<u8>> {
    let query = raw.trim().strip_prefix("min://intro?")?;
    // A fragment is not part of the query (`java.net.URI.rawQuery`).
    let query = query.split('#').next().unwrap_or_default();
    let mut value = None;
    for token in query.split('&') {
        let (key, val) = token.split_once('=').unwrap_or((token, ""));
        if key != "c" {
            continue;
        }
        if value.replace(val).is_some() {
            return None;
        }
    }
    let card = base64url_decode(value?)?;
    (!card.is_empty()).then_some(card)
}

/// The card as the loop of QR frames, in order.
pub fn qr_frames(card: &[u8]) -> Result<Vec<String>, CarrierError> {
    let chunks: Vec<&[u8]> = card.chunks(QR_CHUNK_BYTES).collect();
    if chunks.is_empty() || chunks.len() > QR_MAX_FRAMES {
        return Err(CarrierError::CardSize(card.len()));
    }
    let digest = Sha256::digest(card);
    let total = chunks.len() as u8;
    Ok(chunks
        .iter()
        .enumerate()
        .map(|(index, chunk)| {
            let mut raw = Vec::with_capacity(2 + QR_DIGEST_LEN + chunk.len());
            raw.extend_from_slice(&[total, index as u8]);
            raw.extend_from_slice(&digest[..QR_DIGEST_LEN]);
            raw.extend_from_slice(chunk);
            let mut frame = String::from(QR_PREFIX);
            base45_encode(&raw, &mut frame);
            frame
        })
        .collect())
}

const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 §5 without padding.
fn base64url_encode(bytes: &[u8], out: &mut String) {
    for group in bytes.chunks(3) {
        let n = group
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | u32::from(*b) << (16 - 8 * i));
        for i in 0..=group.len() {
            out.push(BASE64URL[(n >> (18 - 6 * i) & 0x3F) as usize] as char);
        }
    }
}

/// RFC 4648 §5: the url alphabet only (`+` and `/` of plain base64 are
/// refused, as `java.util.Base64.getUrlDecoder` refuses them), padding
/// optional.
fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.as_bytes();
    let body = match text {
        [rest @ .., b'=', b'='] if text.len() % 4 == 0 => rest,
        [rest @ .., b'='] if text.len() % 4 == 0 => rest,
        _ => text,
    };
    if body.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    for group in body.chunks(4) {
        let mut n = 0u32;
        for (i, c) in group.iter().enumerate() {
            let digit = BASE64URL.iter().position(|a| a == c)? as u32;
            n |= digit << (18 - 6 * i);
        }
        let bytes = group.len() - 1;
        out.extend((0..bytes).map(|i| (n >> (16 - 8 * i)) as u8));
    }
    Some(out)
}

const BASE45: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// RFC 9285: two bytes as three characters, a last odd byte as two.
fn base45_encode(bytes: &[u8], out: &mut String) {
    for pair in bytes.chunks(2) {
        let (mut n, digits) = match pair {
            [a, b] => (usize::from(*a) * 256 + usize::from(*b), 3),
            [a] => (usize::from(*a), 2),
            _ => unreachable!("chunks(2) yields one or two bytes"),
        };
        for _ in 0..digits {
            out.push(BASE45[n % 45] as char);
            n /= 45;
        }
    }
}

#[cfg(test)]
mod tests;
