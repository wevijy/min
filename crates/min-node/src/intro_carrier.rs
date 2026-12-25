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
//! - **Fountain QR frames** `MINC2:` + Base45(`digest ‖ length ‖ RaptorQ
//!   packet`) — TASK-637: any [`qr_fountain_needed`] distinct frames of the
//!   loop assemble the card, so a frame the camera misses costs one frame
//!   time instead of a whole loop. Encoded and assembled here only; the
//!   phone reaches this code through `min-ffi`.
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

/// Card bytes per frame — `IntroQr.CHUNK_BYTES`: a frame within QR version 16
/// at level M on the phone, version 14 at level L in a terminal.
pub const QR_CHUNK_BYTES: usize = 420;

/// Bytes of the card's SHA-256 that name it in every frame.
pub const QR_DIGEST_LEN: usize = 8;

/// Frames per card at most — `IntroQr.MAX_FRAMES`; the reader refuses more.
pub const QR_MAX_FRAMES: usize = 24;

/// TASK-637: prefix and format version of a fountain QR frame.
pub const QR_FOUNTAIN_PREFIX: &str = "MINC2:";

/// TASK-637: card bytes per fountain frame (one RaptorQ symbol). With the
/// header the frame holds 430 B, as many as a [`QR_PREFIX`] frame, so it
/// stays within QR version 16 at level M.
pub const QR_SYMBOL_BYTES: u16 = 416;

/// RFC 6330 symbol alignment; [`QR_SYMBOL_BYTES`] is a multiple of it.
const QR_SYMBOL_ALIGNMENT: u8 = 8;

/// TASK-637: the loop shows this many distinct frames per source symbol.
/// The host model (`tasks/…/task-637`, AC#2) puts a loop of twice the
/// source frames within 0.3 s of an endless stream at a miss chance up to
/// 0.5, at two thirds of the memory of three times.
pub const QR_FOUNTAIN_LOOP_FACTOR: usize = 2;

/// The largest card a fountain loop carries: what [`QR_MAX_FRAMES`] frames
/// of [`QR_CHUNK_BYTES`] held, so no card the old loop showed is refused.
pub const QR_FOUNTAIN_MAX_CARD: usize = QR_MAX_FRAMES * QR_CHUNK_BYTES;

/// Bytes of a fountain frame before its RaptorQ packet: digest and length.
const QR_FOUNTAIN_HEADER: usize = QR_DIGEST_LEN + 2;

/// RaptorQ payload id (source block number and symbol id) in a packet.
const RAPTORQ_PAYLOAD_ID_LEN: usize = 4;

/// Why a card cannot be shown as QR frames.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CarrierError {
    /// Empty, or over [`QR_MAX_FRAMES`] frames of [`QR_CHUNK_BYTES`].
    #[error("a card of {0} B does not fit 1..={QR_MAX_FRAMES} QR frames")]
    CardSize(usize),
}

fn fountain_config(card_len: usize) -> raptorq::ObjectTransmissionInformation {
    raptorq::ObjectTransmissionInformation::new(
        card_len as u64,
        QR_SYMBOL_BYTES,
        1,
        1,
        QR_SYMBOL_ALIGNMENT,
    )
}

/// TASK-637: how many distinct frames assemble a card of `card_len` bytes —
/// its source symbols. RaptorQ usually decodes from exactly these, now and
/// then from one or two more.
pub fn qr_fountain_needed(card_len: usize) -> usize {
    card_len.div_ceil(usize::from(QR_SYMBOL_BYTES))
}

/// TASK-637: the card as a loop of fountain QR frames: the source frames,
/// then as many repair frames, [`QR_FOUNTAIN_LOOP_FACTOR`] in all.
pub fn qr_fountain_frames(card: &[u8]) -> Result<Vec<String>, CarrierError> {
    if card.is_empty() || card.len() > QR_FOUNTAIN_MAX_CARD {
        return Err(CarrierError::CardSize(card.len()));
    }
    let digest = Sha256::digest(card);
    let len = (card.len() as u16).to_be_bytes();
    let needed = qr_fountain_needed(card.len());
    let repair = (needed * (QR_FOUNTAIN_LOOP_FACTOR - 1)) as u32;
    let encoder = raptorq::Encoder::new(card, fountain_config(card.len()));
    Ok(encoder
        .get_encoded_packets(repair)
        .iter()
        .map(|packet| {
            let packet = packet.serialize();
            let mut raw = Vec::with_capacity(QR_FOUNTAIN_HEADER + packet.len());
            raw.extend_from_slice(&digest[..QR_DIGEST_LEN]);
            raw.extend_from_slice(&len);
            raw.extend_from_slice(&packet);
            let mut frame = String::from(QR_FOUNTAIN_PREFIX);
            base45_encode(&raw, &mut frame);
            frame
        })
        .collect())
}

/// TASK-637: what one decoded QR text did to [`QrFountainAssembler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrOffer {
    /// Not a fountain frame, or one that disagrees with its card.
    Ignored,
    /// Distinct frames of the card so far, and how many usually assemble it.
    Progress {
        /// Distinct frames of this card received.
        received: u32,
        /// [`qr_fountain_needed`] for this card.
        needed: u32,
    },
    /// The card, its digest checked.
    Complete(Vec<u8>),
    /// The frames decoded to bytes that do not match the digest.
    Corrupt,
}

/// TASK-637: collects fountain frames into cards. Two phones may show at
/// once, so frames are kept per card digest, [`QR_FOUNTAIN_MAX_CARDS`] at
/// most, the oldest giving way.
#[derive(Default)]
pub struct QrFountainAssembler {
    cards: Vec<FountainCard>,
}

/// Cards collected at once: phones showing side by side.
pub const QR_FOUNTAIN_MAX_CARDS: usize = 4;

struct FountainCard {
    digest: [u8; QR_DIGEST_LEN],
    len: u16,
    decoder: raptorq::Decoder,
    seen: std::collections::BTreeSet<u32>,
}

impl QrFountainAssembler {
    /// One decoded QR text.
    pub fn offer(&mut self, text: &str) -> QrOffer {
        let Some(raw) = text
            .strip_prefix(QR_FOUNTAIN_PREFIX)
            .and_then(base45_decode)
        else {
            return QrOffer::Ignored;
        };
        let symbol = usize::from(QR_SYMBOL_BYTES);
        if raw.len() != QR_FOUNTAIN_HEADER + RAPTORQ_PAYLOAD_ID_LEN + symbol {
            return QrOffer::Ignored;
        }
        let mut digest = [0u8; QR_DIGEST_LEN];
        digest.copy_from_slice(&raw[..QR_DIGEST_LEN]);
        let len = u16::from_be_bytes([raw[QR_DIGEST_LEN], raw[QR_DIGEST_LEN + 1]]);
        if len == 0 || usize::from(len) > QR_FOUNTAIN_MAX_CARD {
            return QrOffer::Ignored;
        }
        let packet = raptorq::EncodingPacket::deserialize(&raw[QR_FOUNTAIN_HEADER..]);
        let id = packet.payload_id();
        if id.source_block_number() != 0 {
            return QrOffer::Ignored;
        }
        let esi = id.encoding_symbol_id();
        let at = match self.cards.iter().position(|c| c.digest == digest) {
            Some(at) => at,
            None => {
                if self.cards.len() >= QR_FOUNTAIN_MAX_CARDS {
                    self.cards.remove(0);
                }
                self.cards.push(FountainCard {
                    digest,
                    len,
                    decoder: raptorq::Decoder::new(fountain_config(usize::from(len))),
                    seen: Default::default(),
                });
                self.cards.len() - 1
            }
        };
        let card = &mut self.cards[at];
        if card.len != len {
            return QrOffer::Ignored;
        }
        let needed = qr_fountain_needed(usize::from(len)) as u32;
        if !card.seen.insert(esi) {
            return QrOffer::Progress {
                received: card.seen.len() as u32,
                needed,
            };
        }
        match card.decoder.decode(packet) {
            None => QrOffer::Progress {
                received: card.seen.len() as u32,
                needed,
            },
            Some(bytes) => {
                self.cards.remove(at);
                if Sha256::digest(&bytes)[..QR_DIGEST_LEN] == digest {
                    QrOffer::Complete(bytes)
                } else {
                    QrOffer::Corrupt
                }
            }
        }
    }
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
        [rest @ .., b'=', b'='] if text.len().is_multiple_of(4) => rest,
        [rest @ .., b'='] if text.len().is_multiple_of(4) => rest,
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

/// RFC 9285 decode: `None` for a character outside the alphabet, a lone
/// trailing character, or a group over its byte range.
fn base45_decode(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<usize> = text
        .bytes()
        .map(|c| BASE45.iter().position(|&a| a == c))
        .collect::<Option<_>>()?;
    if digits.len() % 3 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(digits.len() / 3 * 2 + 1);
    for group in digits.chunks(3) {
        let n = group.iter().rev().fold(0usize, |acc, d| acc * 45 + d);
        if group.len() == 3 {
            out.extend_from_slice(&u16::try_from(n).ok()?.to_be_bytes());
        } else {
            out.push(u8::try_from(n).ok()?);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests;
