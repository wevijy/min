// SPDX-License-Identifier: Apache-2.0
//! Reader count without names (`CHANNEL-S8`; design
//! `CHANNEL-DISCOVERY`).
//!
//! A reader sends a **week token** with every pull:
//! `HKDF(reader_secret, channel ‖ week)`, where the secret is derived from the
//! reader's identity. Within a week the token is the same on every node, so a
//! repeated pull or a second node does not add to the count; across weeks
//! and channels tokens do not link, and the reader's address does not follow
//! from one.
//!
//! The host and each archive keep a HyperLogLog sketch of the tokens per
//! channel and week. The union of two sketches is the maximum per register,
//! so readers seen by both nodes are counted once.
//!
//! # Sketch format
//!
//! ```text
//! "MCR1"      magic, 4
//! week        u32, big-endian: unix seconds / WEEK_SECS
//! registers   REGISTERS bytes, each a rank ≤ 64 - PRECISION + 1
//! ```

use min_identity::{PrivateIdentity, ADDRESS_LEN};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Length of a week token.
pub const TOKEN_LEN: usize = 16;
/// Length of a week.
pub const WEEK_SECS: u64 = 7 * 24 * 60 * 60;
/// Index bits of the sketch: 2^11 registers, standard error ≈ 2.3 %.
pub const PRECISION: u32 = 11;
/// Registers of a sketch.
pub const REGISTERS: usize = 1 << PRECISION;
/// Length of an encoded sketch.
pub const SKETCH_LEN: usize = SKETCH_MAGIC.len() + 4 + REGISTERS;

const SKETCH_MAGIC: &[u8; 4] = b"MCR1";
const SECRET_INFO: &[u8] = b"min-channel-readers-v1/secret";
const TOKEN_INFO: &[u8] = b"min-channel-readers-v1/week-token";
/// Highest rank a register holds: the leading zeros of the bits left after
/// the index, plus one.
const MAX_RANK: u8 = (64 - PRECISION + 1) as u8;

/// A week token.
pub type Token = [u8; TOKEN_LEN];

/// The week `now_s` falls in.
pub fn week_of(now_s: u64) -> u32 {
    u32::try_from(now_s / WEEK_SECS).unwrap_or(u32::MAX)
}

/// The reader secret of `me`: the root of every week token it sends.
pub fn reader_secret(me: &PrivateIdentity) -> Zeroizing<[u8; 32]> {
    min_crypto::hkdf_kdf::derive_array(&me.private_bytes()[..], None, SECRET_INFO)
}

/// The token `secret` sends to `channel` during `week`.
pub fn week_token(secret: &[u8; 32], channel: &[u8; ADDRESS_LEN], week: u32) -> Token {
    let mut salt = channel.to_vec();
    salt.extend_from_slice(&week.to_be_bytes());
    *min_crypto::hkdf_kdf::derive_array(secret, Some(&salt), TOKEN_INFO)
}

/// A HyperLogLog sketch of the tokens of one week.
#[derive(Clone, PartialEq, Eq)]
pub struct Sketch {
    week: u32,
    registers: Box<[u8; REGISTERS]>,
}

impl std::fmt::Debug for Sketch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sketch")
            .field("week", &self.week)
            .field("estimate", &self.estimate())
            .finish()
    }
}

impl Sketch {
    /// An empty sketch of `week` (a [`week_of`] number).
    pub fn new(week: u32) -> Self {
        Self {
            week,
            registers: Box::new([0; REGISTERS]),
        }
    }

    /// The week whose tokens the sketch counts, as [`week_of`] numbers it.
    pub fn week(&self) -> u32 {
        self.week
    }

    /// Count `token`; `true` when the sketch changed. Adding it again changes
    /// nothing.
    pub fn insert(&mut self, token: &Token) -> bool {
        let digest = Sha256::digest(token);
        let hash = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"));
        let index = (hash >> (64 - PRECISION)) as usize;
        let rest = hash << PRECISION;
        let rank = (rest.leading_zeros() + 1).min(u32::from(MAX_RANK)) as u8;
        let register = &mut self.registers[index];
        if *register >= rank {
            return false;
        }
        *register = rank;
        true
    }

    /// Take in `other`: the union of the two sets of readers. A sketch of
    /// another week is not merged; the newer week replaces an older one.
    pub fn merge(&mut self, other: &Sketch) {
        if other.week > self.week {
            *self = other.clone();
            return;
        }
        if other.week < self.week {
            return;
        }
        for (mine, theirs) in self.registers.iter_mut().zip(other.registers.iter()) {
            *mine = (*mine).max(*theirs);
        }
    }

    /// Estimated number of distinct tokens.
    pub fn estimate(&self) -> u64 {
        let m = REGISTERS as f64;
        let alpha = 0.7213 / (1.0 + 1.079 / m);
        let sum: f64 = self
            .registers
            .iter()
            .map(|&r| 2f64.powi(-i32::from(r)))
            .sum();
        let raw = alpha * m * m / sum;
        let zeros = self.registers.iter().filter(|&&r| r == 0).count();
        // Small range: linear counting is exact enough while registers are
        // still empty.
        let estimate = if raw <= 2.5 * m && zeros > 0 {
            m * (m / zeros as f64).ln()
        } else {
            raw
        };
        estimate.round() as u64
    }

    /// The wire form: magic, week, registers; [`SKETCH_LEN`] bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SKETCH_LEN);
        out.extend_from_slice(SKETCH_MAGIC);
        out.extend_from_slice(&self.week.to_be_bytes());
        out.extend_from_slice(&self.registers[..]);
        out
    }

    /// `None` for anything but a well-formed sketch.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != SKETCH_LEN {
            return None;
        }
        let rest = bytes.strip_prefix(SKETCH_MAGIC)?;
        let (week, registers) = rest.split_at(4);
        if registers.iter().any(|&r| r > MAX_RANK) {
            return None;
        }
        Some(Self {
            week: u32::from_be_bytes(week.try_into().ok()?),
            registers: Box::new(registers.try_into().ok()?),
        })
    }
}

#[cfg(test)]
mod tests;
