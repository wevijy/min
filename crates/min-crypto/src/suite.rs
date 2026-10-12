// SPDX-License-Identifier: Apache-2.0
//! WIRE-CRYPTO-2 S1 — crypto-suite tag (SEC-12 crypto-agility, hard cutover).
//!
//! Every AEAD envelope of the wire layer (Identity envelope / Link session / GROUP-PSK /
//! propagation) after the cutover begins with a single `suite_tag` byte, and **this same
//! byte is the first field of the AAD** at every site (P0-B, advisor-frozen 2026-06-23):
//!
//! ```text
//! envelope = [ suite_tag(1) || <suite-specific body> ]
//! AAD      = [ suite_tag(1) || <site-specific context> || nonce ]
//! ```
//!
//! Binding `suite_tag` in the AAD = anti-downgrade: an attacker cannot substitute the
//! tag with a "weaker" suite without breaking the AEAD tag (the same trick as `wrapper_hmac`
//! over `version` in `wrapper.rs`). The decoder dispatches on the tag
//! **fail-closed**: an unknown or legacy byte ⇒ `Err`, not a silent
//! mis-parse. Lesson v5↔v6 (2026-06-01): `source_hash` changed meaning
//! (identity-hash → delivery-dest) with no label on the wire; builds before and after the
//! change stopped understanding each other, and there was no way to tell a foreign format —
//! acceptance required both devices to run the new build.
//!
//! **Hard cutover (RNS compatibility is NOT maintained).** Pre-launch + zero users ⇒
//! flag day: only the current suite is emitted; the former classic-RNS byte (`0x01`,
//! X25519+AES-256-CBC+HMAC) is rejected explicitly. RNS compatibility on the wire no longer
//! exists — a deliberate trade-off: strength matters more than compatibility with a small network.

use thiserror::Error;

/// Tag classic-RNS suite (X25519 + AES-256-CBC + HMAC-SHA256 + Ed25519).
/// Reserved for an **explicit rejection** at cutover — not emitted on the wire.
pub const SUITE_TAG_CLASSIC_RNS_CBC: u8 = 0x01;

/// Tag cutover-suite (WIRE-CRYPTO-2): XChaCha20-Poly1305 AEAD +
/// X25519&ML-KEM-1024 KEM + Ed25519&ML-DSA-65 signatures.
pub const SUITE_TAG_XCHACHA_PQ_HYBRID: u8 = 0x02;

/// Crypto suite, selected by the `suite_tag` byte at the start of the AEAD envelope.
///
/// Hard cutover: the only live variant is [`CryptoSuite::XChaChaPqHybrid`].
/// The classic-RNS suite is deliberately **not** represented as a live variant — its tag
/// is recognised only in order to reject it (see [`CryptoSuite::from_tag`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoSuite {
    /// XChaCha20-Poly1305 (random 192-bit nonce, no counter) + X25519&ML-KEM-1024
    /// + Ed25519&ML-DSA-65. Max-security profile (decided 2026-06-23).
    XChaChaPqHybrid,
}

/// Why [`CryptoSuite::from_tag`] refused a tag byte.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SuiteError {
    /// Legacy classic-RNS suite byte on the cutover wire — rejected (no-compat).
    #[error("legacy classic-RNS suite tag 0x{0:02x} rejected (hard cutover, no RNS compat)")]
    LegacyRejected(u8),
    /// Unknown/reserved tag — fail-closed.
    #[error("unknown crypto-suite tag 0x{0:02x}")]
    Unknown(u8),
}

impl CryptoSuite {
    /// The `suite_tag` byte of this suite (the first byte of the envelope and the AAD).
    pub fn tag(self) -> u8 {
        match self {
            CryptoSuite::XChaChaPqHybrid => SUITE_TAG_XCHACHA_PQ_HYBRID,
        }
    }

    /// Recognise the suite from the tag byte. Fail-closed: legacy and unknown ⇒ `Err`.
    pub fn from_tag(tag: u8) -> Result<Self, SuiteError> {
        match tag {
            SUITE_TAG_XCHACHA_PQ_HYBRID => Ok(CryptoSuite::XChaChaPqHybrid),
            SUITE_TAG_CLASSIC_RNS_CBC => Err(SuiteError::LegacyRejected(tag)),
            other => Err(SuiteError::Unknown(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_roundtrip() {
        let s = CryptoSuite::XChaChaPqHybrid;
        assert_eq!(s.tag(), SUITE_TAG_XCHACHA_PQ_HYBRID);
        assert_eq!(CryptoSuite::from_tag(s.tag()).unwrap(), s);
    }

    #[test]
    fn legacy_classic_tag_rejected() {
        assert_eq!(
            CryptoSuite::from_tag(SUITE_TAG_CLASSIC_RNS_CBC),
            Err(SuiteError::LegacyRejected(SUITE_TAG_CLASSIC_RNS_CBC)),
        );
    }

    #[test]
    fn unknown_tag_fail_closed() {
        for tag in [0x00u8, 0x03, 0x7f, 0xff] {
            assert_eq!(CryptoSuite::from_tag(tag), Err(SuiteError::Unknown(tag)));
        }
    }
}
