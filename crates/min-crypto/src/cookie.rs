// SPDX-License-Identifier: Apache-2.0
//! Stateless anti-amplification cookie for the pre-auth PQ Link handshake
//! (S6-A, slice A2).
//!
//! Threat: ML-KEM-1024 EK/CT (1568 B) is fragmented in transport and
//! reassembled BEFORE authentication ⇒ amplification/reflection: an attacker
//! sends a small first fragment with a spoofed source, the responder allocates
//! a reassembly buffer and/or replies with a large LinkProof to the "victim".
//!
//! Defence (advisor checkpoint S6-A, R2): on first contact the responder
//! does NOT allocate a buffer, but returns a **stateless cookie** = a truncated
//! HMAC(secret, src ‖ ts) bound to the **transport-observed source** (the value to
//! which the reply will actually go — NOT the address claimed in the payload).
//! The initiator echoes the cookie; only on a valid echo does the responder commit
//! memory. Stateless: the responder keeps no state between mint and verify,
//! `secret` is its rotating key.
//!
//! On the mesh (RNS) the cookie blocks ONLY blind-spoofed amplification (an attacker
//! does not receive the cookie on the reply path). Direct DoS from a directly-connected
//! peer is limited by a per-source cap + TTL (see `min-transport::preauth_guard`),
//! NOT by the cookie — this is the explicit threat model R2.
//!
//! Wire format of the cookie: `ts(8, u64 BE secs) ‖ mac(16)` = [`COOKIE_LEN`] bytes.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Length of the responder's rotating secret.
pub const COOKIE_SECRET_LEN: usize = 32;
/// Length of the timestamp in the cookie (u64 BE, epoch seconds).
pub const COOKIE_TS_LEN: usize = 8;
/// Length of the truncated HMAC tag in the cookie.
pub const COOKIE_MAC_LEN: usize = 16;
/// Full length of the cookie on the wire: `ts(8) ‖ mac(16)`.
pub const COOKIE_LEN: usize = COOKIE_TS_LEN + COOKIE_MAC_LEN;

fn mac_over(secret: &[u8; COOKIE_SECRET_LEN], src: &[u8], ts_secs: u64) -> HmacSha256 {
    // expect: HMAC accepts a key of any length (PRF extension) — does not fail.
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC key of any length");
    mac.update(src);
    mac.update(&ts_secs.to_be_bytes());
    mac
}

/// Mint a cookie for `src` (transport-observed source bytes) at the moment
/// `ts_secs` (the responder's wall-clock seconds).
pub fn mint(secret: &[u8; COOKIE_SECRET_LEN], src: &[u8], ts_secs: u64) -> [u8; COOKIE_LEN] {
    let tag = mac_over(secret, src, ts_secs).finalize().into_bytes();
    let mut out = [0u8; COOKIE_LEN];
    out[..COOKIE_TS_LEN].copy_from_slice(&ts_secs.to_be_bytes());
    out[COOKIE_TS_LEN..].copy_from_slice(&tag[..COOKIE_MAC_LEN]);
    out
}

/// Check an echoed `cookie` against `src`. Valid if:
/// the tag matches (constant time) AND `ts` is not in the future AND `now − ts ≤ window`.
///
/// `now_secs` — the responder's current wall-clock; `window_secs` — the freshness
/// window (≥ the handshake RTT, usually a few seconds).
pub fn verify(
    secret: &[u8; COOKIE_SECRET_LEN],
    src: &[u8],
    cookie: &[u8],
    now_secs: u64,
    window_secs: u64,
) -> bool {
    if cookie.len() != COOKIE_LEN {
        return false;
    }
    let mut ts_bytes = [0u8; COOKIE_TS_LEN];
    ts_bytes.copy_from_slice(&cookie[..COOKIE_TS_LEN]);
    let ts_secs = u64::from_be_bytes(ts_bytes);

    // Freshness: not from the future, not older than the window.
    if ts_secs > now_secs || now_secs - ts_secs > window_secs {
        return false;
    }
    // Constant-time check of the truncated tag.
    mac_over(secret, src, ts_secs)
        .verify_truncated_left(&cookie[COOKIE_TS_LEN..])
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; COOKIE_SECRET_LEN] = [0x5A; COOKIE_SECRET_LEN];
    const SRC: &[u8] = b"transport-observed-source";

    #[test]
    fn mint_verify_roundtrip() {
        let c = mint(&SECRET, SRC, 1000);
        assert_eq!(c.len(), COOKIE_LEN);
        assert!(verify(&SECRET, SRC, &c, 1003, 5)); // 3 s later, window 5
    }

    #[test]
    fn rejects_wrong_source() {
        let c = mint(&SECRET, SRC, 1000);
        assert!(!verify(&SECRET, b"other-source", &c, 1001, 5));
    }

    #[test]
    fn rejects_wrong_secret() {
        let c = mint(&SECRET, SRC, 1000);
        let other = [0xA5; COOKIE_SECRET_LEN];
        assert!(!verify(&other, SRC, &c, 1001, 5));
    }

    #[test]
    fn rejects_expired() {
        let c = mint(&SECRET, SRC, 1000);
        assert!(!verify(&SECRET, SRC, &c, 1006, 5)); // 6 s > window 5
    }

    #[test]
    fn rejects_future_ts() {
        let c = mint(&SECRET, SRC, 2000);
        assert!(!verify(&SECRET, SRC, &c, 1000, 5)); // ts in the future
    }

    #[test]
    fn rejects_tampered_tag() {
        let mut c = mint(&SECRET, SRC, 1000);
        let last = c.len() - 1;
        c[last] ^= 0x01;
        assert!(!verify(&SECRET, SRC, &c, 1001, 5));
    }

    #[test]
    fn rejects_tampered_ts() {
        let mut c = mint(&SECRET, SRC, 1000);
        c[0] ^= 0x01; // move ts → mac will not match
        assert!(!verify(&SECRET, SRC, &c, 1001, 5));
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(!verify(&SECRET, SRC, &[0u8; COOKIE_LEN - 1], 1000, 5));
        assert!(!verify(&SECRET, SRC, &[0u8; COOKIE_LEN + 1], 1000, 5));
    }
}
