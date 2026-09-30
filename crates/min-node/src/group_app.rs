// SPDX-License-Identifier: Apache-2.0
//! The MLS plaintext of a live group message (`plans/pq-pair-envelope.md`
//! §5): `GROUP_APP_VER` (1 byte) ‖ `msg_ts_ms` (8 bytes BE) ‖ body.
//!
//! The stamp is set once, when the message is first sent, and every copy
//! carries it: dedup needs it, because one message may arrive both live and
//! as a catch-up, and the history row takes its time from it rather than
//! from the moment of delivery.

/// Version byte of the live group plaintext. Hard cutover (§8): a plaintext
/// without it is not read.
pub const GROUP_APP_VER: u8 = 1;

/// Bytes the frame adds in front of the body.
pub const GROUP_APP_HEADER_LEN: usize = 1 + 8;

/// Oldest stamp a copy of a group message may carry and still be taken
/// (§5, step 2 of the catch-up receive): `NEEDS_BUNDLE_HARD_TTL` (24 h) +
/// `PAIR_RESEND_HORIZON` (1 h) + `PAIR_CLOCK_SKEW` (24 h). No lawful copy
/// lives longer at its sender, so the dedup set keeps an entry this long.
pub const GROUP_CATCHUP_MAX_AGE_MS: i64 = 49 * 60 * 60 * 1000;

/// Frame `body` stamped with `msg_ts_ms` for `Session::encrypt`.
pub fn frame_live(msg_ts_ms: i64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(GROUP_APP_HEADER_LEN + body.len());
    out.push(GROUP_APP_VER);
    out.extend_from_slice(&msg_ts_ms.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// `(msg_ts_ms, body)` of a decrypted live plaintext; `None` when it is
/// shorter than the header or carries another version.
pub fn parse_live(plaintext: &[u8]) -> Option<(i64, &[u8])> {
    let (&ver, rest) = plaintext.split_first()?;
    if ver != GROUP_APP_VER {
        return None;
    }
    let (stamp, body) = rest.split_first_chunk::<8>()?;
    Some((i64::from_be_bytes(*stamp), body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_framed_body_reads_back_with_its_stamp() {
        let framed = frame_live(1_800_000_000_123, b"hi");
        assert_eq!(framed.len(), GROUP_APP_HEADER_LEN + 2);
        assert_eq!(parse_live(&framed), Some((1_800_000_000_123, &b"hi"[..])));
        assert_eq!(parse_live(&frame_live(7, b"")), Some((7, &b""[..])));
    }

    #[test]
    fn a_short_or_foreign_plaintext_is_not_read() {
        let framed = frame_live(7, b"hi");
        assert_eq!(parse_live(&framed[..GROUP_APP_HEADER_LEN - 1]), None);
        assert_eq!(parse_live(&[]), None);
        let mut foreign = framed.clone();
        foreign[0] = GROUP_APP_VER + 1;
        assert_eq!(parse_live(&foreign), None);
        assert_eq!(parse_live(b"hello mesh"), None, "a pre-cutover body");
    }
}
