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

/// Oldest stamp a catch-up parked on a propagation node may carry (TASK-245
/// step 4): the node keeps the envelope `PROP_TTL_MS`, plus
/// `PAIR_CLOCK_SKEW_SECS`. Past `GROUP_CATCHUP_MAX_AGE_MS` the dedup set may
/// have dropped the first copy; the store's UNIQUE index catches the repeat.
pub const GROUP_CATCHUP_STORED_MAX_AGE_MS: i64 =
    crate::propagation::PROP_TTL_MS + min_ratchet::pair_secret::PAIR_CLOCK_SKEW_SECS as i64 * 1000;

/// A catch-up gathers queued messages while it stays within this many bytes
/// (§5 step 5); a longer message goes alone. So no catch-up is longer than
/// 4 KiB or its longest message, and no new size class appears on the wire.
pub const GROUP_CATCHUP_BATCH_BYTES: usize = 4 * 1024;

/// Cut messages of these body lengths, in order, into catch-up batches of a
/// group whose id is `group_id_len` bytes: index ranges, each within
/// [`GROUP_CATCHUP_BATCH_BYTES`] or a single message.
pub fn catchup_batches(group_id_len: usize, body_lens: &[usize]) -> Vec<std::ops::Range<usize>> {
    use min_lxmf::{GROUP_CATCHUP_HEADER_LEN, GROUP_CATCHUP_PER_MSG_LEN, MAX_GROUP_CATCHUP_MSGS};
    let header = GROUP_CATCHUP_HEADER_LEN + group_id_len;
    let mut batches = Vec::new();
    let mut start = 0;
    let mut len = header;
    for (i, body) in body_lens.iter().enumerate() {
        let add = GROUP_CATCHUP_PER_MSG_LEN + body;
        let full = i - start == MAX_GROUP_CATCHUP_MSGS;
        if i > start && (full || len + add > GROUP_CATCHUP_BATCH_BYTES) {
            batches.push(start..i);
            start = i;
            len = header;
        }
        len += add;
    }
    if start < body_lens.len() {
        batches.push(start..body_lens.len());
    }
    batches
}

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

    #[test]
    fn catchups_are_cut_at_the_batch_cap_and_a_long_message_goes_alone() {
        use min_lxmf::{GROUP_CATCHUP_HEADER_LEN, GROUP_CATCHUP_PER_MSG_LEN};
        let gid = 32;
        // Exactly at the cap: header + two messages.
        let room = GROUP_CATCHUP_BATCH_BYTES - GROUP_CATCHUP_HEADER_LEN - gid;
        let first = room / 2 - GROUP_CATCHUP_PER_MSG_LEN;
        let second = room - 2 * GROUP_CATCHUP_PER_MSG_LEN - first;
        assert_eq!(catchup_batches(gid, &[first, second]), vec![0..2]);
        assert_eq!(catchup_batches(gid, &[first, second + 1]), vec![0..1, 1..2]);
        let long = GROUP_CATCHUP_BATCH_BYTES * 2;
        assert_eq!(
            catchup_batches(gid, &[1, long, 1, 1]),
            vec![0..1, 1..2, 2..4]
        );
        assert!(catchup_batches(gid, &[]).is_empty());
    }

    #[test]
    fn a_catchup_holds_no_more_messages_than_the_field_allows() {
        use min_lxmf::MAX_GROUP_CATCHUP_MSGS;
        let lens = vec![0; MAX_GROUP_CATCHUP_MSGS + 1];
        assert_eq!(
            catchup_batches(1, &lens),
            vec![
                0..MAX_GROUP_CATCHUP_MSGS,
                MAX_GROUP_CATCHUP_MSGS..MAX_GROUP_CATCHUP_MSGS + 1
            ]
        );
    }
}
