// SPDX-License-Identifier: Apache-2.0
//! `min:group_catchup` (TASK-170, `plans/pq-pair-envelope.md` §5): group
//! messages a member sends one peer outside MLS, over their PQ pair — the
//! release of a queued message and its resend. Live traffic stays in MLS.
//!
//! Value — one `bin`:
//! ```text
//! GROUP_CATCHUP_VER (1) | len(group_id) (1) | group_id | count (1)
//! | count × ( msg_ts_ms (8, BE) | len(body) (4, BE) | body )
//! ```
//! `count` is `1..=MAX_GROUP_CATCHUP_MSGS`; nothing may trail the last body.

#[allow(unused_imports)]
use crate::*;

/// Version byte of the value.
pub const GROUP_CATCHUP_VER: u8 = 1;

/// Most messages in one catch-up: the per-peer queue holds no more
/// (`NEEDS_BUNDLE_PER_PEER_MSGS` in min-node, §7.1).
pub const MAX_GROUP_CATCHUP_MSGS: usize = 64;

/// Cap of the whole value, the same as a live message's ciphertext: a
/// catch-up is never longer than 4 KiB or its longest message (§5), so no
/// new size class appears on the wire.
pub const MAX_GROUP_CATCHUP_BYTES: u64 = MAX_GROUP_MSG_BYTES;

/// Header bytes besides `group_id`: version, `group_id` length, count.
pub const GROUP_CATCHUP_HEADER_LEN: usize = 3;

/// Bytes each message adds besides its body: stamp and body length.
pub const GROUP_CATCHUP_PER_MSG_LEN: usize = 12;

/// One message of a catch-up: its sender's stamp and the body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatchupMessage {
    /// The stamp the sender set when the message was first sent, in Unix
    /// milliseconds; every copy of the message carries the same one.
    pub msg_ts_ms: i64,
    /// The message body, opaque to this codec.
    pub body: Vec<u8>,
}

/// A decoded `min:group_catchup`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupCatchup {
    /// The MLS group id the messages belong to; non-empty, at most
    /// [`MAX_GROUP_ID_BYTES`].
    pub group_id: Vec<u8>,
    /// The carried messages, `1..=MAX_GROUP_CATCHUP_MSGS` of them.
    pub messages: Vec<CatchupMessage>,
}

/// Why a catch-up cannot be built. Every one is a sender bug or a batch the
/// caller must split, so the builder names it instead of dropping the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GroupCatchupError {
    /// The group id is empty or longer than [`MAX_GROUP_ID_BYTES`]; carries
    /// its length.
    #[error("group id of {0} B is empty or over the cap")]
    GroupId(usize),
    /// The message count is outside `1..=MAX_GROUP_CATCHUP_MSGS`; carries
    /// the count.
    #[error("{0} messages in one catch-up; 1..={max} allowed", max = MAX_GROUP_CATCHUP_MSGS)]
    Count(usize),
    /// The encoded value is longer than [`MAX_GROUP_CATCHUP_BYTES`].
    #[error("catch-up is {len} B, over the {cap} B cap of `min:group_catchup`")]
    TooLarge {
        /// Encoded length of the catch-up, in bytes.
        len: usize,
        /// The cap it exceeded, in bytes.
        cap: u64,
    },
}

impl GroupCatchup {
    /// Encoded length.
    pub fn encoded_len(&self) -> usize {
        GROUP_CATCHUP_HEADER_LEN
            + self.group_id.len()
            + self
                .messages
                .iter()
                .map(|m| GROUP_CATCHUP_PER_MSG_LEN + m.body.len())
                .sum::<usize>()
    }

    /// The value of the field, or the named reason it cannot be written.
    pub fn encode(&self) -> Result<Vec<u8>, GroupCatchupError> {
        let gid_len = self.group_id.len();
        if gid_len == 0 || gid_len as u64 > MAX_GROUP_ID_BYTES {
            return Err(GroupCatchupError::GroupId(gid_len));
        }
        let count = self.messages.len();
        if count == 0 || count > MAX_GROUP_CATCHUP_MSGS {
            return Err(GroupCatchupError::Count(count));
        }
        let len = self.encoded_len();
        if len as u64 > MAX_GROUP_CATCHUP_BYTES {
            return Err(GroupCatchupError::TooLarge {
                len,
                cap: MAX_GROUP_CATCHUP_BYTES,
            });
        }
        let mut out = Vec::with_capacity(len);
        out.push(GROUP_CATCHUP_VER);
        // Casts: both lengths were bounded above (64 and 64).
        out.push(gid_len as u8);
        out.extend_from_slice(&self.group_id);
        out.push(count as u8);
        for m in &self.messages {
            out.extend_from_slice(&m.msg_ts_ms.to_be_bytes());
            // Cast: the whole value is at most 64 KiB.
            out.extend_from_slice(&(m.body.len() as u32).to_be_bytes());
            out.extend_from_slice(&m.body);
        }
        Ok(out)
    }

    /// Decode a value; any structural fault ⇒ `None`.
    pub fn parse(value: &[u8]) -> Option<Self> {
        if value.len() as u64 > MAX_GROUP_CATCHUP_BYTES {
            return None;
        }
        let (&ver, rest) = value.split_first()?;
        if ver != GROUP_CATCHUP_VER {
            return None;
        }
        let (&gid_len, rest) = rest.split_first()?;
        let gid_len = usize::from(gid_len);
        if gid_len == 0 || gid_len as u64 > MAX_GROUP_ID_BYTES || rest.len() < gid_len {
            return None;
        }
        let (group_id, rest) = rest.split_at(gid_len);
        let (&count, mut rest) = rest.split_first()?;
        let count = usize::from(count);
        if count == 0 || count > MAX_GROUP_CATCHUP_MSGS {
            return None;
        }
        let mut messages = Vec::with_capacity(count);
        for _ in 0..count {
            let (ts, tail) = rest.split_first_chunk::<8>()?;
            let (body_len, tail) = tail.split_first_chunk::<4>()?;
            let body_len = usize::try_from(u32::from_be_bytes(*body_len)).ok()?;
            if tail.len() < body_len {
                return None;
            }
            let (body, tail) = tail.split_at(body_len);
            messages.push(CatchupMessage {
                msg_ts_ms: i64::from_be_bytes(*ts),
                body: body.to_vec(),
            });
            rest = tail;
        }
        if !rest.is_empty() {
            return None;
        }
        Some(Self {
            group_id: group_id.to_vec(),
            messages,
        })
    }
}

/// `min:group_catchup` to one peer: `fields[0xFD]={"min:group_catchup":
/// <value>}`, title and content empty. The destination is signed, so the
/// receiver can refuse a copy handed on to someone else (§5, step 1).
pub fn build_group_catchup(
    source: &min_identity::PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    catchup: &GroupCatchup,
) -> Result<Vec<u8>, GroupCatchupError> {
    let value = catchup.encode()?;
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        group_catchup: Some(&value),
        ..Default::default()
    });
    Ok(assemble_signed_wire(source, destination_hash, &payload))
}

/// msgpack `bin` slice of the field → [`GroupCatchup`].
pub(crate) fn parse_group_catchup_slice(bytes: &[u8]) -> Option<GroupCatchup> {
    GroupCatchup::parse(&parse_capped_bin(bytes, MAX_GROUP_CATCHUP_BYTES, true)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::PrivateIdentity;

    fn catchup(bodies: &[&[u8]]) -> GroupCatchup {
        GroupCatchup {
            group_id: vec![0xE1; 32],
            messages: bodies
                .iter()
                .enumerate()
                .map(|(i, b)| CatchupMessage {
                    msg_ts_ms: 1_700_000_000_000 + i as i64,
                    body: b.to_vec(),
                })
                .collect(),
        }
    }

    #[test]
    fn a_catchup_goes_through_a_signed_message_and_back() {
        let alice = PrivateIdentity::generate();
        let sent = catchup(&[b"one", b"", b"three"]);
        let wire = build_group_catchup(&alice, [0x42; DESTINATION_LEN], 1.0, &sent).unwrap();
        let parsed = parse(&wire).unwrap();
        verify(&parsed, &alice.public(), &wire).unwrap();
        assert_eq!(parsed.group_catchup, Some(sent));
        assert_eq!(parsed.destination_hash, [0x42; DESTINATION_LEN]);
    }

    #[test]
    fn the_layout_is_the_one_the_spec_names() {
        let value = catchup(&[b"hi"]).encode().unwrap();
        let mut want = vec![GROUP_CATCHUP_VER, 32];
        want.extend_from_slice(&[0xE1; 32]);
        want.push(1);
        want.extend_from_slice(&1_700_000_000_000i64.to_be_bytes());
        want.extend_from_slice(&2u32.to_be_bytes());
        want.extend_from_slice(b"hi");
        assert_eq!(value, want);
        assert_eq!(value.len(), catchup(&[b"hi"]).encoded_len());
    }

    #[test]
    fn a_catchup_over_the_cap_is_refused_by_name() {
        let body = vec![0; MAX_GROUP_CATCHUP_BYTES as usize];
        let err = catchup(&[&body]).encode().unwrap_err();
        assert!(matches!(err, GroupCatchupError::TooLarge { .. }), "{err}");
        let at_cap = MAX_GROUP_CATCHUP_BYTES as usize
            - GROUP_CATCHUP_HEADER_LEN
            - 32
            - GROUP_CATCHUP_PER_MSG_LEN;
        assert!(catchup(&[&vec![0; at_cap]]).encode().is_ok());
        assert!(catchup(&[&vec![0; at_cap + 1]]).encode().is_err());
    }

    #[test]
    fn counts_and_group_ids_out_of_range_are_refused() {
        assert_eq!(catchup(&[]).encode(), Err(GroupCatchupError::Count(0)));
        let many = vec![&b"x"[..]; MAX_GROUP_CATCHUP_MSGS + 1];
        assert_eq!(catchup(&many).encode(), Err(GroupCatchupError::Count(65)));
        assert!(catchup(&vec![&b"x"[..]; MAX_GROUP_CATCHUP_MSGS])
            .encode()
            .is_ok());
        let mut no_gid = catchup(&[b"x"]);
        no_gid.group_id.clear();
        assert_eq!(no_gid.encode(), Err(GroupCatchupError::GroupId(0)));
    }

    #[test]
    fn a_malformed_value_is_not_read() {
        let good = catchup(&[b"one", b"two"]).encode().unwrap();
        assert!(GroupCatchup::parse(&good).is_some());
        let mut bad_ver = good.clone();
        bad_ver[0] = 2;
        let mut zero_count = good.clone();
        zero_count[34] = 0;
        let mut more_count = good.clone();
        more_count[34] = 3;
        let mut trailing = good.clone();
        trailing.push(0);
        let short = &good[..good.len() - 1];
        for (name, v) in [
            ("version", &bad_ver[..]),
            ("zero count", &zero_count[..]),
            ("count past the end", &more_count[..]),
            ("trailing byte", &trailing[..]),
            ("short body", short),
            ("empty", &[][..]),
        ] {
            assert_eq!(GroupCatchup::parse(v), None, "{name}");
        }
    }
}
