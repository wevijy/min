// SPDX-License-Identifier: Apache-2.0
//! `min:group_nack` (TASK-220): a member names the group messages it
//! received and can never open in MLS — an epoch it has left, a generation
//! past the window, or a message its buffer gave up on — back to the member
//! that carried them. The sender, which already has the delivery proof,
//! learns of the loss only from this field and resends what it still keeps
//! as a `min:group_catchup` over the PQ pair.
//!
//! Value — one `bin`:
//! ```text
//! GROUP_NACK_VER (1) | len(group_id) (1) | group_id | count (1)
//! | count × group_msg_hash (16)
//! ```
//! `count` is `1..=MAX_GROUP_NACK_HASHES`; nothing may trail the last hash.
//! A message is named by [`group_msg_hash`] of its MLS ciphertext, which
//! both ends hold; the NACK carries no epoch and no body.

#[allow(unused_imports)]
use crate::*;

/// Version byte of the value.
pub const GROUP_NACK_VER: u8 = 1;

/// Length of the name of one group message.
pub const GROUP_MSG_HASH_LEN: usize = min_identity::TRUNCATED_HASH_LEN;

/// Most messages one NACK names. A receiver's buffer holds 16 per group
/// (`BUFFER_PER_GROUP_MAX` in min-node), so a buffer given up at once fits
/// one NACK; the value stays under 400 B with the longest group id.
pub const MAX_GROUP_NACK_HASHES: usize = 16;

/// Header bytes besides `group_id`: version, `group_id` length, count.
pub const GROUP_NACK_HEADER_LEN: usize = 3;

/// Cap of the whole value.
pub const MAX_GROUP_NACK_BYTES: u64 = (GROUP_NACK_HEADER_LEN
    + MAX_GROUP_ID_BYTES as usize
    + MAX_GROUP_NACK_HASHES * GROUP_MSG_HASH_LEN) as u64;

/// The name of a group message: the truncated hash of its MLS ciphertext.
pub fn group_msg_hash(ciphertext: &[u8]) -> [u8; GROUP_MSG_HASH_LEN] {
    min_identity::truncated_hash(ciphertext)
}

/// A decoded `min:group_nack`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupNack {
    /// The MLS group id the named messages belong to; non-empty, at most
    /// [`MAX_GROUP_ID_BYTES`].
    pub group_id: Vec<u8>,
    /// Names of the messages, see [`group_msg_hash`];
    /// `1..=MAX_GROUP_NACK_HASHES` of them.
    pub hashes: Vec<[u8; GROUP_MSG_HASH_LEN]>,
}

/// Why a NACK cannot be built: a sender bug, or a batch the caller must
/// split.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GroupNackError {
    /// The group id is empty or longer than [`MAX_GROUP_ID_BYTES`]; carries
    /// its length.
    #[error("group id of {0} B is empty or over the cap")]
    GroupId(usize),
    /// The number of hashes is outside `1..=MAX_GROUP_NACK_HASHES`; carries
    /// the number.
    #[error("{0} messages in one NACK; 1..={max} allowed", max = MAX_GROUP_NACK_HASHES)]
    Count(usize),
}

impl GroupNack {
    /// The value of the field, or the named reason it cannot be written.
    pub fn encode(&self) -> Result<Vec<u8>, GroupNackError> {
        let gid_len = self.group_id.len();
        if gid_len == 0 || gid_len as u64 > MAX_GROUP_ID_BYTES {
            return Err(GroupNackError::GroupId(gid_len));
        }
        let count = self.hashes.len();
        if count == 0 || count > MAX_GROUP_NACK_HASHES {
            return Err(GroupNackError::Count(count));
        }
        let mut out =
            Vec::with_capacity(GROUP_NACK_HEADER_LEN + gid_len + count * GROUP_MSG_HASH_LEN);
        out.push(GROUP_NACK_VER);
        // Casts: both lengths were bounded above (64 and 16).
        out.push(gid_len as u8);
        out.extend_from_slice(&self.group_id);
        out.push(count as u8);
        for hash in &self.hashes {
            out.extend_from_slice(hash);
        }
        Ok(out)
    }

    /// Decode a value; any structural fault ⇒ `None`.
    pub fn parse(value: &[u8]) -> Option<Self> {
        if value.len() as u64 > MAX_GROUP_NACK_BYTES {
            return None;
        }
        let (&ver, rest) = value.split_first()?;
        if ver != GROUP_NACK_VER {
            return None;
        }
        let (&gid_len, rest) = rest.split_first()?;
        let gid_len = usize::from(gid_len);
        if gid_len == 0 || gid_len as u64 > MAX_GROUP_ID_BYTES || rest.len() < gid_len {
            return None;
        }
        let (group_id, rest) = rest.split_at(gid_len);
        let (&count, rest) = rest.split_first()?;
        let count = usize::from(count);
        if count == 0 || count > MAX_GROUP_NACK_HASHES || rest.len() != count * GROUP_MSG_HASH_LEN {
            return None;
        }
        let hashes = rest
            .chunks_exact(GROUP_MSG_HASH_LEN)
            .map(|c| c.try_into().expect("chunks_exact"))
            .collect();
        Some(Self {
            group_id: group_id.to_vec(),
            hashes,
        })
    }
}

/// `min:group_nack` to the member that carried the messages:
/// `fields[0xFD]={"min:group_nack": <value>}`, title and content empty.
pub fn build_group_nack(
    source: &min_identity::PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    nack: &GroupNack,
) -> Result<Vec<u8>, GroupNackError> {
    let value = nack.encode()?;
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        group_nack: Some(&value),
        ..Default::default()
    });
    Ok(assemble_signed_wire(source, destination_hash, &payload))
}

/// msgpack `bin` slice of the field → [`GroupNack`].
pub(crate) fn parse_group_nack_slice(bytes: &[u8]) -> Option<GroupNack> {
    GroupNack::parse(&parse_capped_bin(bytes, MAX_GROUP_NACK_BYTES, true)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use min_identity::PrivateIdentity;

    fn nack(count: usize) -> GroupNack {
        GroupNack {
            group_id: vec![0xE1; 32],
            hashes: (0..count).map(|i| [i as u8; GROUP_MSG_HASH_LEN]).collect(),
        }
    }

    #[test]
    fn a_nack_goes_through_a_signed_message_and_back() {
        let alice = PrivateIdentity::generate();
        let sent = nack(3);
        let wire = build_group_nack(&alice, [0x42; DESTINATION_LEN], 1.0, &sent).unwrap();
        let parsed = parse(&wire).unwrap();
        verify(&parsed, &alice.public(), &wire).unwrap();
        assert_eq!(parsed.group_nack, Some(sent));
        assert!(parsed.content.is_empty() && parsed.title.is_empty());
        assert!(parsed.group_ack.is_none() && parsed.group_catchup.is_none());
    }

    #[test]
    fn the_layout_is_the_one_the_doc_names() {
        let value = nack(1).encode().unwrap();
        let mut want = vec![GROUP_NACK_VER, 32];
        want.extend_from_slice(&[0xE1; 32]);
        want.push(1);
        want.extend_from_slice(&[0; GROUP_MSG_HASH_LEN]);
        assert_eq!(value, want);
    }

    #[test]
    fn counts_and_group_ids_out_of_range_are_refused() {
        assert_eq!(nack(0).encode(), Err(GroupNackError::Count(0)));
        assert_eq!(
            nack(MAX_GROUP_NACK_HASHES + 1).encode(),
            Err(GroupNackError::Count(MAX_GROUP_NACK_HASHES + 1))
        );
        let full = nack(MAX_GROUP_NACK_HASHES);
        let mut longest = full.clone();
        longest.group_id = vec![0xE1; MAX_GROUP_ID_BYTES as usize];
        assert_eq!(
            longest.encode().unwrap().len() as u64,
            MAX_GROUP_NACK_BYTES,
            "the cap is the longest value"
        );
        let mut no_gid = nack(1);
        no_gid.group_id.clear();
        assert_eq!(no_gid.encode(), Err(GroupNackError::GroupId(0)));
    }

    #[test]
    fn a_cut_or_trailing_value_is_not_read() {
        let value = nack(2).encode().unwrap();
        assert!(GroupNack::parse(&value[..value.len() - 1]).is_none(), "cut");
        let mut trailing = value.clone();
        trailing.push(0);
        assert!(GroupNack::parse(&trailing).is_none(), "trailing");
        let mut other_ver = value;
        other_ver[0] = GROUP_NACK_VER + 1;
        assert!(GroupNack::parse(&other_ver).is_none(), "version");
    }

    #[test]
    fn the_name_of_a_message_is_its_truncated_hash() {
        assert_eq!(group_msg_hash(b"ct"), min_identity::truncated_hash(b"ct"));
        assert_ne!(group_msg_hash(b"ct"), group_msg_hash(b"cu"));
    }
}
