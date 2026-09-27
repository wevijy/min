// SPDX-License-Identifier: Apache-2.0
//! Snapshot of a hosted channel's state for the node's store (TASK-164,
//! slice A): the last seq of each publisher and, for a private channel, its
//! membership. The key, card and posts are stored beside it.
//!
//! ```text
//! "MCH1"      magic, 4
//! n           u16, publishers
//! n ×         lxmf.delivery address, ADDRESS_LEN; last seq, u64
//! private     u8: 1 — the membership follows to the end, 0 — nothing does
//! ```

use std::collections::HashMap;

use min_identity::ADDRESS_LEN;
use zeroize::Zeroizing;

use crate::channel_member::Membership;

const MAGIC: &[u8; 4] = b"MCH1";

/// Last seq per publisher.
pub type LastSeq = HashMap<[u8; ADDRESS_LEN], u64>;

/// Encode the state of a hosted channel.
pub fn encode(last_seq: &LastSeq, membership: Option<&Membership>) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(MAGIC.to_vec());
    let mut seqs: Vec<_> = last_seq.iter().collect();
    seqs.sort_by_key(|(publisher, _)| **publisher);
    out.extend_from_slice(&(seqs.len() as u16).to_be_bytes());
    for (publisher, seq) in seqs {
        out.extend_from_slice(publisher);
        out.extend_from_slice(&seq.to_be_bytes());
    }
    match membership {
        Some(membership) => {
            out.push(1);
            out.extend_from_slice(&membership.encode());
        }
        None => out.push(0),
    }
    out
}

/// A state from [`encode`]; `None` for anything else.
pub fn decode(bytes: &[u8]) -> Option<(LastSeq, Option<Membership>)> {
    let rest = bytes.strip_prefix(MAGIC)?;
    let (count, mut rest) = rest.split_first_chunk::<2>()?;
    let count = usize::from(u16::from_be_bytes(*count));
    let mut last_seq = HashMap::with_capacity(count);
    for _ in 0..count {
        let (publisher, tail) = rest.split_first_chunk::<ADDRESS_LEN>()?;
        let (seq, tail) = tail.split_first_chunk::<8>()?;
        last_seq.insert(*publisher, u64::from_be_bytes(*seq));
        rest = tail;
    }
    if last_seq.len() != count {
        return None;
    }
    let membership = match rest.split_first()? {
        (0, []) => None,
        (1, membership) => Some(Membership::decode(membership)?),
        _ => return None,
    };
    Some((last_seq, membership))
}

#[cfg(test)]
mod tests;
