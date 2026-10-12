// SPDX-License-Identifier: Apache-2.0
//! The sealed blob of one group entry in `mls_groups`: the writer and the
//! reader of its one format. Blobs that development builds wrote in older
//! formats are rejected, not migrated (TASK-174: no users before the release).

use super::*;

/// The entry blob format: `MAGIC(10) | n_map(u32 BE) | map_entries |
/// n_blocked(u32) | blocked_entries([u8; ADDRESS_LEN] + blocked(u8) + ts_bits(u64 LE))* |
/// owner_present(u8) | [owner_dest_hash([u8; ADDRESS_LEN]) if owner_present==1] |
/// openness(u8) | voucher_present(u8) | [voucher_len(u32) | voucher if voucher_present==1] |
/// session_len(u32) | session_blob`.
///
/// A map entry is `dest_hash([u8; ADDRESS_LEN]) | cred_len(u32) | credential`; a
/// blocked entry is the per-target LWW register, `ENTRY_TABLE_REC_LEN` bytes.
/// `openness`: 0=Closed, 1=Open. The tombstone blob (`b""`) never reaches the
/// decoder: the restore skips it first.
pub(super) const ENTRY_BLOB_MAGIC_V9: &[u8] = b"min-ge-v9\0";

pub(super) fn encode_entry_blob(
    session_blob: &[u8],
    map: &HashMap<[u8; ADDRESS_LEN], Vec<u8>>,
    blocked: &BlockTable,
    owner_dest_hash: Option<[u8; ADDRESS_LEN]>,
    openness: Openness,
    sole_voucher: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        ENTRY_BLOB_MAGIC_V9.len()
            + 4
            + map.len() * 64
            + 4
            + blocked.len() * ENTRY_TABLE_REC_LEN
            + 1
            + ADDRESS_LEN
            + 1
            + 1
            + 4
            + sole_voucher.map_or(0, <[u8]>::len)
            + 4
            + session_blob.len(),
    );
    out.extend_from_slice(ENTRY_BLOB_MAGIC_V9);
    let n = u32::try_from(map.len()).expect("map.len fits u32 (group bounded)");
    out.extend_from_slice(&n.to_be_bytes());
    // Deterministic order (test stability + reproducible blob): sort
    // by dest_hash. The Map is a HashMap by itself — the iter order varies.
    let mut items: Vec<(&[u8; ADDRESS_LEN], &Vec<u8>)> = map.iter().collect();
    items.sort_by(|a, b| a.0.cmp(b.0));
    for (dh, cred) in items {
        out.extend_from_slice(dh.as_slice());
        let cl = u32::try_from(cred.len()).expect("credential bytes fit u32");
        out.extend_from_slice(&cl.to_be_bytes());
        out.extend_from_slice(cred);
    }
    // F10 S1 / S6c: the blocked LWW register (BTreeMap ⇒ a deterministic
    // iterator). Each record `ENTRY_TABLE_REC_LEN`: dest_hash + blocked(u8 0/1) +
    // ts_bits(u64 LE).
    let nb = u32::try_from(blocked.len()).expect("blocked.len fits u32");
    out.extend_from_slice(&nb.to_be_bytes());
    for (dh, (blk, ts)) in blocked {
        out.extend_from_slice(dh.as_slice());
        out.push(u8::from(*blk));
        out.extend_from_slice(&ts.to_bits().to_le_bytes());
    }
    // SEC-1 P1: owner_dest_hash (V3+).
    match owner_dest_hash {
        Some(owner) => {
            out.push(1u8);
            out.extend_from_slice(&owner);
        }
        None => {
            out.push(0u8);
        }
    }
    // GROUP-ROLES S1 (V4): openness. V8: no role table after it.
    out.push(openness.to_u8());
    // V9: the sole voucher.
    match sole_voucher {
        Some(voucher) => {
            out.push(1u8);
            let vl = u32::try_from(voucher.len()).expect("credential bytes fit u32");
            out.extend_from_slice(&vl.to_be_bytes());
            out.extend_from_slice(voucher);
        }
        None => out.push(0u8),
    }
    let sl = u32::try_from(session_blob.len()).expect("session blob fits u32");
    out.extend_from_slice(&sl.to_be_bytes());
    out.extend_from_slice(session_blob);
    out
}

/// F8 S1 (F10 S1 extended, SEC-1 P1): the result type of [`decode_entry_blob`] —
/// (session-blob, dest_hash→credential, blocked, owner_dest_hash). An alias,
/// moved out of the signature to satisfy `clippy::type_complexity`.
type DecodedEntryBlob = (
    Vec<u8>,
    HashMap<[u8; ADDRESS_LEN], Vec<u8>>,
    BlockTable,
    Option<[u8; ADDRESS_LEN]>,
    Openness,
    Option<Vec<u8>>,
);

/// The mirror of [`encode_entry_blob`]. Used by the production restart restore
/// (see [`GroupRegistry::restore_from_store`]) — at startup the sealed
/// blob from `mls_groups` is read and decoded into `(session_blob, dest_hash_map, blocked)`,
/// `Session::from_snapshot` restores the MLS state, and it is bound into the
/// active [`GroupEntry`].
pub(super) fn decode_entry_blob(blob: &[u8]) -> Result<DecodedEntryBlob, GroupRegistryError> {
    let read_u32 = |buf: &[u8], pos: usize| -> Result<u32, GroupRegistryError> {
        if buf.len() < pos + 4 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob: truncated u32".into(),
            ));
        }
        Ok(u32::from_be_bytes([
            buf[pos],
            buf[pos + 1],
            buf[pos + 2],
            buf[pos + 3],
        ]))
    };

    if !blob.starts_with(ENTRY_BLOB_MAGIC_V9) {
        return Err(GroupRegistryError::Registry(
            "decode_entry_blob: not a v9 entry blob".into(),
        ));
    }
    let mut p = ENTRY_BLOB_MAGIC_V9.len();
    let n = read_u32(blob, p)? as usize;
    p += 4;
    let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
    for _ in 0..n {
        if blob.len() < p + ADDRESS_LEN {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v9: truncated dest_hash".into(),
            ));
        }
        let mut dh = [0u8; ADDRESS_LEN];
        dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
        p += ADDRESS_LEN;
        let cl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + cl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v9: truncated credential".into(),
            ));
        }
        let cred = blob[p..p + cl].to_vec();
        p += cl;
        map.insert(dh, cred);
    }
    let nb = read_u32(blob, p)? as usize;
    p += 4;
    let mut blocked = BlockTable::new();
    for _ in 0..nb {
        if blob.len() < p + ADDRESS_LEN + 1 + 8 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v9: truncated blocked entry".into(),
            ));
        }
        let mut dh = [0u8; ADDRESS_LEN];
        dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
        p += ADDRESS_LEN;
        let blk = blob[p] != 0;
        p += 1;
        let mut ts_bytes = [0u8; 8];
        ts_bytes.copy_from_slice(&blob[p..p + 8]);
        p += 8;
        let ts = f64::from_bits(u64::from_le_bytes(ts_bytes));
        // NaN/Inf not from a valid encode; defensively → 0.0 (oldest).
        let ts = if ts.is_finite() { ts } else { 0.0 };
        blocked.insert(dh, (blk, ts));
    }
    if blob.len() < p + 1 {
        return Err(GroupRegistryError::Registry(
            "decode_entry_blob v9: truncated owner_present".into(),
        ));
    }
    let owner_present = blob[p];
    p += 1;
    let owner = match owner_present {
        0 => None,
        1 => {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v9: truncated owner_dest_hash".into(),
                ));
            }
            let mut o = [0u8; ADDRESS_LEN];
            o.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            Some(o)
        }
        other => {
            return Err(GroupRegistryError::Registry(format!(
                "decode_entry_blob v9: bad owner_present flag {other}"
            )));
        }
    };
    if blob.len() < p + 1 {
        return Err(GroupRegistryError::Registry(
            "decode_entry_blob v9: truncated openness".into(),
        ));
    }
    let openness = Openness::from_u8(blob[p]).ok_or_else(|| {
        GroupRegistryError::Registry(format!(
            "decode_entry_blob v9: bad openness flag {}",
            blob[p]
        ))
    })?;
    p += 1;
    let mut sole_voucher = None;
    let present = *blob.get(p).ok_or_else(|| {
        GroupRegistryError::Registry("decode_entry_blob v9: truncated voucher_present".into())
    })?;
    p += 1;
    match present {
        0 => {}
        1 => {
            let vl = read_u32(blob, p)? as usize;
            p += 4;
            let voucher = blob.get(p..p.saturating_add(vl)).ok_or_else(|| {
                GroupRegistryError::Registry("decode_entry_blob v9: truncated voucher".into())
            })?;
            sole_voucher = Some(voucher.to_vec());
            p += vl;
        }
        other => {
            return Err(GroupRegistryError::Registry(format!(
                "decode_entry_blob v9: bad voucher_present flag {other}"
            )));
        }
    }
    let sl = read_u32(blob, p)? as usize;
    p += 4;
    if blob.len() < p + sl {
        return Err(GroupRegistryError::Registry(
            "decode_entry_blob v9: truncated session blob".into(),
        ));
    }
    let session_blob = blob[p..p + sl].to_vec();
    Ok((session_blob, map, blocked, owner, openness, sole_voucher))
}
