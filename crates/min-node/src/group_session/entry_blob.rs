// SPDX-License-Identifier: Apache-2.0
//! The sealed blob of one group entry in `mls_groups`: the writer of the current
//! version and the reader of every version a development build ever wrote.

use super::*;

/// F8 S1: magic+v1 prefix for the sealed entry blob (session snapshot +
/// dest_hash_map). V1 layout: `MAGIC(10) | n_map(u32 BE) | map_entries |
/// session_len(u32 BE) | session_blob`. Kept for backward-compat
/// reading of dev states from the F8 era; new encodes write V2 ([`ENTRY_BLOB_MAGIC_V2`]).
pub(super) const ENTRY_BLOB_MAGIC_V1: &[u8] = b"min-ge-v1\0";

/// GROUP-FS F10 S1: the V2 format, adding the `blocked` list.
/// V2 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN]*) | session_len(u32) | session_blob`. Tombstone
/// blob (`b""`) is valid in both versions (the decoder returns an empty session).
pub(super) const ENTRY_BLOB_MAGIC_V2: &[u8] = b"min-ge-v2\0";

/// SEC-1 P1: the V3 format, adding `owner_dest_hash` (the LXMF dest_hash of the
/// group's creator) for the production-grade check of `min:mls_kicked`
/// ("the sender must be the owner").
///
/// V3 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN]*) | owner_present(u8) | [owner_dest_hash([u8; ADDRESS_LEN])
/// if owner_present==1] | session_len(u32) | session_blob`.
///
/// `owner_present` — a flag for `Option<[u8; ADDRESS_LEN]>` semantics: 0 = None (no
/// owner info, legacy/unknown), 1 = Some. The tombstone blob (`b""`)
/// is valid in all versions (the decoder returns an empty session).
pub(super) const ENTRY_BLOB_MAGIC_V3: &[u8] = b"min-ge-v3\0";

/// GROUP-ROLES S1: the V4 format, adding `openness` + `role_table`
/// (Owner/Admin/Member per-member).
///
/// V4 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN]*) | owner_present(u8) | [owner_dest_hash([u8; ADDRESS_LEN])
/// if owner_present==1] | openness(u8) | n_roles(u32) |
/// role_entries([u8; ADDRESS_LEN]+role(u8))* | session_len(u32) | session_blob`.
///
/// `openness`: 0=Closed, 1=Open. `role(u8)`: 0=Owner/1=Admin/2=Member
/// ([`Role::to_u8`]). An unknown role byte ⇒ the entry is skipped (fail-open
/// to Member on the next `role_change`; decode does not fail —
/// forward-compat for the reserved 3/4). The tombstone blob (`b""`) is valid in all versions.
pub(super) const ENTRY_BLOB_MAGIC_V4: &[u8] = b"min-ge-v4\0";

/// GROUP-ROLES S6a: the V5 format — the role entry is extended with the LWW token `ts` (f64
/// LXMF timestamp, 8 bytes `to_bits` LE) after the role byte.
///
/// V5 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN]*) | owner_present(u8) | [owner_dest_hash([u8; ADDRESS_LEN])
/// if owner_present==1] | openness(u8) | n_roles(u32) |
/// role_entries([u8; ADDRESS_LEN] + role(u8) + ts_bits(u64 LE))* | session_len(u32) |
/// session_blob`.
///
/// The only difference from V4 is +8 bytes of `ts` per role record (25 vs 17). V4 blobs
/// are read by the legacy branch of [`decode_entry_blob`] with `ts=0.0`. The tombstone (`b""`)
/// is valid in all versions.
const ENTRY_BLOB_MAGIC_V5: &[u8] = b"min-ge-v5\0";

/// GROUP-ROLES S6c: the V6 format — the blocked section is extended with a per-target LWW
/// `(blocked, ts)`. A record = `dest_hash[ADDRESS_LEN] +
/// blocked(u8 0/1) + ts_bits(u64 LE)` = `ENTRY_TABLE_REC_LEN` (vs only dest_hash in V1-V5).
///
/// V6 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN] + blocked(u8) + ts_bits(u64 LE))* | owner_present(u8)
/// | [owner_dest_hash([u8; ADDRESS_LEN]) if owner_present==1] | openness(u8) |
/// n_roles(u32) | role_entries([u8; ADDRESS_LEN] + role(u8) + ts_bits(u64 LE))* |
/// session_len(u32) | session_blob`.
///
/// The only difference from V5 is the blocked record 25 vs 16 bytes. V5 blobs are read by the
/// legacy branch of [`decode_entry_blob`] with migration `(true, 0.0)`. The tombstone
/// (`b""`) is valid in all versions.
const ENTRY_BLOB_MAGIC_V6: &[u8] = b"min-ge-v6\0";

/// Length of the role certificate a V7 blob may carry. The format left with
/// C4; the persisted layout still has to be read past it.
pub(super) const V7_ROLE_CERT_LEN: usize = 106;

/// M2: V7 appends the certificate state after the role table.
///
/// V7 layout: the V6 layout up to the role entries, then `own_present(u8) |
/// [own certificate (V7_ROLE_CERT_LEN) if own_present==1] | n_pending(u32) |
/// pending_entries([u8; ADDRESS_LEN])* | session_len(u32) | session_blob`.
/// Read by skipping the certificate state: roles are read off the group
/// state now, so nothing is left to put it in.
pub(super) const ENTRY_BLOB_MAGIC_V7: &[u8] = b"min-ge-v7\0";

/// V8 drops the role table and the certificate state — roles are
/// a function of the group state the session blob carries.
///
/// V8 layout: `MAGIC(10) | n_map(u32) | map_entries | n_blocked(u32) |
/// blocked_entries([u8; ADDRESS_LEN] + blocked(u8) + ts_bits(u64 LE))* |
/// owner_present(u8) | [owner_dest_hash([u8; ADDRESS_LEN]) if owner_present==1]
/// | openness(u8) | session_len(u32) | session_blob`. V1-V7 blobs decode with
/// their roles and certificates discarded.
pub(super) const ENTRY_BLOB_MAGIC_V8: &[u8] = b"min-ge-v8\0";

/// V9 is V8 plus the sole voucher right after openness:
/// `voucher_present(u8) | [voucher_len(u32) | voucher] if voucher_present==1`.
pub(super) const ENTRY_BLOB_MAGIC_V9: &[u8] = b"min-ge-v9\0";

// The V6 through V9 layouts share one decoder branch that skips the magic
// by the V6 length.
const _: () = assert!(
    ENTRY_BLOB_MAGIC_V6.len() == ENTRY_BLOB_MAGIC_V7.len()
        && ENTRY_BLOB_MAGIC_V6.len() == ENTRY_BLOB_MAGIC_V8.len()
        && ENTRY_BLOB_MAGIC_V6.len() == ENTRY_BLOB_MAGIC_V9.len()
);

/// Steps over `count` legacy role entries of `rec_len` bytes each.
fn skip_role_entries(
    blob: &[u8],
    p: usize,
    count: usize,
    rec_len: usize,
    version: &str,
) -> Result<usize, GroupRegistryError> {
    count
        .checked_mul(rec_len)
        .and_then(|len| p.checked_add(len))
        .filter(|end| *end <= blob.len())
        .ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "decode_entry_blob {version}: truncated role entry"
            ))
        })
}

/// Steps over the V7 certificate state.
fn skip_cert_state(blob: &[u8], mut p: usize) -> Result<usize, GroupRegistryError> {
    let truncated = |what: &str| {
        GroupRegistryError::Registry(format!("decode_entry_blob v7: truncated {what}"))
    };
    let own_present = *blob.get(p).ok_or_else(|| truncated("own_present"))?;
    p += 1;
    match own_present {
        0 => {}
        1 => p += V7_ROLE_CERT_LEN,
        other => {
            return Err(GroupRegistryError::Registry(format!(
                "decode_entry_blob v7: bad own_present flag {other}"
            )));
        }
    }
    let count_bytes = blob.get(p..p + 4).ok_or_else(|| truncated("n_pending"))?;
    let count = u32::from_be_bytes(count_bytes.try_into().expect("four bytes")) as usize;
    p += 4;
    count
        .checked_mul(ADDRESS_LEN)
        .and_then(|len| p.checked_add(len))
        .filter(|end| *end <= blob.len())
        .ok_or_else(|| truncated("pending entry"))
}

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

    // V6 (current, GROUP-ROLES S6c): V5 + the blocked LWW register (25-byte record:
    // dest_hash + blocked(u8 0/1) + ts_bits(u64 LE)).
    // M2: V7 is V6 plus the certificate state before the session blob.
    // V8 is V6 without the role table.
    let v7 = blob.starts_with(ENTRY_BLOB_MAGIC_V7);
    // V9 is V8 plus the sole voucher.
    let v9 = blob.starts_with(ENTRY_BLOB_MAGIC_V9);
    let v8 = v9 || blob.starts_with(ENTRY_BLOB_MAGIC_V8);
    if v7 || v8 || blob.starts_with(ENTRY_BLOB_MAGIC_V6) {
        let mut p = ENTRY_BLOB_MAGIC_V6.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v6-v8: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v6-v8: truncated credential".into(),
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
                    "decode_entry_blob v6-v8: truncated blocked entry".into(),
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
                "decode_entry_blob v6-v8: truncated owner_present".into(),
            ));
        }
        let owner_present = blob[p];
        p += 1;
        let owner = match owner_present {
            0 => None,
            1 => {
                if blob.len() < p + ADDRESS_LEN {
                    return Err(GroupRegistryError::Registry(
                        "decode_entry_blob v6-v8: truncated owner_dest_hash".into(),
                    ));
                }
                let mut o = [0u8; ADDRESS_LEN];
                o.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
                p += ADDRESS_LEN;
                Some(o)
            }
            other => {
                return Err(GroupRegistryError::Registry(format!(
                    "decode_entry_blob v6-v8: bad owner_present flag {other}"
                )));
            }
        };
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v6-v8: truncated openness".into(),
            ));
        }
        let openness = Openness::from_u8(blob[p]).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "decode_entry_blob v6-v8: bad openness flag {}",
                blob[p]
            ))
        })?;
        p += 1;
        let mut sole_voucher = None;
        if v9 {
            let present = *blob.get(p).ok_or_else(|| {
                GroupRegistryError::Registry(
                    "decode_entry_blob v9: truncated voucher_present".into(),
                )
            })?;
            p += 1;
            match present {
                0 => {}
                1 => {
                    let vl = read_u32(blob, p)? as usize;
                    p += 4;
                    let voucher = blob.get(p..p.saturating_add(vl)).ok_or_else(|| {
                        GroupRegistryError::Registry(
                            "decode_entry_blob v9: truncated voucher".into(),
                        )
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
        }
        if !v8 {
            let nr = read_u32(blob, p)? as usize;
            p = skip_role_entries(blob, p + 4, nr, ENTRY_TABLE_REC_LEN, "v6/v7")?;
        }
        if v7 {
            p = skip_cert_state(blob, p)?;
        }
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v6-v8: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        return Ok((session_blob, map, blocked, owner, openness, sole_voucher));
    }

    // V5 (legacy, GROUP-ROLES S6a; S6c: blocked migrated as (true, 0.0)): V4 +
    // per-role LWW token ts (f64 bits LE).
    if blob.starts_with(ENTRY_BLOB_MAGIC_V5) {
        let mut p = ENTRY_BLOB_MAGIC_V5.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v5: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v5: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BTreeSet::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v5: truncated blocked dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            blocked.insert(dh);
        }
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v5: truncated owner_present".into(),
            ));
        }
        let owner_present = blob[p];
        p += 1;
        let owner = match owner_present {
            0 => None,
            1 => {
                if blob.len() < p + ADDRESS_LEN {
                    return Err(GroupRegistryError::Registry(
                        "decode_entry_blob v5: truncated owner_dest_hash".into(),
                    ));
                }
                let mut o = [0u8; ADDRESS_LEN];
                o.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
                p += ADDRESS_LEN;
                Some(o)
            }
            other => {
                return Err(GroupRegistryError::Registry(format!(
                    "decode_entry_blob v5: bad owner_present flag {other}"
                )));
            }
        };
        // openness (u8).
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v5: truncated openness".into(),
            ));
        }
        let openness = Openness::from_u8(blob[p]).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "decode_entry_blob v5: bad openness flag {}",
                blob[p]
            ))
        })?;
        p += 1;
        // role_table (S6a: each record `ENTRY_TABLE_REC_LEN` — dest_hash + role + ts_bits).
        let nr = read_u32(blob, p)? as usize;
        p += 4;
        p = skip_role_entries(blob, p, nr, ENTRY_TABLE_REC_LEN, "v5")?;
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v5: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        // S6c: legacy blocked (set) → BlockTable (true, 0.0).
        return Ok((
            session_blob,
            map,
            migrate_blocked_set(blocked),
            owner,
            openness,
            None,
        ));
    }

    // V4 (legacy, GROUP-ROLES S1; S6a: decoded with ts=0.0): V3 + openness + role_table.
    if blob.starts_with(ENTRY_BLOB_MAGIC_V4) {
        let mut p = ENTRY_BLOB_MAGIC_V4.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v4: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v4: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BTreeSet::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v4: truncated blocked dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            blocked.insert(dh);
        }
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v4: truncated owner_present".into(),
            ));
        }
        let owner_present = blob[p];
        p += 1;
        let owner = match owner_present {
            0 => None,
            1 => {
                if blob.len() < p + ADDRESS_LEN {
                    return Err(GroupRegistryError::Registry(
                        "decode_entry_blob v4: truncated owner_dest_hash".into(),
                    ));
                }
                let mut o = [0u8; ADDRESS_LEN];
                o.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
                p += ADDRESS_LEN;
                Some(o)
            }
            other => {
                return Err(GroupRegistryError::Registry(format!(
                    "decode_entry_blob v4: bad owner_present flag {other}"
                )));
            }
        };
        // openness (u8).
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v4: truncated openness".into(),
            ));
        }
        let openness = Openness::from_u8(blob[p]).ok_or_else(|| {
            GroupRegistryError::Registry(format!(
                "decode_entry_blob v4: bad openness flag {}",
                blob[p]
            ))
        })?;
        p += 1;
        // role_table.
        let nr = read_u32(blob, p)? as usize;
        p += 4;
        p = skip_role_entries(blob, p, nr, ADDRESS_LEN + 1, "v4")?;
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v4: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        // S6c: legacy blocked (set) → BlockTable (true, 0.0).
        return Ok((
            session_blob,
            map,
            migrate_blocked_set(blocked),
            owner,
            openness,
            None,
        ));
    }

    // V3 (legacy SEC-1 P1): magic + map + blocked + owner + session.
    if blob.starts_with(ENTRY_BLOB_MAGIC_V3) {
        let mut p = ENTRY_BLOB_MAGIC_V3.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        // SEC: capacity bounded by the actual blob length (entry ≥ `ENTRY_MAP_REC_MIN_LEN`) —
        // otherwise a malicious n=0xFFFFFFFF would allocate gigabytes before the loop
        // (the loop itself on a bogus n hits a truncation Err).
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v3: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v3: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BTreeSet::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v3: truncated blocked dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            blocked.insert(dh);
        }
        if blob.len() < p + 1 {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v3: truncated owner_present".into(),
            ));
        }
        let owner_present = blob[p];
        p += 1;
        let owner = match owner_present {
            0 => None,
            1 => {
                if blob.len() < p + ADDRESS_LEN {
                    return Err(GroupRegistryError::Registry(
                        "decode_entry_blob v3: truncated owner_dest_hash".into(),
                    ));
                }
                let mut o = [0u8; ADDRESS_LEN];
                o.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
                p += ADDRESS_LEN;
                Some(o)
            }
            other => {
                return Err(GroupRegistryError::Registry(format!(
                    "decode_entry_blob v3: bad owner_present flag {other}"
                )));
            }
        };
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v3: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        // S6c: legacy blocked (set) → BlockTable (true, 0.0).
        return Ok((
            session_blob,
            map,
            migrate_blocked_set(blocked),
            owner,
            Openness::Closed,
            None,
        ));
    }

    // V2 (legacy F10-S1 era): magic + map + blocked + session. owner = None.
    if blob.starts_with(ENTRY_BLOB_MAGIC_V2) {
        let mut p = ENTRY_BLOB_MAGIC_V2.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        // SEC: see V3 — bound the capacity by the blob length.
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v2: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v2: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let nb = read_u32(blob, p)? as usize;
        p += 4;
        let mut blocked = BTreeSet::new();
        for _ in 0..nb {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v2: truncated blocked dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            blocked.insert(dh);
        }
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v2: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        // S6c: legacy blocked (set) → BlockTable (true, 0.0).
        return Ok((
            session_blob,
            map,
            migrate_blocked_set(blocked),
            None,
            Openness::Closed,
            None,
        ));
    }

    // V1 (legacy F8 era): magic + map + session. There was no blocked.
    if blob.starts_with(ENTRY_BLOB_MAGIC_V1) {
        let mut p = ENTRY_BLOB_MAGIC_V1.len();
        let n = read_u32(blob, p)? as usize;
        p += 4;
        // SEC: see V3 — bound the capacity by the blob length.
        let mut map = HashMap::with_capacity(n.min(blob.len() / ENTRY_MAP_REC_MIN_LEN));
        for _ in 0..n {
            if blob.len() < p + ADDRESS_LEN {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v1: truncated dest_hash".into(),
                ));
            }
            let mut dh = [0u8; ADDRESS_LEN];
            dh.copy_from_slice(&blob[p..p + ADDRESS_LEN]);
            p += ADDRESS_LEN;
            let cl = read_u32(blob, p)? as usize;
            p += 4;
            if blob.len() < p + cl {
                return Err(GroupRegistryError::Registry(
                    "decode_entry_blob v1: truncated credential".into(),
                ));
            }
            let cred = blob[p..p + cl].to_vec();
            p += cl;
            map.insert(dh, cred);
        }
        let sl = read_u32(blob, p)? as usize;
        p += 4;
        if blob.len() < p + sl {
            return Err(GroupRegistryError::Registry(
                "decode_entry_blob v1: truncated session blob".into(),
            ));
        }
        let session_blob = blob[p..p + sl].to_vec();
        return Ok((
            session_blob,
            map,
            BlockTable::new(),
            None,
            Openness::Closed,
            None,
        ));
    }

    // Legacy F4–F6 raw Session::snapshot (no magic).
    Ok((
        blob.to_vec(),
        HashMap::new(),
        BlockTable::new(),
        None,
        Openness::Closed,
        None,
    ))
}

// ─── `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation without a pin ───
