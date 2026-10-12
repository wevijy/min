// SPDX-License-Identifier: Apache-2.0
//! The pre-join state snapshot (F4-PREJOIN): its versioned blob codec and the
//! outstanding payload table.

use super::*;

/// The magic of the pre-join state snapshot. The version is in the magic itself: a foreign/old blob
/// is rejected whole, not parsed halfway. Earlier versions are not
/// enumerated here: a snapshot with a foreign magic is not read, and parsing it
/// halfway is exactly what the version in the magic does not allow.
///
/// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: v3, because the snapshot now also carries
/// the questions awaiting a human answer (together with the Welcome bytes by which the
/// answer is executed), and groups whose owner nobody verified. A v2 snapshot
/// must be rejected whole, not read as v3 with an empty queue:
/// read that way, a restart would lose the questions while leaving alive the private
/// init-keys they belong to — which is the silent half of the defect being cured.
pub(super) const PREJOIN_BLOB_MAGIC_V3: &[u8] = b"min-gp-v3\0";

/// v4 changes only the outstanding section: each group's distinct payloads
/// are written once in a table, and a queue row names its payload by index.
/// In v3 every row carried its own copy, so one Commit fanned out to n
/// members was written n times. A v3 snapshot is still read — the sections
/// are the same, so reading it is not reading half of something else.
pub(super) const PREJOIN_BLOB_MAGIC_V4: &[u8] = b"min-gp-v4\0";

/// On-disk layout of the outstanding section; the rest of the snapshot is
/// the same in both.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum PrejoinFormat {
    /// Payload inline in every row.
    V3,
    /// Payload table per group, rows reference it by `u32` index.
    V4,
}

/// The read cursor of the snapshot. A separate type, because there are seven fields and manual
/// `p += …` arithmetic on each of them is exactly the class where a slice drifts
/// silently (`WIDTH-DRIFT`: the compiler does not see slice arithmetic).
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], GroupRegistryError> {
        let end = self.pos.checked_add(n).ok_or_else(|| {
            GroupRegistryError::Registry("prejoin blob: length overflowed usize".into())
        })?;
        if end > self.buf.len() {
            return Err(GroupRegistryError::Registry(format!(
                "prejoin blob: truncated at {}..{} of {}",
                self.pos,
                end,
                self.buf.len()
            )));
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, GroupRegistryError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, GroupRegistryError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_be_bytes(a))
    }

    fn i64(&mut self) -> Result<i64, GroupRegistryError> {
        Ok(self.u64()? as i64)
    }

    fn u8(&mut self) -> Result<u8, GroupRegistryError> {
        Ok(self.take(1)?[0])
    }

    /// A length-prefixed chunk.
    fn blob(&mut self) -> Result<Vec<u8>, GroupRegistryError> {
        let n = self.u32()? as usize;
        Ok(self.take(n)?.to_vec())
    }

    fn addr(&mut self) -> Result<[u8; ADDRESS_LEN], GroupRegistryError> {
        let mut out = [0u8; ADDRESS_LEN];
        out.copy_from_slice(self.take(ADDRESS_LEN)?);
        Ok(out)
    }

    fn hash32(&mut self) -> Result<[u8; 32], GroupRegistryError> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.take(32)?);
        Ok(out)
    }

    /// Ed25519 signing key. Kept separate from [`Self::hash32`], although the width today
    /// is the same: the width is named by `ED25519_PUB_LEN`, and these two must not drift
    /// apart silently — that is, they need not (`WIDTH-DRIFT`).
    fn sign_pub(&mut self) -> Result<[u8; ED25519_PUB_LEN], GroupRegistryError> {
        let mut out = [0u8; ED25519_PUB_LEN];
        out.copy_from_slice(self.take(ED25519_PUB_LEN)?);
        Ok(out)
    }

    /// Record count of the section. A cap against an inflated `u32` from an untrusted
    /// snapshot: the row is sealed under our DEK, but a forged/corrupt blob has no right to
    /// request an allocation by a number read from disk (`WITH-CAPACITY`, `d33085b`).
    /// The upper bound is how many minimum-size records would fit in the rest of the buffer.
    fn count(&mut self) -> Result<usize, GroupRegistryError> {
        let n = self.u32()? as usize;
        let remaining = self.buf.len().saturating_sub(self.pos);
        if n > remaining {
            return Err(GroupRegistryError::Registry(format!(
                "prejoin blob: {n} entries declared with {remaining} bytes left"
            )));
        }
        Ok(n)
    }
}

fn put_blob(out: &mut Vec<u8>, bytes: &[u8]) {
    let n = u32::try_from(bytes.len()).expect("prejoin: chunk fits in u32");
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn put_count(out: &mut Vec<u8>, n: usize) {
    let n = u32::try_from(n).expect("prejoin: entry count fits in u32");
    out.extend_from_slice(&n.to_be_bytes());
}

/// The variant tag of [`FanoutKind`] on disk. Numbers, not strings: a separator from
/// a string literal has already once drifted onto a trailing space.
const FANOUT_TAG_WELCOME: u8 = 0x01;
pub(super) const FANOUT_TAG_COMMIT: u8 = 0x02;
/// Retired tags of the two role fan-outs. A snapshot written
/// before the cutover can still hold such a row; it is read past and
/// dropped, the role now travelling in a commit.
pub(super) const FANOUT_TAG_ROLE_CHANGE: u8 = 0x03;
pub(super) const FANOUT_TAG_ROLE_CERT: u8 = 0x04;

/// The order of the snapshot's sections. Changing it ⇒ the magic changes, otherwise an old blob
/// would parse as the new one and yield plausible garbage.
#[derive(Default)]
pub(super) struct PrejoinSnapshot {
    pub(super) identity_state: Option<Vec<u8>>,
    pub(super) pending_invites: Vec<([u8; ADDRESS_LEN], PendingInvite)>,
    pub(super) issued_keypackages: Vec<([u8; ADDRESS_LEN], IssuedKeyPackage)>,
    pub(super) outstanding_fanouts: Vec<(Vec<u8>, Vec<OutstandingFanout>)>,
    pub(super) recent_welcomes: Vec<([u8; 32], i64)>,
    pub(super) pending_qr_tokens: Vec<([u8; 32], PendingQrToken)>,
    pub(super) expected_welcome_owners: Vec<([u8; ADDRESS_LEN], ExpectedWelcomeOwner)>,
    pub(super) pending_invite_offers: Vec<([u8; ADDRESS_LEN], PendingInviteOffer)>,
    pub(super) unverified_owner_groups: Vec<Vec<u8>>,
}

pub(super) fn encode_prejoin_blob(snap: &PrejoinSnapshot) -> Vec<u8> {
    encode_prejoin_blob_as(snap, PrejoinFormat::V4)
}

/// The format is a parameter only so that tests can write the v3 snapshot
/// that a node upgraded from it will read; production writes v4.
pub(super) fn encode_prejoin_blob_as(snap: &PrejoinSnapshot, format: PrejoinFormat) -> Vec<u8> {
    let magic = match format {
        PrejoinFormat::V3 => PREJOIN_BLOB_MAGIC_V3,
        PrejoinFormat::V4 => PREJOIN_BLOB_MAGIC_V4,
    };
    let mut out = Vec::with_capacity(magic.len() + 512);
    out.extend_from_slice(magic);

    match snap.identity_state.as_deref() {
        Some(state) => {
            out.push(1u8);
            put_blob(&mut out, state);
        }
        None => out.push(0u8),
    }

    put_count(&mut out, snap.pending_invites.len());
    for (peer, inv) in &snap.pending_invites {
        out.extend_from_slice(peer);
        put_blob(&mut out, &inv.group_id);
        out.extend_from_slice(&(inv.expires_at_ms as u64).to_be_bytes());
        out.extend_from_slice(&(inv.last_kp_req_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.issued_keypackages.len());
    for (source, issued) in &snap.issued_keypackages {
        out.extend_from_slice(source);
        put_blob(&mut out, &issued.bytes);
        out.extend_from_slice(&(issued.minted_at_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.outstanding_fanouts.len());
    for (group_id, queue) in &snap.outstanding_fanouts {
        put_blob(&mut out, group_id);
        let table = fanout_payload_table(queue);
        if format == PrejoinFormat::V4 {
            put_count(&mut out, table.len());
            for payload in &table {
                put_blob(&mut out, payload);
            }
        }
        put_count(&mut out, queue.len());
        for f in queue {
            put_blob(&mut out, &f.target_cred);
            let (tag, payload) = match &f.kind {
                FanoutKind::Welcome(b) => (FANOUT_TAG_WELCOME, b),
                FanoutKind::Commit(b) => (FANOUT_TAG_COMMIT, b),
            };
            out.push(tag);
            match format {
                PrejoinFormat::V3 => put_blob(&mut out, payload),
                PrejoinFormat::V4 => {
                    let index = table
                        .iter()
                        .position(|t| same_payload(t, payload))
                        .expect("prejoin: the table was built from this queue");
                    put_count(&mut out, index);
                }
            }
            out.extend_from_slice(&f.target_epoch.to_be_bytes());
            out.extend_from_slice(&(f.last_sent_ms as u64).to_be_bytes());
            out.extend_from_slice(&(f.expires_at_ms as u64).to_be_bytes());
        }
    }

    put_count(&mut out, snap.recent_welcomes.len());
    for (key, first_seen_ms) in &snap.recent_welcomes {
        out.extend_from_slice(key);
        out.extend_from_slice(&(*first_seen_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.pending_qr_tokens.len());
    for (token, pending) in &snap.pending_qr_tokens {
        out.extend_from_slice(token);
        put_blob(&mut out, &pending.group_id);
        out.extend_from_slice(&(pending.expires_at_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.expected_welcome_owners.len());
    for (owner, pin) in &snap.expected_welcome_owners {
        out.extend_from_slice(owner);
        out.extend_from_slice(&pin.signing_key);
        put_blob(&mut out, &pin.group_id);
        out.extend_from_slice(&(pin.expires_at_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.pending_invite_offers.len());
    for (sender, offer) in &snap.pending_invite_offers {
        out.extend_from_slice(sender);
        put_blob(&mut out, &offer.welcome_bytes);
        put_blob(&mut out, &offer.group_id);
        out.extend_from_slice(&offer.owner_dest);
        out.push(u8::from(offer.from_stranger));
        out.extend_from_slice(&offer.superseded.to_be_bytes());
        out.extend_from_slice(&(offer.expires_at_ms as u64).to_be_bytes());
    }

    put_count(&mut out, snap.unverified_owner_groups.len());
    for group_id in &snap.unverified_owner_groups {
        put_blob(&mut out, group_id);
    }

    out
}

/// Distinct payloads of one group's queue, in first-seen order.
fn fanout_payload_table(queue: &[OutstandingFanout]) -> Vec<&Arc<[u8]>> {
    let mut table: Vec<&Arc<[u8]>> = Vec::new();
    for f in queue {
        let payload = match &f.kind {
            FanoutKind::Welcome(b) | FanoutKind::Commit(b) => b,
        };
        if !table.iter().any(|t| same_payload(t, payload)) {
            table.push(payload);
        }
    }
    table
}

/// Pointer first: rows of one invite share the `Arc`, so the byte compare
/// runs only between payloads that really differ, and stops at the length.
fn same_payload(a: &Arc<[u8]>, b: &Arc<[u8]>) -> bool {
    Arc::ptr_eq(a, b) || a == b
}

pub(super) fn decode_prejoin_blob(blob: &[u8]) -> Result<PrejoinSnapshot, GroupRegistryError> {
    let mut cur = Cursor::new(blob);
    // Both magics have one length; the assert keeps the single `take` honest.
    const _: () = assert!(PREJOIN_BLOB_MAGIC_V3.len() == PREJOIN_BLOB_MAGIC_V4.len());
    let magic = cur.take(PREJOIN_BLOB_MAGIC_V4.len())?;
    let format = if magic == PREJOIN_BLOB_MAGIC_V4 {
        PrejoinFormat::V4
    } else if magic == PREJOIN_BLOB_MAGIC_V3 {
        PrejoinFormat::V3
    } else {
        return Err(GroupRegistryError::Registry(
            "prejoin blob: foreign magic — the snapshot is not ours or is another version".into(),
        ));
    };

    let identity_state = match cur.u8()? {
        0 => None,
        1 => Some(cur.blob()?),
        other => {
            return Err(GroupRegistryError::Registry(format!(
                "prejoin blob: unknown identity flag {other}"
            )))
        }
    };

    let n = cur.count()?;
    let mut pending_invites = Vec::with_capacity(n);
    for _ in 0..n {
        let peer = cur.addr()?;
        let group_id = cur.blob()?;
        let expires_at_ms = cur.i64()?;
        let last_kp_req_ms = cur.i64()?;
        pending_invites.push((
            peer,
            PendingInvite {
                group_id,
                expires_at_ms,
                last_kp_req_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut issued_keypackages = Vec::with_capacity(n);
    for _ in 0..n {
        let source = cur.addr()?;
        let bytes = cur.blob()?;
        let minted_at_ms = cur.i64()?;
        issued_keypackages.push((
            source,
            IssuedKeyPackage {
                bytes,
                minted_at_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut outstanding_fanouts = Vec::with_capacity(n);
    for _ in 0..n {
        let group_id = cur.blob()?;
        let table: Vec<Arc<[u8]>> = match format {
            PrejoinFormat::V3 => Vec::new(),
            PrejoinFormat::V4 => {
                let t = cur.count()?;
                let mut table = Vec::with_capacity(t);
                for _ in 0..t {
                    table.push(Arc::from(cur.blob()?));
                }
                table
            }
        };
        let m = cur.count()?;
        let mut queue = Vec::with_capacity(m);
        for _ in 0..m {
            let target_cred = cur.blob()?;
            let tag = cur.u8()?;
            let payload: Arc<[u8]> = match format {
                PrejoinFormat::V3 => Arc::from(cur.blob()?),
                PrejoinFormat::V4 => {
                    let index = cur.u32()? as usize;
                    table.get(index).cloned().ok_or_else(|| {
                        GroupRegistryError::Registry(format!(
                            "prejoin blob: payload reference {index} with a table of {}",
                            table.len()
                        ))
                    })?
                }
            };
            let kind = match tag {
                FANOUT_TAG_WELCOME => Some(FanoutKind::Welcome(payload)),
                FANOUT_TAG_COMMIT => Some(FanoutKind::Commit(payload)),
                FANOUT_TAG_ROLE_CERT | FANOUT_TAG_ROLE_CHANGE => None,
                other => {
                    return Err(GroupRegistryError::Registry(format!(
                        "prejoin blob: unknown fanout tag 0x{other:02x}"
                    )))
                }
            };
            let target_epoch = cur.u64()?;
            let last_sent_ms = cur.i64()?;
            let expires_at_ms = cur.i64()?;
            let Some(kind) = kind else { continue };
            queue.push(OutstandingFanout {
                target_cred,
                kind,
                target_epoch,
                last_sent_ms,
                expires_at_ms,
            });
        }
        outstanding_fanouts.push((group_id, queue));
    }

    let n = cur.count()?;
    let mut recent_welcomes = Vec::with_capacity(n);
    for _ in 0..n {
        let key = cur.hash32()?;
        recent_welcomes.push((key, cur.i64()?));
    }

    let n = cur.count()?;
    let mut pending_qr_tokens = Vec::with_capacity(n);
    for _ in 0..n {
        let token = cur.hash32()?;
        let group_id = cur.blob()?;
        let expires_at_ms = cur.i64()?;
        pending_qr_tokens.push((
            token,
            PendingQrToken {
                group_id,
                expires_at_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut expected_welcome_owners = Vec::with_capacity(n);
    for _ in 0..n {
        let owner = cur.addr()?;
        let signing_key = cur.sign_pub()?;
        let group_id = cur.blob()?;
        let expires_at_ms = cur.i64()?;
        expected_welcome_owners.push((
            owner,
            ExpectedWelcomeOwner {
                signing_key,
                group_id,
                expires_at_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut pending_invite_offers = Vec::with_capacity(n);
    for _ in 0..n {
        let sender = cur.addr()?;
        let welcome_bytes = cur.blob()?;
        let group_id = cur.blob()?;
        let owner_dest = cur.addr()?;
        let from_stranger = cur.u8()? != 0;
        let superseded = cur.u32()?;
        let expires_at_ms = cur.i64()?;
        pending_invite_offers.push((
            sender,
            PendingInviteOffer {
                welcome_bytes,
                group_id,
                owner_dest,
                from_stranger,
                superseded,
                expires_at_ms,
            },
        ));
    }

    let n = cur.count()?;
    let mut unverified_owner_groups = Vec::with_capacity(n);
    for _ in 0..n {
        unverified_owner_groups.push(cur.blob()?);
    }

    if cur.pos != blob.len() {
        return Err(GroupRegistryError::Registry(format!(
            "prejoin blob: {} extra bytes in the tail",
            blob.len() - cur.pos
        )));
    }

    Ok(PrejoinSnapshot {
        identity_state,
        pending_invites,
        issued_keypackages,
        outstanding_fanouts,
        recent_welcomes,
        pending_qr_tokens,
        expected_welcome_owners,
        pending_invite_offers,
        unverified_owner_groups,
    })
}
