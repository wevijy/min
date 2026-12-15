// SPDX-License-Identifier: Apache-2.0
//! The spool of locked inbound: what arrives while the store is locked is sealed and appended under row and byte caps.
//!
//! Moved out of `handlers.rs` verbatim (TASK-167 row N); only visibility changed.

use super::*;

/// SEC flood guard: the maximum number of records in `inbound_spool`. Overflow = drop
/// as before the spool.
///
/// The former comment promised "each one — a sealed DM of at most a few KB ⇒ in total
/// ~a few MB". The promise outlived its premise: the constant was not touched, but
/// its INPUT changed. A follow-up added a second site — [`ingest_link_lxmf`] calls
/// [`spool_locked_inbound`] for Resource-over-Link large attachments, and an attachment
/// arrives there whole.
///
/// Measurement (`tests/spool_flood_guard_counts_bytes.rs`, the tree before the fix): 12
/// messages with an attachment ⇒ **524 457 bytes per row**, while the guard sees
/// "12 of 500" and stays silent. The ceiling was **250 MiB**, not "a few MB", i.e.
/// exhaustion of the phone's disk.
///
/// The attachment itself is bounded not by `MAX_EFFICIENT_SIZE` (1 MiB), as one might
/// decide from the Resource path, but by `min_lxmf` `MAX_BIN_OR_STR_BYTES` = 512
/// KiB: measured threshold 524_288 ⇒ `files=1`, 524_289 ⇒ `files=0`. Hence
/// "250", not "500".
pub(super) const MAX_SPOOL_ROWS: i64 = 500;

/// SEC flood guard, second axis: the spool ceiling in BYTES.
///
/// One axis of rows alone is too little — a row count knows nothing about the size of a row, and
/// the difference between them on this path is three-thousandfold (153 B for a bare DM
/// against 524 457 B for a DM with an attachment; both numbers are taken by the instrument above).
///
/// The exact form — `SELECT SUM(length(sealed))` — would require a new method
/// in `min-store`; here the budget holds because **the allowed number of rows
/// depends on the size of the one about to be written**
/// ([`spool_row_allowance`]). For a stream of uniform records — and a flood is exactly
/// such — this is the same budget; for a mix of sizes it gives the same thing to within
/// one largest row, because the largest is refused
/// as soon as the rows gathered exceed its own quota.
pub(super) const MAX_SPOOL_BYTES: usize = 32 * 1024 * 1024;

/// The overhead of `seal_to_self` over the payload of the record.
///
/// Measured on the measurement scene: an attachment of 524 288 B ⇒ a sealed row of 524 457 B
/// under the classical seal; the seal at epoch 0 (TASK-170 step 6) is longer by the
/// ML-KEM ciphertext and the offline-envelope header; spool v4 (TASK-332)
/// adds 2 B: the voice flag and the empty file-reference blob; spool v5 (TASK-433)
/// adds 1 B: the reply-target tag of a row that replies to nothing; spool v6
/// (TASK-751) adds 4 B: the count of dropped attachments. The pin —
/// `spool_seal_overhead_tests`.
/// The budget is computed by the load, so the actual volume on disk is higher
/// by no more than `rows × SPOOL_SEAL_OVERHEAD`.
pub(super) const SPOOL_SEAL_OVERHEAD: usize = 1770;

/// How many spool rows are allowed if the next one weighs `record_bytes`.
///
/// A bare DM (hundreds of bytes) gets the former [`MAX_SPOOL_ROWS`] — the behaviour of
/// small messages is not changed by this fix. A DM with a 512 KiB attachment gets
/// 62 rows, i.e. the same 32 MiB.
pub(super) fn spool_row_allowance(record_bytes: usize) -> i64 {
    let weighed = MAX_SPOOL_BYTES / (record_bytes + SPOOL_SEAL_OVERHEAD).max(1);
    MAX_SPOOL_ROWS.min(weighed as i64).max(1)
}

/// FT-net4 bug-2/7 (sealed inbound spool): `inbox_insert` failed. If the cause is
/// `Locked` (the DEK collapsed in the background) and background delivery is on, we do not lose the
/// message: we pack the fields into [`crate::spool::SpoolRecord`], seal it to
/// our own epoch 0 (`seal_to_self` — the DEK is not needed, safe when locked), and
/// put it raw into the opaque `spool_append` (it writes when locked).
/// `drain_inbound_spool` on the foreground will decrypt it and move it
/// into the inbox + emit. Returns `true` if the record went into the spool. Any other
/// error (or toggle OFF) — the current warn+drop. Called from BOTH receive paths:
/// opportunistic direct LXMF (`handle_incoming_data`, inline images/files) AND
/// Resource-over-Link large attachments (`ingest_link_lxmf` — follow-up closed,
/// `me`/toggle threaded into the signature). `SpoolRecord` v2 carries the attachment ⇒ drain
/// restores it. See `crate::spool` (module doc).
/// A message the group handlers consume. A locked store must not spool it
/// as a 1-1 row: the row keeps none of these fields, and the MLS handshake
/// would be lost with them. One list for both spool sites — the copies had
/// drifted, and the fragments of a Welcome cut over the MTU were spooled
/// with the join they carried (TASK-252, scene (ж) in `min-sim`).
pub(super) fn carries_group_meta(lxmf: &min_lxmf::LxmfMessage) -> bool {
    lxmf.kp_request
        || lxmf.kp_response.is_some()
        || lxmf.mls_welcome.is_some()
        || lxmf.mls_commit.is_some()
        || lxmf.group_msg.is_some()
        || lxmf.group_catchup.is_some()
        || lxmf.group_nack.is_some()
        || lxmf.group_ack.is_some()
        || lxmf.group_meta_frag.is_some()
        || lxmf.member_block.is_some()
        || lxmf.welcome_relay.is_some()
        || lxmf.mls_left.is_some()
        || lxmf.mls_kicked.is_some()
        || lxmf.qr_invite_token.is_some()
}

pub(super) fn spool_locked_inbound(
    store: &min_store::Store,
    insert_err: &min_store::StoreError,
    me: &PrivateIdentity,
    background_delivery: bool,
    lxmf: &min_lxmf::LxmfMessage,
    received_at: i64,
    // PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER: the hash travels into the spool together with the body.
    // Computing it on drain would have nothing to compute from — the signed wire is no longer
    // there, and it cannot be restored from the record's fields byte for byte.
    msg_hash: [u8; min_identity::TRUNCATED_HASH_LEN],
) -> bool {
    if !matches!(insert_err, min_store::StoreError::Locked) {
        warn!(error = %insert_err, "inbox_insert failed");
        return false;
    }
    if !background_delivery {
        warn!("inbox_insert Locked + background delivery OFF — drop");
        return false;
    }
    // SEC: flood guard — without a cap a verified peer could flood messages
    // while the app is backgrounded and fill the disk (unbounded inbound_spool).
    // An Err from spool_count = fail-closed drop (the same degradation as before the spool).
    //
    // The load is computed BEFORE `seal_to_self`: a doomed record must not
    // buy itself a hybrid seal for half a megabyte.
    let record_bytes = lxmf.content.len()
        + lxmf.title.len()
        + lxmf.reply_quote.as_ref().map_or(0, |q| q.len())
        + lxmf.image.as_ref().map_or(0, |(t, d)| t.len() + d.len())
        + lxmf
            .files
            .first()
            .map_or(0, |(name, data)| name.len() + data.len());
    let spooled = append_sealed_to_spool(store, record_bytes, received_at, || {
        crate::spool::seal_to_self(me, &spool_record(lxmf, received_at, msg_hash))
    });
    // TASK-756: a resend that arrives before the unlock (the sender saw no
    // proof yet) is a copy, not a second message and a second notification.
    if spooled {
        store.spool_note_copy(&msg_hash);
        // TASK-770: its file is pulled from the spooled reference, starting
        // at the node's next step rather than at its next tick.
        if lxmf.file_ref.is_some() {
            store.note_file_offered();
        }
    }
    spooled
}

/// The spool row of an LXMF [`spool_locked_inbound`] keeps.
pub(super) fn spool_record(
    lxmf: &min_lxmf::LxmfMessage,
    received_at: i64,
    msg_hash: [u8; min_identity::TRUNCATED_HASH_LEN],
) -> crate::spool::SpoolRecord {
    let title = if lxmf.title.is_empty() {
        None
    } else {
        Some(lxmf.title.clone())
    };
    let reply_quote = lxmf.reply_quote.as_ref().map(|q| q.as_bytes().to_vec());
    crate::spool::SpoolRecord {
        source_hash: lxmf.source_hash,
        title,
        content: lxmf.content.clone(),
        received_at,
        ttl_secs: lxmf.ttl_secs,
        reply_quote,
        lxmf_timestamp: lxmf.timestamp,
        // FT-net4 bug-2/7 follow-up: inline attachments survive a locked DEK.
        // The inbox persists only the first file ⇒ we spool the first one (drain parity).
        image: lxmf.image.clone(),
        file: lxmf.files.first().cloned(),
        msg_hash: Some(msg_hash),
        voice: lxmf.voice,
        file_ref: lxmf.file_ref.clone().map(Box::new),
        reply_to: lxmf.reply_to,
        attachments_dropped: lxmf.attachments_dropped,
    }
}

/// TASK-498: the meta half of [`spool_locked_inbound`]. A verified meta
/// message whose apply needs the DEK ([`super::deferred_under_lock`]) is
/// proved to its sender like a DM, so a locked store must keep it or refuse
/// it, never drop it after the proof. The signed wire goes to the spool and
/// the unlock applies it through the live dispatcher; the same toggle and
/// flood guard hold. Returns whether it went: `false` withholds the proof,
/// as for a DM, and the sender's retry is the copy that lands.
pub(super) fn spool_locked_meta(
    store: &min_store::Store,
    me: &PrivateIdentity,
    background_delivery: bool,
    signed_lxmf: &[u8],
    received_at: i64,
) -> bool {
    if !background_delivery {
        warn!("meta message under a locked store + background delivery OFF — not acknowledged");
        return false;
    }
    let rec = crate::spool::MetaSpoolRecord {
        received_at,
        signed_lxmf: signed_lxmf.to_vec(),
    };
    append_sealed_to_spool(store, signed_lxmf.len(), received_at, || {
        crate::spool::seal_meta_to_self(me, &rec)
    })
}

/// TASK-219: the group half of [`spool_locked_inbound`]. A group message is
/// decrypted before its row is written and MLS has spent its key, so a row
/// a locked store refused goes to the spool or is lost. The same toggle and
/// flood guard hold. Returns whether it went.
pub(crate) fn spool_locked_group_message(
    store: &min_store::Store,
    me: &PrivateIdentity,
    background_delivery: bool,
    rec: &crate::spool::GroupSpoolRecord,
) -> bool {
    if !background_delivery {
        warn!("group_inbox_insert Locked + background delivery OFF — drop");
        return false;
    }
    let record_bytes = rec.group_id.len() + rec.sender_key.len() + rec.body.len();
    append_sealed_to_spool(store, record_bytes, rec.recv_ts_ms, || {
        crate::spool::seal_group_to_self(me, rec)
    })
}

/// The flood guard, the seal and the append both spool kinds share. The
/// guard runs before `seal`: a doomed row buys no hybrid seal.
pub(crate) fn append_sealed_to_spool(
    store: &min_store::Store,
    record_bytes: usize,
    received_at: i64,
    seal: impl FnOnce() -> Result<Vec<u8>, crate::spool::SpoolError>,
) -> bool {
    let allowance = spool_row_allowance(record_bytes);
    match store.spool_count() {
        Ok(n) if n >= allowance => {
            warn!(
                rows = n,
                allowance, record_bytes, "inbound_spool full — drop (flood guard)"
            );
            return false;
        }
        Ok(_) => {}
        Err(e) => {
            warn!(error = %e, "spool_count failed — drop (fail-closed)");
            return false;
        }
    }
    let sealed = match seal() {
        Ok(sealed) => sealed,
        Err(e) => {
            warn!(error = %e, "spool seal failed (Locked-inbound drop)");
            return false;
        }
    };
    match store.spool_append(&sealed, received_at) {
        Ok(_) => true,
        Err(e) => {
            warn!(error = %e, "spool_append failed (Locked-inbound drop)");
            false
        }
    }
}
