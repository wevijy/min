// SPDX-License-Identifier: Apache-2.0
//! Wire frame: signature, assembly, parsing, verification, transient id.

use std::borrow::Cow;
use std::io::Cursor;

use min_identity::{Destination, PrivateIdentity, PublicIdentity};
use sha2::{Digest, Sha256};

#[allow(unused_imports)]
use crate::*;

/// The common tail of wire assembly: hashed_part → message_hash → signed_part →
/// signature → wire. Extracted so that [`build_with_attachments`] and
/// [`build_read_receipt`] do not duplicate 15 lines.
/// The hash in the LXMF source field = **the sender's LXMF delivery destination**
/// (`Destination::single_input(pub, "lxmf", ["delivery"]).hash`), exactly what
/// python-LXMF puts into `source` (`LXMessage.source.hash`, where source is
/// RNS.Destination "lxmf.delivery"). Previously this was the identity hash
/// (`source.hash()`): a deviation from the wire reference, because of which the announce
/// (which carries the dest hash) and the incoming message (which carried the identity hash)
/// were keyed
/// by different hashes → "2 one-sided chats". Now source == announce-dest →
/// a single peer key on all layers (announce/send/receive/store).
/// `single_input` fails only on invalid aspect names: "lxmf"/"delivery"
/// are always valid.
pub(crate) fn lxmf_source_hash(source_pub: &PublicIdentity) -> [u8; DESTINATION_LEN] {
    Destination::single_input(source_pub, "lxmf", &["delivery"])
        .expect("lxmf/delivery — valid aspect names")
        .hash
}

/// `signed_part` = `dest ‖ src ‖ payload ‖ SHA-256(dest ‖ src ‖ payload)`.
///
/// One buffer instead of two: `hashed_part` is a prefix of `signed_part`, so the
/// hash is appended in place. Previously the block was copied into
/// [`assemble_signed_wire`] and [`verify`], and each copied the payload an extra
/// time (build: three times in total, verify: twice).
pub(crate) fn signed_part_bytes(
    destination_hash: &[u8; DESTINATION_LEN],
    source_hash: &[u8; DESTINATION_LEN],
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DESTINATION_LEN * 2 + payload.len() + MESSAGE_HASH_LEN);
    buf.extend_from_slice(destination_hash);
    buf.extend_from_slice(source_hash);
    buf.extend_from_slice(payload);
    let message_hash = Sha256::digest(&buf);
    buf.extend_from_slice(&message_hash);
    buf
}

/// TASK-348: what a single packet to the recipient carries of `wire` — all
/// but the destination hash, which the packet's own header already names.
/// As in LXMF (`LXMessage.py:631`, `self.packed[DESTINATION_LENGTH:]` for an
/// opportunistic packet); 24 bytes is half a short text in a group packet.
pub fn opportunistic_body(wire: &[u8]) -> &[u8] {
    wire.get(DESTINATION_LEN..).unwrap_or_default()
}

/// TASK-348: the wire back from [`opportunistic_body`] and the destination
/// the packet was addressed to (`LXMRouter.py:2324-2333`). The signature
/// covers the destination, so a packet re-addressed on its way fails it.
pub fn from_opportunistic(destination_hash: &[u8; DESTINATION_LEN], body: &[u8]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(DESTINATION_LEN + body.len());
    wire.extend_from_slice(destination_hash);
    wire.extend_from_slice(body);
    wire
}

pub(crate) fn assemble_signed_wire(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    payload: &[u8],
) -> Vec<u8> {
    let source_hash = lxmf_source_hash(&source.public());
    let signature = source.sign(&signed_part_bytes(&destination_hash, &source_hash, payload));

    let mut wire = Vec::with_capacity(HEADER_LEN + payload.len());
    wire.extend_from_slice(&destination_hash);
    wire.extend_from_slice(&source_hash);
    wire.extend_from_slice(&signature);
    wire.extend_from_slice(payload);
    wire
}

/// Parse wire bytes into an `LxmfMessage` WITHOUT verifying the signature.
/// For verification see `verify` below.
/// PROD-WIRE-TS-GUARD: normalize an untrusted wire timestamp. NaN/±Inf
/// (which `as i64` would turn into `0`/`i64::MAX`, breaking the sorting of
/// the inbox/group history and the read-receipt cursors) → `0.0`. Finite values
/// (including "future" ones, a legitimate prerogative of the sender in LXMF) pass
/// through untouched. Enforces the invariant "`LxmfMessage.timestamp` is finite".
#[inline]
pub(crate) fn finite_or_zero(ts: f64) -> f64 {
    if ts.is_finite() {
        ts
    } else {
        0.0
    }
}

/// Parse of a message that arrived as ONE ordinary packet: `min:mls_welcome` and
/// `min:mls_commit` are capped at [`MAX_WELCOME_BYTES`] / [`MAX_COMMIT_BYTES`].
pub fn parse(buf: &[u8]) -> Result<LxmfMessage, LxmfError> {
    parse_with_caps(buf, GroupMetaCaps::SINGLE_PACKET)
}

/// `GROUP-SIZE-CEILING-IS-SILENT`: the same parse for a message assembled by a
/// CARRIER: fragment assembly of `min:group_meta_frag` or a Resource over an
/// established Link. There is exactly one difference: the two MLS control fields
/// are offered the ceilings [`MAX_WELCOME_CARRIED_BYTES`] /
/// [`MAX_COMMIT_CARRIED_BYTES`], because the carrier has already paid for the entry
/// (the number of parts for fragment assembly, the established Link and the declared length for
/// a Resource).
///
/// The wire shape does NOT change: the same keys, the same bytes. Only
/// how much the parse is ready to allocate changes, and the caller of this entry is exactly the
/// one
/// who knows which carrier the message arrived by.
pub fn parse_carried(buf: &[u8]) -> Result<LxmfMessage, LxmfError> {
    parse_with_caps(buf, GroupMetaCaps::CARRIED)
}

fn parse_with_caps(buf: &[u8], caps: GroupMetaCaps) -> Result<LxmfMessage, LxmfError> {
    if buf.len() < HEADER_LEN {
        return Err(LxmfError::TooShort {
            got: buf.len(),
            min: HEADER_LEN,
        });
    }
    let mut destination_hash = [0u8; DESTINATION_LEN];
    destination_hash.copy_from_slice(&buf[..DESTINATION_LEN]);
    let mut source_hash = [0u8; DESTINATION_LEN];
    source_hash.copy_from_slice(&buf[DESTINATION_LEN..DESTINATION_LEN * 2]);
    let mut signature = [0u8; SIGNATURE_LEN];
    signature.copy_from_slice(&buf[DESTINATION_LEN * 2..HEADER_LEN]);
    let payload_bytes = &buf[HEADER_LEN..];

    let p = decode_payload(payload_bytes, caps)?;

    Ok(LxmfMessage {
        destination_hash,
        source_hash,
        signature,
        // PROD-WIRE-TS-GUARD: an untrusted msgpack f64: NaN/Inf are zeroed here
        // (the single choke point of incoming wire), making the invariant "timestamp
        // is finite" true for ALL consumers: `(ts*1000.0) as i64`
        // (node.rs group history: otherwise 0/i64::MAX breaks the sorting),
        // store `lxmf_timestamp_f64`, read-receipt MAX-cursor, event-emit.
        timestamp: finite_or_zero(p.timestamp),
        title: p.title,
        content: p.content,
        ttl_secs: p.fields.ttl_secs,
        reply_quote: p.fields.reply_quote,
        reply_to: p.fields.reply_to,
        image: p.fields.image,
        files: p.fields.files,
        attachments_dropped: p.fields.attachments_dropped,
        read_to: p.fields.read_to,
        delivery_ack: p.fields.delivery_ack,
        reaction: p.fields.reaction,
        channel_id: p.fields.channel_id,
        edit_ref: p.fields.edit_ref,
        delete_target_ts: p.fields.delete_target_ts,
        delete_received_ts: p.fields.delete_received_ts,
        relayed_from: p.fields.relayed_from,
        typing: p.fields.typing,
        roster_leave: p.fields.roster_leave,
        roster_remove: p.fields.roster_remove,
        roster_join_sig: p.fields.roster_join_sig,
        kp_request: p.fields.kp_request,
        kp_response: p.fields.kp_response,
        mls_welcome: p.fields.mls_welcome,
        mls_commit: p.fields.mls_commit,
        group_msg: p.fields.group_msg,
        welcome_relay: p.fields.welcome_relay,
        mls_left: p.fields.mls_left,
        mls_kicked: p.fields.mls_kicked,
        qr_invite_token: p.fields.qr_invite_token,
        diag_pair: p.fields.diag_pair,
        noss: p.fields.noss,
        nofwd: p.fields.nofwd,
        avatar: p.fields.avatar,
        profile: p.fields.profile,
        photo: p.fields.photo,
        ss_taken: p.fields.ss_taken,
        member_block: p.fields.member_block,
        group_meta_frag: p.fields.group_meta_frag,
        roster_invite_blob: p.fields.roster_invite_blob,
        group_ack: p.fields.group_ack,
        group_catchup: p.fields.group_catchup,
        group_nack: p.fields.group_nack,
        file_ref: p.fields.file_ref,
        voice: p.fields.voice,
        file_got: p.fields.file_got,
        heard: p.fields.heard,
        not_understood: p.fields.not_understood,
        not_understood_meta: p.not_understood_meta,
    })
}

/// The payload bytes that were **under the signature**, from the payload off the wire.
///
/// LXMF signs the 4-element payload and only AFTERWARDS appends a
/// message stamp as the fifth element (`LXMF/LXMessage.py:359-383`):
///
/// ```text
/// payload     = [ts, title, content, fields]        # signed
/// signature   = sign(dst‖src‖packb(payload) ‖ SHA256(…))
/// payload.append(stamp)                             # only now
/// wire        = dst‖src‖signature‖packb(payload)    # 5 elements
/// ```
///
/// Symmetric with `LXMessage.unpack_from_bytes` (`LXMF/LXMessage.py:743-753`):
/// before hashing it cuts off `payload[4]` and **re-packs** `payload[:4]`.
/// A validator that hashes the wire tail as it is rejects any
/// stamped message of a standard client (PKT-F11).
///
/// The reference re-packs via `msgpack.packb(unpacked_payload[:4])`; we
/// copy the byte **span** of elements `0..4` under the fixarray header: the same
/// bytes (umsgpack emits a fixarray for len<16, and the elements came from it),
/// but without re-encoding: our decoder is tolerant and does not keep foreign fields,
/// and the span copy guarantees that exactly the bytes that
/// [`parse`] parses are verified.
///
/// It accepts the **msgpack payload** (the wire tail after the header), not the whole wire:
/// Min's address width is its own (`ADDRESS_LEN=24` versus 16 in RNS),
/// and the semantics of the stamp do not depend on it, so
/// the function is checked directly against the golden of the real LXMF.
///
/// An unstamped (4-element) payload is returned without a copy.
pub fn signed_payload(wire_payload: &[u8]) -> Result<Cow<'_, [u8]>, LxmfError> {
    let mut cursor = Cursor::new(wire_payload);
    let array_len = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    if array_len == SIGNED_PAYLOAD_ARITY {
        return Ok(Cow::Borrowed(wire_payload));
    }
    if array_len != STAMPED_PAYLOAD_ARITY {
        return Err(LxmfError::BadPayloadShape);
    }

    let body_start = cursor.position() as usize;
    for _ in 0..SIGNED_PAYLOAD_ARITY {
        skip_value(&mut cursor, 0).map_err(|()| LxmfError::BadPayloadShape)?;
    }
    let body_end = cursor.position() as usize;
    let body = wire_payload
        .get(body_start..body_end)
        .ok_or(LxmfError::BadPayloadShape)?;

    let mut out = Vec::with_capacity(1 + body.len());
    rmp::encode::write_array_len(&mut out, SIGNED_PAYLOAD_ARITY).expect("write_array_len to Vec");
    out.extend_from_slice(body);
    Ok(Cow::Owned(out))
}

/// Verify the signature of `msg` against `source_public`. `source_public.hash()` must
/// match `msg.source_hash`, otherwise the signature is rejected even if the math checks out.
///
/// The message stamp (`payload[4]`) is NOT included in `hashed_part`: see
/// [`signed_payload`]. This also means the stamp is not covered by the signature:
/// LXMF validates it separately (`LXMessage.validate_stamp`), at a cost.
pub fn verify(
    msg: &LxmfMessage,
    source_public: &PublicIdentity,
    wire: &[u8],
) -> Result<(), LxmfError> {
    // source_hash = the sender's LXMF delivery dest (not the identity hash): see
    // [`lxmf_source_hash`]. We compare the source's dest hash, not the identity hash.
    if lxmf_source_hash(source_public) != msg.source_hash {
        return Err(LxmfError::BadSourceKey);
    }
    if wire.len() < HEADER_LEN {
        return Err(LxmfError::TooShort {
            got: wire.len(),
            min: HEADER_LEN,
        });
    }
    check_signature(
        &msg.destination_hash,
        &msg.source_hash,
        &msg.signature,
        &wire[HEADER_LEN..],
        source_public,
    )
}

/// Check only the Ed25519 signature of `wire` against `signer`, WITHOUT
/// binding `source_hash` to it.
///
/// For a sender known by a core-only announce: its address cannot be
/// recomputed from the core key, so [`verify`] cannot run, yet the signature
/// can still be checked against the announced key (TASK-196). A pass proves
/// the holder of that key signed the message, not that it owns the address.
pub fn verify_signature(wire: &[u8], signer: &PublicIdentity) -> Result<(), LxmfError> {
    if wire.len() < HEADER_LEN {
        return Err(LxmfError::TooShort {
            got: wire.len(),
            min: HEADER_LEN,
        });
    }
    let mut dest = [0u8; DESTINATION_LEN];
    dest.copy_from_slice(&wire[..DESTINATION_LEN]);
    let mut source = [0u8; DESTINATION_LEN];
    source.copy_from_slice(&wire[DESTINATION_LEN..2 * DESTINATION_LEN]);
    let mut signature = [0u8; SIGNATURE_LEN];
    signature.copy_from_slice(&wire[2 * DESTINATION_LEN..HEADER_LEN]);
    check_signature(&dest, &source, &signature, &wire[HEADER_LEN..], signer)
}

fn check_signature(
    destination_hash: &[u8; DESTINATION_LEN],
    source_hash: &[u8; DESTINATION_LEN],
    signature: &[u8; SIGNATURE_LEN],
    wire_payload: &[u8],
    signer: &PublicIdentity,
) -> Result<(), LxmfError> {
    // PKT-F11: under the signature is the payload WITHOUT the message stamp, not the raw
    // wire tail.
    let payload = signed_payload(wire_payload)?;
    let signed_part = signed_part_bytes(destination_hash, source_hash, &payload);
    if signer.verify(&signed_part, signature) {
        Ok(())
    } else {
        Err(LxmfError::BadSignature)
    }
}

/// The `transient_id` of a message is the RNS `Identity.full_hash(lxmf_data)` = the full
/// SHA-256 (32 bytes) of the raw wire bytes. The dedup key of the propagation queue
/// (Step 4.5). Unlike the identity/destination hash (truncated to 16), it is NOT
/// truncated.
pub fn transient_id(lxmf_wire: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(lxmf_wire);
    hasher.finalize().into()
}
