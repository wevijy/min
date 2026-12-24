// SPDX-License-Identifier: Apache-2.0
//! Public constructors for LXMF messages — thin wrappers over the single
//! seam [`crate::encode::encode_payload`].

use min_identity::PrivateIdentity;

#[allow(unused_imports)]
use crate::*;

/// Build an LXMF message and its signature.
///
/// `fields` is left as an empty `{}` (no map entries). The title is empty —
/// the Sideband/Columba reference uses the title for the notification preview,
/// which Min does not implement at Step 2d.
pub fn build(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
) -> Vec<u8> {
    build_with_ttl(source, destination_hash, timestamp, content, None)
}

/// Like [`build`], but with a per-message TTL (MSGR-EPHEMERAL E2). A thin
/// delegate to [`build_with_fields`] without a quote (reply=None) — E2
/// call sites do not change (ripple-free).
pub fn build_with_ttl(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    ttl_secs: Option<u32>,
) -> Vec<u8> {
    build_with_fields(source, destination_hash, timestamp, content, ttl_secs, None)
}

/// Like [`build`], but with the Min extensions `fields[0xFD]` (E2 ttl +
/// MSGR-REPLY quote). `ttl_secs=None/0` AND `reply_quote=None/empty`
/// ⇒ an empty `{}` **byte-identical** to [`build`] (regression-safe —
/// golden `empty_fields`). The fields travel into signed_part AND the wire through
/// the SINGLE seam `encode_payload` (advisor guard #6: the signature covers
/// the fields). A fixed key order ttl→reply (golden byte-exact).
pub fn build_with_fields(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    ttl_secs: Option<u32>,
    reply_quote: Option<&str>,
) -> Vec<u8> {
    build_with_attachments(
        source,
        destination_hash,
        timestamp,
        content,
        ttl_secs,
        reply_quote,
        None,
        &[],
    )
}

/// Like [`build_with_fields`], but + the LXMF reserved attachment fields:
/// `image` = `(type, bytes)` → `fields[0x06]`; `files` =
/// `[(filename, bytes), …]` → `fields[0x05]`. A message with an attachment
/// is large ⇒ the driver sends it as a Resource over a Link (R4a). All
/// fields travel into signed_part AND the wire through the SINGLE `encode_payload` seam
/// (the signature covers the attachments). `image=None ∧ files=[] ∧ ttl=None ∧
/// reply=None` ⇒ byte-identical to [`build`].
#[allow(clippy::too_many_arguments)]
pub fn build_with_attachments(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    ttl_secs: Option<u32>,
    reply_quote: Option<&str>,
    image: Option<(&str, &[u8])>,
    files: &[(String, Vec<u8>)],
) -> Vec<u8> {
    build_with_attach(
        source,
        destination_hash,
        timestamp,
        content,
        ttl_secs,
        reply_quote,
        None,
        Attach::Inline { image, files },
    )
}

/// TASK-332: what a 1-1 message carries besides its text. One variant per
/// receive path (`plans/large-files.md` §8), so a message that mixes them
/// cannot be built: the receiver refuses such a mix.
#[derive(Clone, Copy, Debug)]
pub enum Attach<'a> {
    /// Image (`fields[0x06]`) and files (`fields[0x05]`) inside the message;
    /// both empty is a text message.
    Inline {
        /// `(type, bytes)`, type ∈ "png"/"jpg"/"webp".
        image: Option<(&'a str, &'a [u8])>,
        /// `[(file name, bytes), …]`.
        files: &'a [(String, Vec<u8>)],
    },
    /// One voice note `(file name, bytes)` inside the message, marked
    /// `min:voice`.
    Voice(&'a (String, Vec<u8>)),
    /// A reference to a sealed file the receiver pulls (`min:file`).
    Reference(&'a FileRef),
}

/// The signed wire of a 1-1 message with `attach`. `Attach::Inline` with
/// no image and no files is byte-identical to [`build`] with the same
/// ttl and quote. `reply_to` names the message a reply answers (TASK-433);
/// `None` leaves the wire as before.
#[allow(clippy::too_many_arguments)]
pub fn build_with_attach(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    ttl_secs: Option<u32>,
    reply_quote: Option<&str>,
    reply_to: Option<ReplyTarget>,
    attach: Attach<'_>,
) -> Vec<u8> {
    let file_ref = match attach {
        Attach::Reference(r) => Some(r.encode()),
        Attach::Inline { .. } | Attach::Voice(_) => None,
    };
    let (image, files, voice) = match attach {
        Attach::Inline { image, files } => (image, files, false),
        Attach::Voice(note) => (None, std::slice::from_ref(note), true),
        Attach::Reference(_) => (None, &[][..], false),
    };
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        title: b"",
        content,
        ttl_secs,
        reply_quote,
        reply_to,
        image,
        files,
        file_ref: file_ref.as_deref(),
        voice,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// How many iterations of the padding loop are allowed. Each iteration either lands in
/// the bucket boundary, or overshoots it because of the growth of the msgpack prefix, and then
/// the target becomes the next boundary. The `bin` prefix has two growth boundaries
/// (256, 65536), plus one iteration for the appearance of the key itself ⇒ three is enough; eight
/// is a generous margin.
const PAD_ROUNDS_MAX: usize = 8;

/// `META-PADDING-POLICY`: how many bytes of padding to put so that the length
/// reported by `wire_len` becomes a multiple of `bucket`.
///
/// **Iteration, not arithmetic**, and this is an implementation trap:
/// msgpack writes the length of a `bin` field
/// as a prefix of variable size, so "adding N bytes" changes the TOTAL
/// length by not N. One must count by the total packet length, not by the field length.
///
/// `bucket == 0` ⇒ padding is off.
fn pad_len_for_bucket(bucket: usize, wire_len: impl Fn(usize) -> usize) -> usize {
    if bucket == 0 {
        return 0;
    }
    let mut pad = 0usize;
    for _ in 0..PAD_ROUNDS_MAX {
        let len = wire_len(pad);
        if len.is_multiple_of(bucket) {
            return pad;
        }
        pad += len.div_ceil(bucket) * bucket - len;
    }
    debug_assert!(
        wire_len(pad).is_multiple_of(bucket),
        "padding did not converge in {PAD_ROUNDS_MAX} rounds",
    );
    pad
}

/// `META-PADDING-POLICY`: the same as [`build_with_attachments`], but the total
/// length of the wire is padded to a multiple of `bucket` bytes.
///
/// **Bucket = a whole packet** (decision 2026-08-23): the caller passes
/// `min_packet::mtu::ENCRYPTED_MDU` under a single envelope or
/// `min_packet::mtu::LINK_MDU` under a Link. The numbers arrive from outside rather than
/// living here: `min-lxmf` knows nothing about the envelope and must not, and
/// the size of a BLE fragment is unknown in principle at padding time — padding is
/// end-to-end, fragmentation is per hop.
///
/// `bucket == 0` ⇒ the call is byte-identical to [`build_with_attachments`].
///
/// **The order is strict: compress first, then pad.** Here it holds by construction —
/// `content` arrives ready, and the padding is applied last.
/// The reverse order makes no sense: the compressor would squeeze the padding back out.
#[allow(clippy::too_many_arguments)]
pub fn build_with_attachments_padded(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    ttl_secs: Option<u32>,
    reply_quote: Option<&str>,
    image: Option<(&str, &[u8])>,
    files: &[(String, Vec<u8>)],
    bucket: usize,
) -> Vec<u8> {
    let payload_with = |pad_len: usize| {
        encode_payload(EncodePayloadArgs {
            timestamp,
            title: b"",
            content,
            ttl_secs,
            reply_quote,
            image,
            files,
            pad_len,
            ..Default::default()
        })
    };
    // The signature does not change the length (Ed25519 — a fixed 64 B), so
    // the iteration runs over the payload, and the signature is applied once.
    let pad_len = pad_len_for_bucket(bucket, |n| HEADER_LEN + payload_with(n).len());
    assemble_signed_wire(source, destination_hash, &payload_with(pad_len))
}

/// MSGR-CHANNEL C-S1: build one fan-out LXMF channel post.
/// The caller (`roster_post` in min-ffi) makes one call per member ≠ owner;
/// `recipient_hash` — `Destination::single_input(member_identity, LXMF_APP,
/// LXMF_ASPECTS).hash()` of each recipient; `roster_id_hex` travels in
/// `fields[0xFD]["min:channel"]`. The sender is the personal identity (signs as owner-only
/// of the channel). On the receiver, C-S2 checks sender == roster.owner.
pub fn build_channel_post(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    roster_id_hex: &str,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        content,
        channel_id_hex: Some(roster_id_hex),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-GROUP G-S1: an extension of `build_channel_post` with rel_from attribution.
/// Used (a) by a member — to send a group post to the OWNER with
/// `rel_from=me`; (b) by the owner — for re-fan-out: it writes in the original
/// author (`rel_from=member_pub_hex`). The UI on receipt draws "Bob: hello".
pub fn build_channel_post_relayed(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &[u8],
    roster_id_hex: &str,
    relayed_from_hex: &str,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        content,
        channel_id_hex: Some(roster_id_hex),
        relayed_from_hex: Some(relayed_from_hex),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-EDITDEL B2: an empty meta message to edit a message with
/// `target_ts` (the wire ts of the original) to `new_content`. Title/content are empty;
/// the recipient looks at `min:edit_t`+`min:edit_c` in `fields[0xFD]` and
/// applies them to its inbox row (see `inbox_set_edit`). SEC-5: an unverified
/// edit is rejected (`from_parsed` zeroes `edit_ref`).
pub fn build_edit_message(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_ts: f64,
    new_content: &str,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        edit_meta: Some((target_ts, new_content)),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// TASK-686: [`build_edit_message`] that also needs the features `need`
/// (`min:need`). No feature of this build needs the mark, so nothing in
/// production sends it; the receiver's handling of it is tested through
/// this builder. `test-utils` gives `crates/min-node` tests access outside
/// `cfg(test)` of this crate.
#[cfg(any(test, feature = "test-utils"))]
pub fn build_edit_message_needing(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_ts: f64,
    new_content: &str,
    need: &[&str],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        edit_meta: Some((target_ts, new_content)),
        need,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// TASK-700: a text message marked with `min:need`; see
/// [`build_edit_message_needing`].
#[cfg(any(test, feature = "test-utils"))]
pub fn build_message_needing(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    content: &str,
    need: &[&str],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        content: content.as_bytes(),
        need,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// TASK-700: a group application message ([`build_mls_app_msg`]) marked
/// with `min:need`; see [`build_edit_message_needing`].
#[cfg(any(test, feature = "test-utils"))]
pub fn build_mls_app_msg_needing(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    group_id: &[u8],
    ciphertext: &[u8],
    need: &[&str],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        group_msg: Some((group_id, ciphertext)),
        need,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-EDITDEL B2: an empty meta message to delete a message with `target_ts`.
/// `min:del_t` single (no content — target_ts is enough for delete).
/// The recipient erases its copy of the source's message (TASK-417,
/// `Store::erase_direct`).
pub fn build_delete_message(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_ts: f64,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        delete_target_ts: Some(target_ts),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// TASK-417: an empty meta message asking the recipient to delete a message
/// it sent to `source`, the one with `target_ts` (`min:del_r` single). The
/// recipient honours it only for a message of this chat: the source is the
/// peer it was sent to.
pub fn build_delete_received_message(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_ts: f64,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        delete_received_ts: Some(target_ts),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-READ: an "empty" LXMF read receipt — title=[], content=[],
/// `fields[0xFD]={"min:read_to": ts_f64}` (Min extension). The recipient
/// (who is also the sender of those messages) sees a non-empty `read_to` and
/// marks its own outbox records to the peer with `lxmf_timestamp <= ts_f64`
/// as read. The signature/source_hash are the usual ones.
pub fn build_read_receipt(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    read_to_f64: f64,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        read_to: Some(read_to_f64),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// TASK-426: an "empty" LXMF "heard" receipt — title=[], content=[],
/// `fields[0xFD]={"min:heard": [voice_ts_f64, …]}`. Each stamp names a voice
/// note the recipient sent and the sender started to play. The caller holds
/// the list to 1..=[`MAX_HEARD_PER_RECEIPT`] finite stamps; any other list
/// is not written (see `encode_payload`), as the decoder would refuse it.
pub fn build_heard_receipt(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    heard: &[f64],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        heard,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-DELIVERY (SIM-FIND-8): an "empty" LXMF delivery ACK — title=[],
/// content=[], `fields[0xFD]={"min:ack": <16 bytes of hash>}`.
///
/// `msg_hash` = `min_identity::truncated_hash` of the signed LXMF wire of the
/// message that we successfully decrypted and stored. The sender uses it to find
/// the queue row and move it to "delivered", stopping retries.
///
/// Sent ONLY after the message is actually stored — "delivered"
/// means "it sits with the recipient", not "the bytes arrived" (for the latter there is already
/// the transport PROOF 0x03 on the opportunistic path).
pub fn build_delivery_ack(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    msg_hash: &[u8; DELIVERY_ACK_LEN],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        delivery_ack: Some(msg_hash),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// TASK-338: an "empty" LXMF "downloaded" receipt — title=[], content=[],
/// `fields[0xFD]={"min:file_got": <32-byte file id>}`. Sent by the recipient
/// of a file once it holds the file whole, through the same end-to-end path
/// as a delivery ACK; the sender stops holding its copy for this peer.
pub fn build_file_got(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    file_id: &[u8; FILE_REF_ID_LEN],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        file_got: Some(file_id),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-REACT S1: an "empty" LXMF reaction meta — title=[], content=[],
/// `fields[0xFD]={"min:react_t": target_ts, "min:react_e": emoji}`
/// (Min extension). The recipient sees a non-empty `reaction` and applies
/// it to **target_ts** in its outbox or inbox (depending on the
/// direction of the reaction). `emoji=""` — a semantic unreact (an explicit
/// removal; the paired empty string distinguishes "none" from "removed").
/// The signature/source_hash are the usual ones (SEC-5 strip on !verified applies
/// on the receiver side just as it does for read_to/reply_quote).
pub fn build_reaction(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_ts_f64: f64,
    emoji: &str,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        reaction: Some((target_ts_f64, emoji)),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-TYPING (transient meta-LXMF): an "empty" LXMF with the marker
/// `fields[0xFD]={"min:typing": true}`. Title/content are empty. Send side
/// throttled (UI debounce — ≥5s between sends); the receive-side
/// indicator is visible for 8s after the last typing event.
pub fn build_typing(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        typing: true,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// SCRSEC-2 A (screen policy): an "empty" LXMF with the marker
/// `fields[0xFD]={"min:noss": <bool>}`. Title/content are empty. `no_screenshot`
/// = the current state of the sender's toggle A (true = ask for FLAG_SECURE,
/// false = remove it). Sent on chat opening + on each toggle flip; the receiver
/// persists it per conversation. Verified-only on receive (SEC-5 strip).
pub fn build_screen_policy(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    no_screenshot: bool,
    no_forward: bool,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        noss: Some(no_screenshot),
        nofwd: Some(no_forward),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// MSGR-PROFILE (unit 16): an "empty" LXMF with the sender's micro-avatar
/// `fields[0xFD]={"min:avatar": <webp bytes>}`. Title/content are empty.
/// Sent on chat opening (mirror of [`build_screen_policy`]); an `avatar` longer than
/// [`MAX_AVATAR_BYTES`] is NOT subject to truncation — such a call makes no sense, so
/// the bytes simply will not enter the packet (see `encode_payload`), and the recipient
/// will see an empty meta-LXMF. The sending side must keep within the limit itself.
pub fn build_avatar(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    avatar: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        avatar: Some(avatar),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// TASK-619: an "empty" LXMF with the sender's profile
/// `fields[0xFD]={"min:profile": <bytes>}`. Title/content are empty. A
/// `profile` longer than [`MAX_PROFILE_BYTES`] does not enter the packet
/// (see `encode_payload`); the sender fits it itself.
pub fn build_profile(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    profile: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        profile: Some(profile),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// TASK-402: an "empty" LXMF with the version of the sender's full profile
/// photo, `fields[0xFD]={"min:photo": hash ‖ size}`; size `0` tells the
/// photo is gone. Sent to a contact over the pair beside its profile.
pub fn build_photo(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    photo: crate::PhotoVersion,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        photo: Some(photo),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// SCRSEC-2 notification: an "empty" LXMF with the marker
/// `fields[0xFD]={"min:ss_taken": true}` (mirror of [`build_typing`]).
/// Title/content are empty. Sent when the sender took a screenshot of the chat
/// with the recipient (only while the screen is unlocked). Verified-only.
pub fn build_screenshot_taken(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        ss_taken: true,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-leave-wire: an empty meta message from a member to the owner —
/// `fields[0xFD]={"min:rost_leave": roster_id_hex}`. The recipient validates
/// that the sender really is a member of this roster, and removes it.
/// SEC-5 (`from_parsed`) zeroes `roster_leave` when !verified.
pub fn build_roster_leave(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    roster_id_hex: &str,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        roster_leave_hex: Some(roster_id_hex),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// `ONBOARD-3` join-wire: an empty meta message from the one who joined by link to the
/// owner of the roster — `fields[0xFD]={"min:channel": roster_id_hex,
/// "min:rost_join": invite_sig}`. The owner reassembles the signed payload
/// of the invite from its own roster row, verifies the signature and adds
/// the sender to `roster_members` — until then the sender is not in the post fan-out at all.
///
/// `invite_sig` — the last [`ROSTER_JOIN_SIG_LEN`] bytes of the invite blob
/// (`min_store::roster_invite::RosterInvite::invite_sig`). SEC-5
/// (`from_parsed`) zeroes `roster_join_sig` when !verified.
pub fn build_roster_join(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    roster_id_hex: &str,
    invite_sig: &[u8; ROSTER_JOIN_SIG_LEN],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        channel_id_hex: Some(roster_id_hex),
        roster_join_sig: Some(invite_sig),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-remove-wire: an empty meta message from the owner to each remaining
/// member — `fields[0xFD]={"min:rost_rem_r": roster_id_hex,
/// "min:rost_rem_m": member_identity_hex}`. Receiver: if member == me →
/// delete the whole roster locally (I was excluded); otherwise → remove the member
/// from its copy. SEC-5 zeroes `roster_remove` when !verified.
pub fn build_roster_remove(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    roster_id_hex: &str,
    member_identity_hex: &str,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        roster_remove: Some((roster_id_hex, member_identity_hex)),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: an empty meta message from a roster
/// owner to a known contact, `fields[0xFD]={"min:rost_inv": invite_blob}`.
/// `invite_blob` is the output of `min_store::roster_invite::sign_invite`
/// (`MRI1`), the very object a QR code or share link carries; only the
/// delivery differs. The receiver runs `parse_invite` and asks the user
/// (accept goes through `NodeApi::roster_accept`, as for a QR invite). SEC-5
/// nulls `roster_invite_blob` for an unverified sender. The node sends it only
/// inside a secure-MLS session (`PQ-BODY-1`), never opportunistically.
pub fn build_roster_invite(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    invite_blob: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        roster_invite_blob: Some(invite_blob),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F3: KeyPackage request — an empty meta message from the owner to a future
/// group member. `fields[0xFD]={"min:kp_req": true}`. Title/content are empty.
/// The recipient answers with [`build_kp_response`] carrying its fresh KeyPackage
/// (`Identity::keypackage()`). The pending-invite state (TTL 1h) lives in F4 at
/// the node.rs level, not part of the wire codec.
pub fn build_kp_request(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        kp_request: true,
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F4: MLS Welcome — an empty meta message from the owner to a new member
/// after a successful `Session::add_member`. `fields[0xFD]={"min:mls_welcome":
/// <welcome_bytes>}`. `welcome_bytes` = `tls_serialize_detached` of the
/// `MlsMessageOut` (Welcome). Title/content are empty.
///
/// `GROUP-SIZE-CEILING-IS-SILENT`: a Welcome past [`MAX_WELCOME_BYTES`] is
/// **refused**, not quietly dropped. The cap used to live in the encoder,
/// which filtered the field out and handed back a valid, empty meta-LXMF —
/// indistinguishable, from the caller's side, from an invite that went out.
///
/// GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the Welcome names its owner inside
/// its own GroupContext (owner binding `0xFF4D`), so this plain form is what
/// every carrier sends — the owner, a relaying member, a retry. Nothing on
/// the wire around the Welcome says who owns the group.
pub fn build_mls_welcome(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    welcome_bytes: &[u8],
) -> Result<Vec<u8>, GroupMetaTooLarge> {
    check_welcome_len(welcome_bytes)?;
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        mls_welcome: Some(welcome_bytes),
        ..Default::default()
    });
    Ok(assemble_signed_wire(source, destination_hash, &payload))
}

/// `GROUP-SIZE-CEILING-IS-SILENT`: the one place a Welcome is measured
/// against the field that has to carry it. Every builder that writes
/// `min:mls_welcome` — plain, relay, add-burst — comes through here, so the
/// rule has a single owner instead of one copy per encode site.
///
/// The cap is [`MAX_WELCOME_CARRIED_BYTES`], not [`MAX_WELCOME_BYTES`], and
/// that is not the sender being lax. A Welcome never fits one packet: the
/// smallest one measured is 935 B against a 475 B originator budget
/// (`wire_group_meta_budget.rs::welcome_and_commit_never_fit_one_packet`),
/// so every Welcome this builder produces already leaves segmented or over a
/// Resource. The single-packet cap is a receive-side rule about what one
/// cheap packet may ask us to allocate, and there is no send path it fits.
fn check_welcome_len(welcome_bytes: &[u8]) -> Result<(), GroupMetaTooLarge> {
    if (welcome_bytes.len() as u64) > MAX_WELCOME_CARRIED_BYTES {
        return Err(GroupMetaTooLarge::Welcome {
            len: welcome_bytes.len(),
            cap: MAX_WELCOME_CARRIED_BYTES,
        });
    }
    Ok(())
}

/// Mirror of [`check_welcome_len`] for `min:mls_commit`.
fn check_commit_len(commit_bytes: &[u8]) -> Result<(), GroupMetaTooLarge> {
    if (commit_bytes.len() as u64) > MAX_COMMIT_CARRIED_BYTES {
        return Err(GroupMetaTooLarge::Commit {
            len: commit_bytes.len(),
            cap: MAX_COMMIT_CARRIED_BYTES,
        });
    }
    Ok(())
}

/// GROUP-FS F6 S4: Welcome-relay payload — the owner sends existing members
/// a pair `(target_dest_hash, welcome_bytes)`. The recipient (a current-epoch
/// member of the same group) optionally forwards `min:mls_welcome` to
/// `target_dest_hash` (HIT-only by path_table). Forge protection —
/// the relay receiver validates group membership via peek_group_id
/// inside welcome_bytes. `fields[0xFD]={"min:mls_welcome_relay": [target,
/// welcome]}`. Title/content are empty. Cap [`MAX_WELCOME_BYTES`] on the
/// welcome (the target's length is guaranteed by the type).
///
/// WELCOME-RELAY-BUILDERS-ORPHANED: 0 production calls (decision
/// 2026-09-15, option a) — used only to synthesize a test envelope
/// `min:mls_welcome_relay`, which checks the recipient's logic.
/// `test-utils` gives `crates/min-node/tests/*` access outside `cfg(test)` of this crate.
#[cfg(any(test, feature = "test-utils"))]
pub fn build_mls_welcome_relay(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_dest_hash: &[u8; DESTINATION_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
    forwarders: &WelcomeForwarders,
) -> Result<Vec<u8>, GroupMetaTooLarge> {
    build_mls_welcome_relay_inner(
        source,
        destination_hash,
        timestamp,
        target_dest_hash,
        welcome_bytes,
        group_id,
        forwarders,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_mls_welcome_relay_inner(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_dest_hash: &[u8; DESTINATION_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
    forwarders: &WelcomeForwarders,
    commit_bytes: Option<&[u8]>,
) -> Result<Vec<u8>, GroupMetaTooLarge> {
    check_welcome_len(welcome_bytes)?;
    if let Some(commit) = commit_bytes {
        check_commit_len(commit)?;
    }
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        mls_commit: commit_bytes,
        welcome_relay: Some((target_dest_hash, welcome_bytes, group_id, forwarders)),
        ..Default::default()
    });
    Ok(assemble_signed_wire(source, destination_hash, &payload))
}

/// `GROUP-BURST-SORTS-RECIPIENTS`: the single packet of an add-member burst. The same
/// `min:mls_welcome_relay` as `build_mls_welcome_relay` (test-only), but
/// in one LXMF with `min:mls_commit` — and it is addressed to **all** recipients
/// of the burst, including the newcomer himself (`target_dest_hash` = his address).
///
/// The point: while the newcomer was receiving `min:mls_welcome`, and each old member
/// `min:mls_commit` + `min:mls_welcome_relay`, the relay on the path sorted recipients
/// by the number of packets (1 against 2) and by their lengths. The same payload to all
/// recipients makes both quantities equal.
///
/// The recipient tells its role by `target_dest_hash`: if it is mine ⇒ the Welcome
/// is addressed to me (join; the commit is ignored — it is already counted in the welcome);
/// otherwise ⇒ I am an old member (apply the commit + forward the welcome to the target).
///
/// GROUP-BURST-ANCHOR-FROM-RATCHET-TREE: the burst carries no owner field; the
/// newcomer reads the owner from the binding inside the Welcome.
///
/// TASK-234: `forwarders` names the members who forward the Welcome to the
/// newcomer; the rest only apply the Commit.
#[allow(clippy::too_many_arguments)]
pub fn build_mls_add_burst(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    target_dest_hash: &[u8; DESTINATION_LEN],
    welcome_bytes: &[u8],
    group_id: &[u8],
    commit_bytes: &[u8],
    forwarders: &WelcomeForwarders,
) -> Result<Vec<u8>, GroupMetaTooLarge> {
    build_mls_welcome_relay_inner(
        source,
        destination_hash,
        timestamp,
        target_dest_hash,
        welcome_bytes,
        group_id,
        forwarders,
        Some(commit_bytes),
    )
}

/// GROUP-FS F6: MLS Commit — an empty meta message from the owner/admin to each
/// existing member after a successful `Session::add_member` /
/// `Session::remove_member_by_identity`. The fan-out caller calls it
/// per member (HIT-only by path_table). `fields[0xFD]={"min:mls_commit":
/// <commit_bytes>}`. `commit_bytes` = `tls_serialize_detached` of the
/// `MlsMessageOut` (Commit). Title/content are empty.
///
/// `GROUP-SIZE-CEILING-IS-SILENT`: a Commit past [`MAX_COMMIT_BYTES`] is
/// **refused**, not quietly dropped. A missing Commit costs more than a
/// missing Welcome: it rides to every existing member on Add/Remove/Update,
/// so losing it splits the group across epochs instead of leaving one
/// newcomer out.
pub fn build_mls_commit(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    commit_bytes: &[u8],
) -> Result<Vec<u8>, GroupMetaTooLarge> {
    check_commit_len(commit_bytes)?;
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        mls_commit: Some(commit_bytes),
        ..Default::default()
    });
    Ok(assemble_signed_wire(source, destination_hash, &payload))
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: one fragment of an opaque
/// split of a larger, already-signed `min:` message (Welcome/
/// Commit/burst), made on the send side of node.rs when its wire length
/// exceeds the honest originator budget (`min_packet::mtu::ORIGINATOR_WIRE_MAX`
/// = 499 B on MTU 500). `chunk` — an opaque piece of the original signed wire;
/// `blob_id` groups the fragments of one split, `index`/`total` set the
/// order and completeness. Empty content/title (mirror of the other meta messages).
/// `fields[0xFD]={"min:group_meta_frag": [blob_id, index, total, chunk]}`.
/// The receiver (node.rs `handle_incoming_group_meta`) buffers by
/// `(source, blob_id)`, and once it has `total` pieces it concatenates the chunks
/// into the original signed wire and runs it again through `parse`/`verify` +
/// the dispatcher, so the receive path itself for Welcome/Commit/burst
/// does not change at all.
pub fn build_group_meta_frag(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    blob_id: &[u8; GROUP_META_FRAG_ID_LEN],
    index: u16,
    total: u16,
    chunk: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        group_meta_frag: Some((blob_id, index, total, chunk)),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F5: MLS application message — an empty meta message to ONE member of the
/// group (the fan-out caller calls it per member). `fields[0xFD]=
/// {"min:mls_app_msg": [<group_id>, <ciphertext>]}`. `ciphertext` =
/// `Session::encrypt(plaintext)` → `tls_serialize_detached` of the MLS
/// `PrivateMessage` (`MlsMessageOut`). Title/content are empty — the plaintext
/// travels INSIDE the ciphertext. Caps [`MAX_GROUP_ID_BYTES`]/
/// [`MAX_GROUP_MSG_BYTES`]: an invalid pair is not written here — but
/// there is no silence any more: the caller in min-node checks the length before sending and
/// returns an
/// honest `Failed` (`09bd54b`). Cutting large payloads —
/// the carry `GROUP-WIRE-RESOURCE-CUT`.
pub fn build_mls_app_msg(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    group_id: &[u8],
    ciphertext: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        group_msg: Some((group_id, ciphertext)),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F8 S2: the hint "X has left the group" — an empty meta message from the
/// leaving member to ONE remaining member (the fan-out caller calls it
/// per member, mirror of F5 `build_mls_app_msg`). `fields[0xFD]=
/// {"min:mls_left": <group_id_bytes>}`. Title/content are empty.
/// Cap [`MAX_GROUP_ID_BYTES`]; exceeding it or an empty one ⇒ silently NOT written
/// (forward-compat). A UI hint — NOT an MLS Commit (see `MIN_MLS_LEFT_KEY`).
pub fn build_mls_left(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    group_id: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        mls_left: Some(group_id),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F9 S3: the hint "you have been removed from the group" — the owner sends it to the
/// removed
/// single addressee. `fields[0xFD]={"min:mls_kicked": <group_id_bytes>}`.
/// Title/content are empty. Cap [`MAX_GROUP_ID_BYTES`]; exceeding it or an empty one ⇒
/// silently NOT written. The receiver marks `previous_membership=true`
/// and drops the local entry (see `MIN_MLS_KICKED_KEY`).
pub fn build_mls_kicked(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    group_id: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        mls_kicked: Some(group_id),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-ROLES S6c: signed admin block — the owner/admin sends it to each group member
/// (the fan-out caller per member, mirror of `build_mls_kicked`). `fields[0xFD]=
/// {"min:member_block": [<group_id>, <target_dest_hash>, <blocked bool>]}`.
/// Title/content are empty. `blocked` — `true`=block, `false`=unblock. An empty or
/// oversize `group_id` ⇒ silently NOT written (forward-compat; the target is guaranteed by
/// the type). The receiver authorizes (actor = `source_hash`, `can(actor, Kick, target)`)
/// + LWW by the signed ts, otherwise drops.
pub fn build_member_block(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    group_id: &[u8],
    target_dest_hash: &[u8; DESTINATION_LEN],
    blocked: bool,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        member_block: Some((group_id, target_dest_hash, blocked)),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// `GROUP-CONTROL-NO-APPLY-ACK`: a member confirms it decrypted and applied
/// a Welcome/Commit, unicast to `destination_hash` — whoever delivered that
/// Welcome/Commit (not the group owner separately, not the whole group).
/// `fields[0xFD]={"min:group_ack": [group_id, epoch]}`; title and content
/// are empty. It carries exactly `applied, epoch=N` — nothing else (privacy
/// review 2026-09-14). An empty or oversize group id is silently not
/// written (a sender bug), the same way the other group meta builders drop
/// malformed input.
pub fn build_group_ack(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    group_id: &[u8],
    epoch: u64,
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        group_ack: Some((group_id, epoch)),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F10 S4: invite acceptance — the scanner sends the inviter a 32-byte token
/// from the `min://invite` QR code. `fields[0xFD]={"min:qr_invite": <token>}`.
/// Title/content are empty. A token length ≠ [`QR_INVITE_TOKEN_LEN`] ⇒ silently NOT
/// written (a sender bug, not a silent crash). The inviter (handler in `node.rs`)
/// validates the token against the pending table; on a match — an atomic consume +
/// trigger AddGroupMember(source_hash) via the usual kp_req flow.
pub fn build_qr_invite(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    token: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        qr_invite_token: Some(token),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// TASK-361: a pair-report request — `fields[0xFD]={"min:diag_pair": <code>}`,
/// title/content empty. A code length ≠ [`DIAG_PAIR_CODE_LEN`] ⇒ silently NOT
/// written (see `encode_payload`).
pub fn build_diag_pair(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    code: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        diag_pair: Some(code),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}

/// GROUP-FS F3: KeyPackage response — an empty meta message from the future member in
/// reply to [`build_kp_request`]. `fields[0xFD]={"min:kp_resp": <kp_bytes>}`.
/// `kp_bytes` = `Identity::keypackage()` (tls_serialize_detached). Cap
/// [`MAX_KP_RESP_BYTES`]: a larger KP is silently NOT written (the sender must
/// use Resource-over-Link for large ones, like attachments R4b).
pub fn build_kp_response(
    source: &PrivateIdentity,
    destination_hash: [u8; DESTINATION_LEN],
    timestamp: f64,
    kp_bytes: &[u8],
) -> Vec<u8> {
    let payload = encode_payload(EncodePayloadArgs {
        timestamp,
        kp_response: Some(kp_bytes),
        ..Default::default()
    });
    assemble_signed_wire(source, destination_hash, &payload)
}
