// SPDX-License-Identifier: Apache-2.0
//! Payload encoding: arguments, staging of meta keys, writing.

#[allow(unused_imports)]
use crate::*;

/// The `min:mls_welcome_relay` field: target, Welcome, group id and, since
/// TASK-234, the members named to forward it.
pub(crate) type WelcomeRelayArg<'a> = (
    &'a [u8; DESTINATION_LEN],
    &'a [u8],
    &'a [u8],
    &'a WelcomeForwarders,
);

/// msgpack encoding of `[timestamp_f64, title_bin, content_bin, fields_map]`.
/// Used both for signed_part and for the wire payload — identical bytes.
/// `fields` = `{}` (no Min fields) or `{0xFD: <meta>}` where `meta` is
/// **a fixed key order `min:ttl_s` → `min:reply`** (umsgpack
/// preserves dict order; the golden must match byte-exact, so the
/// order is deterministic and does NOT depend on the presence of ttl). ttl-only ⇒
/// byte-identical to E2 (regression). Byte-exact vs `RNS.vendor.umsgpack`
/// (golden `lxmf_fields_compat`).
/// Named arguments for [`encode_payload`] (RORO). All fields except
/// `timestamp`/`title`/`content` are optional and default to "off"
/// (`None`/`false`/`&[]`), so each `build_*` specifies only the
/// relevant fields: `EncodePayloadArgs { timestamp, content, mls_commit:
/// Some(..), ..Default::default() }`. This replaces the former 26 positional
/// parameters — it eliminates the class of errors "swapping an adjacent `Option<>`".
#[derive(Default)]
pub(crate) struct EncodePayloadArgs<'a> {
    pub(crate) timestamp: f64,
    pub(crate) title: &'a [u8],
    pub(crate) content: &'a [u8],
    pub(crate) ttl_secs: Option<u32>,
    pub(crate) reply_quote: Option<&'a str>,
    /// TASK-433: the message this one replies to.
    pub(crate) reply_to: Option<ReplyTarget>,
    pub(crate) image: Option<(&'a str, &'a [u8])>,
    pub(crate) files: &'a [(String, Vec<u8>)],
    pub(crate) read_to: Option<f64>,
    pub(crate) reaction: Option<(f64, &'a str)>,
    pub(crate) channel_id_hex: Option<&'a str>,
    pub(crate) edit_meta: Option<(f64, &'a str)>,
    pub(crate) delete_target_ts: Option<f64>,
    pub(crate) delete_received_ts: Option<f64>,
    pub(crate) relayed_from_hex: Option<&'a str>,
    pub(crate) typing: bool,
    pub(crate) roster_leave_hex: Option<&'a str>,
    pub(crate) roster_remove: Option<(&'a str, &'a str)>,
    /// `ONBOARD-3`: the owner's signature from the invite blob. Travels as a pair with
    /// `channel_id_hex` (roster_id) — without it the receiver does not know which
    /// roster is being asked about, and the field is ignored.
    pub(crate) roster_join_sig: Option<&'a [u8; ROSTER_JOIN_SIG_LEN]>,
    pub(crate) kp_request: bool,
    pub(crate) kp_response: Option<&'a [u8]>,
    pub(crate) mls_welcome: Option<&'a [u8]>,
    pub(crate) mls_commit: Option<&'a [u8]>,
    pub(crate) group_msg: Option<(&'a [u8], &'a [u8])>,
    pub(crate) welcome_relay: Option<WelcomeRelayArg<'a>>,
    pub(crate) mls_left: Option<&'a [u8]>,
    pub(crate) mls_kicked: Option<&'a [u8]>,
    pub(crate) qr_invite_token: Option<&'a [u8]>,
    /// TASK-361: the pair-report code (`min:diag_pair`).
    pub(crate) diag_pair: Option<&'a [u8]>,
    pub(crate) noss: Option<bool>,
    /// FWD-POLICY: the second flag of the same policy message (see `MIN_NOFWD_KEY`).
    pub(crate) nofwd: Option<bool>,
    /// MSGR-PROFILE: micro-avatar (WebP, ≤ [`MAX_AVATAR_BYTES`]).
    pub(crate) avatar: Option<&'a [u8]>,
    /// TASK-619: the profile blob (≤ [`MAX_PROFILE_BYTES`]).
    pub(crate) profile: Option<&'a [u8]>,
    /// TASK-402: the full photo's version (`min:photo`).
    pub(crate) photo: Option<crate::PhotoVersion>,
    pub(crate) ss_taken: bool,
    /// GROUP-ROLES S6c: `(group_id, target_dest_hash, blocked)`.
    pub(crate) member_block: Option<(&'a [u8], &'a [u8; DESTINATION_LEN], bool)>,
    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: `(blob_id, index, total,
    /// chunk)` — one fragment of a split.
    pub(crate) group_meta_frag: Option<(&'a [u8; GROUP_META_FRAG_ID_LEN], u16, u16, &'a [u8])>,
    /// `META-PADDING-POLICY`: how many bytes of padding to put into
    /// [`MIN_PAD_KEY`]. `0` ⇒ the key is absent altogether, and the payload bytes are
    /// byte-identical to before (all goldens depend on this).
    pub(crate) pad_len: usize,
    /// MSGR-DELIVERY: delivery confirmation — the hash of the message being confirmed.
    pub(crate) delivery_ack: Option<&'a [u8; DELIVERY_ACK_LEN]>,
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: invite blob (`MRI1`) a roster
    /// owner pushes to a known contact instead of a QR code or share link.
    pub(crate) roster_invite_blob: Option<&'a [u8]>,
    /// `GROUP-CONTROL-NO-APPLY-ACK`: `(group_id, epoch)` — a member's
    /// confirmation that it applied a Welcome/Commit.
    pub(crate) group_ack: Option<(&'a [u8], u64)>,
    /// TASK-170 §5: the encoded value of `min:group_catchup`, checked by
    /// [`crate::GroupCatchup::encode`].
    pub(crate) group_catchup: Option<&'a [u8]>,
    /// TASK-220: the encoded value of `min:group_nack`, checked by
    /// [`crate::GroupNack::encode`].
    pub(crate) group_nack: Option<&'a [u8]>,
    /// TASK-332: the encoded value of `min:file`, from
    /// [`crate::FileRef::encode`].
    pub(crate) file_ref: Option<&'a [u8]>,
    /// TASK-332: the one `files` entry is a voice note (`min:voice`).
    pub(crate) voice: bool,
    /// TASK-338: the file this message says was downloaded (`min:file_got`).
    pub(crate) file_got: Option<&'a [u8; FILE_REF_ID_LEN]>,
    /// TASK-426: the voice notes this message says were heard (`min:heard`).
    pub(crate) heard: &'a [f64],
    /// TASK-686: the features the receiver must know to understand this
    /// message (`min:need`). No builder of this build sets it.
    pub(crate) need: &'a [&'a str],
}

/// The value of a meta key `fields[0xFD]` in staged form.
///
/// The inventory of forms is taken from the former write section and covers it without remainder:
/// scalars plus array keys (`mls_app_msg` is a pair;
/// `mls_welcome_relay`, `member_block` are triples).
pub(crate) enum MetaVal<'a> {
    Uint(u64),
    F64(f64),
    Str(&'a str),
    Bool(bool),
    Bin(&'a [u8]),
    /// Allocates only for the four array keys.
    Arr(Vec<MetaVal<'a>>),
}

/// Write out one meta value. The writers are the same as at each site:
/// strings — `write_str` (fixstr, NOT `write_bin`), binary — `write_bin`,
/// integers — minimal uint.
pub(crate) fn write_meta_val(buf: &mut Vec<u8>, val: &MetaVal) {
    match val {
        MetaVal::Uint(v) => rmp::encode::write_uint(buf, *v)
            .map(|_| ())
            .expect("write uint"),
        MetaVal::F64(v) => rmp::encode::write_f64(buf, *v).expect("write f64"),
        MetaVal::Str(v) => rmp::encode::write_str(buf, v).expect("write str"),
        MetaVal::Bool(v) => rmp::encode::write_bool(buf, *v).expect("write bool"),
        MetaVal::Bin(v) => rmp::encode::write_bin(buf, v).expect("write bin"),
        MetaVal::Arr(items) => {
            rmp::encode::write_array_len(buf, items.len() as u32).expect("write_array_len");
            for it in items {
                write_meta_val(buf, it);
            }
        }
    }
}

pub(crate) fn encode_payload(args: EncodePayloadArgs) -> Vec<u8> {
    let EncodePayloadArgs {
        timestamp,
        title,
        content,
        ttl_secs,
        reply_quote,
        reply_to,
        image,
        files,
        read_to,
        reaction,
        channel_id_hex,
        edit_meta,
        delete_target_ts,
        delete_received_ts,
        relayed_from_hex,
        typing,
        roster_leave_hex,
        roster_remove,
        roster_join_sig,
        kp_request,
        kp_response,
        mls_welcome,
        mls_commit,
        group_msg,
        welcome_relay,
        mls_left,
        mls_kicked,
        qr_invite_token,
        diag_pair,
        noss,
        nofwd,
        avatar,
        profile,
        photo,
        ss_taken,
        member_block,
        delivery_ack,
        group_meta_frag,
        roster_invite_blob,
        group_ack,
        group_catchup,
        group_nack,
        file_ref,
        voice,
        file_got,
        heard,
        need,
        pad_len,
    } = args;
    let mut buf = Vec::new();
    rmp::encode::write_array_len(&mut buf, 4).expect("write_array_len");
    rmp::encode::write_f64(&mut buf, timestamp).expect("write_f64");
    rmp::encode::write_bin(&mut buf, title).expect("write_bin title");
    rmp::encode::write_bin(&mut buf, content).expect("write_bin content");

    let ttl = ttl_secs.filter(|&t| t > 0);
    // char-safe cap (we do NOT break UTF-8); empty after trim/cap ⇒ no key.
    let reply: Option<String> = reply_quote.and_then(|s| {
        let capped: String = s.chars().take(MAX_REPLY_CHARS).collect();
        (!capped.is_empty()).then_some(capped)
    });
    // MSGR-REACT: char-safe cap of the emoji; target_ts must be finite.
    // IMPORTANT: an empty emoji is OK (unreact) — so we do not filter by len.
    let react: Option<(f64, String)> = reaction.and_then(|(t, e)| {
        t.is_finite().then(|| {
            let capped: String = e.chars().take(MAX_REACT_EMOJI_CHARS).collect();
            (t, capped)
        })
    });

    // MSGR-CHANNEL: cap the length to ROSTER_ID_HEX_LEN; a non-hex character
    // ⇒ the channel label is dropped (forward-compat — do NOT abort the encode).
    let channel: Option<&str> = channel_id_hex
        .filter(|s| s.len() == ROSTER_ID_HEX_LEN && s.chars().all(|c| c.is_ascii_hexdigit()));
    // MSGR-EDITDEL: edit pair (target_ts finite + content within cap).
    let edit: Option<(f64, &str)> = edit_meta.and_then(|(t, c)| {
        if !t.is_finite() {
            return None;
        }
        if (c.len() as u64) > MAX_EDIT_CONTENT_BYTES {
            return None;
        }
        Some((t, c))
    });
    let delete: Option<f64> = delete_target_ts.filter(|t| t.is_finite());
    let delete_received: Option<f64> = delete_received_ts.filter(|t| t.is_finite());
    // MSGR-GROUP G-S1: rel_from is capped to REL_FROM_HEX_LEN ASCII hex.
    let rel_from: Option<&str> = relayed_from_hex
        .filter(|s| s.len() == REL_FROM_HEX_LEN && s.chars().all(|c| c.is_ascii_hexdigit()));
    // GROUP-leave-wire: roster_id_hex (32 chars). Invalid ⇒ silently dropped.
    let rost_leave: Option<&str> = roster_leave_hex
        .filter(|s| s.len() == ROSTER_ID_HEX_LEN && s.chars().all(|c| c.is_ascii_hexdigit()));
    // GROUP-remove-wire: pair (roster_id_hex, member_identity_hex).
    // Atomic: both keys are valid or neither (regression-safe).
    let rost_remove: Option<(&str, &str)> = roster_remove.and_then(|(r, m)| {
        let r_ok = r.len() == ROSTER_ID_HEX_LEN && r.chars().all(|c| c.is_ascii_hexdigit());
        let m_ok = m.len() == MEMBER_IDENTITY_HEX_LEN && m.chars().all(|c| c.is_ascii_hexdigit());
        (r_ok && m_ok).then_some((r, m))
    });
    // GROUP-FS F3: kp_response — cap at encode (mirror of the cap at decode).
    // An oversized KP ⇒ the field is silently not written (the sender path for
    // large KPs must use Resource-over-Link, not custom meta).
    let kp_resp: Option<&[u8]> = kp_response.filter(|b| (b.len() as u64) <= MAX_KP_RESP_BYTES);
    // GROUP-FS F4 / F6: mls_welcome and mls_commit are written as given.
    // `GROUP-SIZE-CEILING-IS-SILENT`: the size cap used to sit HERE and cut the
    // field silently — the sender got a valid empty meta-LXMF and could not
    // tell it from a sent invitation. Now the length is measured by the single
    // owner of the rule (`check_welcome_len`/`check_commit_len`
    // in `build.rs`), and an overrun is a named refusal, not silence.
    let welcome: Option<&[u8]> = mls_welcome;
    let commit: Option<&[u8]> = mls_commit;
    // GROUP-FS F5: group_msg — both halves of the pair are validated atomically
    // (gid≤MAX_GROUP_ID_BYTES, ct≤MAX_GROUP_MSG_BYTES). An invalid pair ⇒
    // the field is silently NOT written (the caller gets a send error at the
    // node_loop send-path stage: an over-long gid = a ratchet bug, not a silent
    // wire degradation; such a case is not expected).
    let app_msg: Option<(&[u8], &[u8])> = group_msg.filter(|(gid, ct)| {
        (gid.len() as u64) <= MAX_GROUP_ID_BYTES
            && !gid.is_empty()
            && (ct.len() as u64) <= MAX_GROUP_MSG_BYTES
            && !ct.is_empty()
    });
    // GROUP-FS F6 S4: welcome_relay — an atomic triple (target+welcome+
    // group_id). target's length is guaranteed by the type; group_id cap
    // MAX_GROUP_ID_BYTES; an empty gid ⇒ invalid. This predicate no longer decides
    // the length of the welcome (`GROUP-SIZE-CEILING-IS-SILENT`): `check_welcome_len`
    // measures it and answers with a refusal, not a cut field.
    let relay: Option<WelcomeRelayArg<'_>> = welcome_relay.filter(|(_, w, g, _)| {
        !w.is_empty() && (g.len() as u64) <= MAX_GROUP_ID_BYTES && !g.is_empty()
    });
    // GROUP-FS F8 S2: mls_left — raw group_id bytes, cap MAX_GROUP_ID_BYTES,
    // non-empty. Invalid ⇒ silently NOT written (forward-compat).
    let left: Option<&[u8]> =
        mls_left.filter(|g| !g.is_empty() && (g.len() as u64) <= MAX_GROUP_ID_BYTES);
    // GROUP-FS F9 S3: mls_kicked — raw group_id bytes (the mirror of mls_left,
    // from the owner to the removed member). Cap MAX_GROUP_ID_BYTES, non-empty.
    let kicked: Option<&[u8]> =
        mls_kicked.filter(|g| !g.is_empty() && (g.len() as u64) <= MAX_GROUP_ID_BYTES);
    // GROUP-FS F10 S4: qr_invite_token — a fixed 32 bytes. Any other length ⇒
    // silently NOT written (a sender bug = wire degradation; not a hard crash).
    let qr_tok: Option<&[u8]> = qr_invite_token.filter(|t| t.len() == QR_INVITE_TOKEN_LEN);
    // TASK-361: the pair code has one length; any other is not written.
    let pair_code: Option<&[u8]> = diag_pair.filter(|c| c.len() == DIAG_PAIR_CODE_LEN);
    // GROUP-ROLES S6c: member_block — group_id non-empty ≤ MAX_GROUP_ID_BYTES
    // (target is guaranteed by the type; blocked is a bool). Invalid ⇒ silently NOT
    // written (forward-compat).
    let mb_chg: Option<(&[u8], &[u8; DESTINATION_LEN], bool)> =
        member_block.filter(|(g, _, _)| !g.is_empty() && (g.len() as u64) <= MAX_GROUP_ID_BYTES);
    // MSGR-PROFILE: the only meta field whose predicate was written twice —
    // in the counter and in the write block. Folded into a local, like the others.
    let av: Option<&[u8]> = avatar.filter(|a| a.len() <= MAX_AVATAR_BYTES);
    let prof: Option<&[u8]> = profile.filter(|p| p.len() <= MAX_PROFILE_BYTES);
    let photo_wire = photo.map(crate::PhotoVersion::to_bytes);
    // `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: chunk cap at encode
    // (mirror of the cap at decode) + structural validity (index<total,
    // total>=1, chunk non-empty) — the mirror of the decode-side gate.
    let frag: Option<(&[u8; GROUP_META_FRAG_ID_LEN], u16, u16, &[u8])> =
        group_meta_frag.filter(|(_, index, total, chunk)| {
            *total > 0
                && index < total
                && *total <= MAX_GROUP_META_FRAG_PARTS
                && !chunk.is_empty()
                && (chunk.len() as u64) <= MAX_GROUP_META_FRAG_CHUNK_BYTES
        });
    // `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: non-empty and capped on encode,
    // mirroring the cap on decode.
    let rost_invite: Option<&[u8]> =
        roster_invite_blob.filter(|b| !b.is_empty() && (b.len() as u64) <= MAX_ROSTER_INVITE_BYTES);
    // GROUP-CONTROL-NO-APPLY-ACK: group id non-empty and capped, mirroring
    // decode. `epoch` is any `u64` — no structural constraint to mirror.
    let group_ack: Option<(&[u8], u64)> =
        group_ack.filter(|(g, _)| !g.is_empty() && (g.len() as u64) <= MAX_GROUP_ID_BYTES);
    // Meta records are staged into a list IN THE SAME ORDER in which they were written
    // before, and the length is taken from it. Before that, each of the 32 extensions lived
    // in the function three times: a filter-local, a term in the sum over 29 members and the
    // write block. The sum had to match the number of actual records —
    // a manual invariant that is now guaranteed by construction.
    //
    // The order is a red line: it is fixed by golden bytes, and each key
    // was ADDED AT THE END so that the former combinations stay byte-identical.
    let mut meta: Vec<(&str, MetaVal)> = Vec::new();
    if let Some(t) = ttl {
        meta.push((MIN_TTL_KEY, MetaVal::Uint(u64::from(t))));
    }
    if let Some(r) = reply.as_deref() {
        meta.push((MIN_REPLY_KEY, MetaVal::Str(r)));
    }
    if let Some(rt) = read_to {
        meta.push((MIN_READ_TO_KEY, MetaVal::F64(rt)));
    }
    if let Some((rt, ref re)) = react {
        meta.push((MIN_REACT_TS_KEY, MetaVal::F64(rt)));
        meta.push((MIN_REACT_EMOJI_KEY, MetaVal::Str(re)));
    }
    if let Some(c) = channel {
        meta.push((MIN_CHANNEL_KEY, MetaVal::Str(c)));
    }
    if let Some((t, c)) = edit {
        meta.push((MIN_EDIT_TS_KEY, MetaVal::F64(t)));
        meta.push((MIN_EDIT_CONTENT_KEY, MetaVal::Str(c)));
    }
    if let Some(t) = delete {
        meta.push((MIN_DELETE_TS_KEY, MetaVal::F64(t)));
    }
    if let Some(t) = delete_received {
        meta.push((MIN_DELETE_RECEIVED_TS_KEY, MetaVal::F64(t)));
    }
    if let Some(r) = rel_from {
        meta.push((MIN_REL_FROM_KEY, MetaVal::Str(r)));
    }
    if typing {
        meta.push((MIN_TYPING_KEY, MetaVal::Bool(true)));
    }
    if let Some(r) = rost_leave {
        meta.push((MIN_ROST_LEAVE_KEY, MetaVal::Str(r)));
    }
    if let Some((r, m)) = rost_remove {
        meta.push((MIN_ROST_REM_R_KEY, MetaVal::Str(r)));
        meta.push((MIN_ROST_REM_M_KEY, MetaVal::Str(m)));
    }
    // `ONBOARD-3`: the join request is written ONLY together with a valid
    // channel label. A lone signature addresses zero rosters, and on receipt it
    // would look like a field that "simply did not work"; here it is not written at all
    // (mirror of the atomic pair rost_remove).
    if let (Some(sig), Some(_)) = (roster_join_sig, channel) {
        meta.push((MIN_ROST_JOIN_KEY, MetaVal::Bin(&sig[..])));
    }
    if kp_request {
        meta.push((MIN_KP_REQ_KEY, MetaVal::Bool(true)));
    }
    if let Some(kp) = kp_resp {
        meta.push((MIN_KP_RESP_KEY, MetaVal::Bin(kp)));
    }
    if let Some(w) = welcome {
        meta.push((MIN_MLS_WELCOME_KEY, MetaVal::Bin(w)));
    }
    if let Some((gid, ct)) = app_msg {
        meta.push((
            MIN_MLS_APP_MSG_KEY,
            MetaVal::Arr(vec![MetaVal::Bin(gid), MetaVal::Bin(ct)]),
        ));
    }
    if let Some(c) = commit {
        meta.push((MIN_MLS_COMMIT_KEY, MetaVal::Bin(c)));
    }
    let forwarders_packed: Option<Vec<u8>> = relay.map(|(_, _, _, f)| f.concat());
    if let (Some((target, w, g, _)), Some(packed)) = (relay, forwarders_packed.as_deref()) {
        meta.push((
            MIN_MLS_WELCOME_RELAY_KEY,
            MetaVal::Arr(vec![
                MetaVal::Bin(target),
                MetaVal::Bin(w),
                MetaVal::Bin(g),
                MetaVal::Bin(packed),
            ]),
        ));
    }
    if let Some(g) = left {
        meta.push((MIN_MLS_LEFT_KEY, MetaVal::Bin(g)));
    }
    if let Some(g) = kicked {
        meta.push((MIN_MLS_KICKED_KEY, MetaVal::Bin(g)));
    }
    if let Some(t) = qr_tok {
        meta.push((MIN_QR_INVITE_KEY, MetaVal::Bin(t)));
    }
    if let Some(c) = pair_code {
        meta.push((MIN_DIAG_PAIR_KEY, MetaVal::Bin(c)));
    }
    if let Some(b) = noss {
        meta.push((MIN_NOSS_KEY, MetaVal::Bool(b)));
    }
    if ss_taken {
        meta.push((MIN_SS_TAKEN_KEY, MetaVal::Bool(true)));
    }
    if let Some((g, target, blocked)) = mb_chg {
        meta.push((
            MIN_MEMBER_BLOCK_KEY,
            MetaVal::Arr(vec![
                MetaVal::Bin(g),
                MetaVal::Bin(target),
                MetaVal::Bool(blocked),
            ]),
        ));
    }
    if let Some(h) = delivery_ack {
        meta.push((MIN_ACK_KEY, MetaVal::Bin(h)));
    }
    if let Some(b) = nofwd {
        meta.push((MIN_NOFWD_KEY, MetaVal::Bool(b)));
    }
    if let Some(a) = av {
        meta.push((MIN_AVATAR_KEY, MetaVal::Bin(a)));
    }
    if let Some(p) = prof {
        meta.push((MIN_PROFILE_KEY, MetaVal::Bin(p)));
    }
    if let Some(v) = photo_wire.as_ref() {
        meta.push((MIN_PHOTO_KEY, MetaVal::Bin(v)));
    }
    if let Some((blob_id, index, total, chunk)) = frag {
        meta.push((
            MIN_GROUP_META_FRAG_KEY,
            MetaVal::Arr(vec![
                MetaVal::Bin(blob_id),
                MetaVal::Uint(u64::from(index)),
                MetaVal::Uint(u64::from(total)),
                MetaVal::Bin(chunk),
            ]),
        ));
    }
    if let Some(b) = rost_invite {
        meta.push((MIN_ROST_INVITE_KEY, MetaVal::Bin(b)));
    }
    if let Some((group_id, epoch)) = group_ack {
        meta.push((
            MIN_GROUP_ACK_KEY,
            MetaVal::Arr(vec![MetaVal::Bin(group_id), MetaVal::Uint(epoch)]),
        ));
    }
    if let Some(value) = group_catchup {
        meta.push((MIN_GROUP_CATCHUP_KEY, MetaVal::Bin(value)));
    }
    if let Some(value) = group_nack {
        meta.push((MIN_GROUP_NACK_KEY, MetaVal::Bin(value)));
    }
    if let Some(value) = file_ref {
        meta.push((MIN_FILE_KEY, MetaVal::Bin(value)));
    }
    if voice {
        meta.push((MIN_VOICE_KEY, MetaVal::Bool(true)));
    }
    if let Some(file_id) = file_got {
        meta.push((MIN_FILE_GOT_KEY, MetaVal::Bin(file_id)));
    }
    // TASK-426: written only as the decoder takes it — 1..=cap finite stamps.
    if (1..=MAX_HEARD_PER_RECEIPT).contains(&heard.len()) && heard.iter().all(|t| t.is_finite()) {
        meta.push((
            MIN_HEARD_KEY,
            MetaVal::Arr(heard.iter().map(|&t| MetaVal::F64(t)).collect()),
        ));
    }
    // TASK-433: a non-finite stamp names no message; the key is not written.
    match reply_to {
        Some(ReplyTarget::Sent(ts)) if ts.is_finite() => {
            meta.push((MIN_REPLY_SENT_TS_KEY, MetaVal::F64(ts)));
        }
        Some(ReplyTarget::Received(ts)) if ts.is_finite() => {
            meta.push((MIN_REPLY_RECEIVED_TS_KEY, MetaVal::F64(ts)));
        }
        _ => {}
    }
    // TASK-686: written as given, unlike the other keys' filters. A list the
    // decoder cannot read is "not understood" there, which is safe; a list
    // dropped here would send the message without its mark, and an older
    // receiver would apply what it cannot read.
    if !need.is_empty() {
        meta.push((
            MIN_NEED_KEY,
            MetaVal::Arr(need.iter().map(|&n| MetaVal::Str(n)).collect()),
        ));
    }
    // `META-PADDING-POLICY`: padding is the LAST key. Then a message without
    // padding is byte-identical to the former one, and no golden shifts.
    let padding = vec![0u8; pad_len];
    if pad_len > 0 {
        meta.push((MIN_PAD_KEY, MetaVal::Bin(&padding)));
    }

    let has_files = !files.is_empty();
    let has_image = image.is_some();
    // fields-map count = the present field ids (0x05/0x06/0xFD).
    let fields_count = u32::from(has_files) + u32::from(has_image) + u32::from(!meta.is_empty());
    rmp::encode::write_map_len(&mut buf, fields_count).expect("write_map_len fields");
    if fields_count == 0 {
        return buf; // byte-identical to the old build (regression-safe)
    }

    // Key order = ASCENDING field id (0x05 < 0x06 < 0xFD) —
    // determinism for the byte-exact golden. Field-id keys = minimal uint
    // (`write_uint`, umsgpack `cc <id>`); strings = `write_str` (fixstr,
    // NOT `write_bin`); the attachment binary = `write_bin` (advisor guard #1).
    if has_files {
        rmp::encode::write_uint(&mut buf, u64::from(FIELD_FILE_ATTACHMENTS))
            .expect("write 0x05 key");
        rmp::encode::write_array_len(&mut buf, files.len() as u32).expect("files arr");
        for (name, bytes) in files {
            rmp::encode::write_array_len(&mut buf, 2).expect("file pair");
            rmp::encode::write_str(&mut buf, name).expect("write filename");
            rmp::encode::write_bin(&mut buf, bytes).expect("write file bytes");
        }
    }
    if let Some((itype, idata)) = image {
        rmp::encode::write_uint(&mut buf, u64::from(FIELD_IMAGE)).expect("write 0x06 key");
        rmp::encode::write_array_len(&mut buf, 2).expect("image pair");
        rmp::encode::write_str(&mut buf, itype).expect("write image type");
        rmp::encode::write_bin(&mut buf, idata).expect("write image bytes");
    }
    if !meta.is_empty() {
        rmp::encode::write_uint(&mut buf, u64::from(FIELD_CUSTOM_META)).expect("write 0xFD key");
        rmp::encode::write_map_len(&mut buf, meta.len() as u32).expect("write_map_len meta");
        for (key, val) in &meta {
            rmp::encode::write_str(&mut buf, key).expect("write min:-key");
            write_meta_val(&mut buf, val);
        }
    }
    buf
}
