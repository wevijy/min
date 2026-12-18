// SPDX-License-Identifier: Apache-2.0
//! Parse the payload and extract Min extensions from `fields[0xFD]`.

use std::io::Cursor;

#[allow(unused_imports)]
use crate::*;

/// `GROUP-SIZE-CEILING-IS-SILENT`: which ceilings this parser offers to two
/// MLS control fields.
///
/// Not a constant, because the ceiling depends on the CARRIER, not on the field:
/// a single packet costs the sender one `encrypt`; fragment assembly and a
/// Resource over a Link are noticeably more expensive and are bounded by their own
/// receive ceilings. The other fields do not change the ceiling: they have no
/// carrier that pays for the entry.
#[derive(Clone, Copy)]
pub(crate) struct GroupMetaCaps {
    pub(crate) welcome: u64,
    pub(crate) commit: u64,
}

impl GroupMetaCaps {
    /// The message arrived as one ordinary packet — the DoS-resistance ceilings.
    pub(crate) const SINGLE_PACKET: Self = Self {
        welcome: MAX_WELCOME_BYTES,
        commit: MAX_COMMIT_BYTES,
    };
    /// The message was assembled by a carrier: fragment assembly `min:group_meta_frag` or
    /// a Resource over an established Link.
    pub(crate) const CARRIED: Self = Self {
        welcome: MAX_WELCOME_CARRIED_BYTES,
        commit: MAX_COMMIT_CARRIED_BYTES,
    };
}

/// Min extensions from `fields[0xFD]` (RORO, tolerant forward-compat).
#[derive(Default)]
pub(crate) struct MinFields {
    pub(crate) ttl_secs: Option<u32>,
    pub(crate) reply_quote: Option<String>,
    /// TASK-433: `min:reply_t` / `min:reply_r`.
    pub(crate) reply_to: Option<ReplyTarget>,
    pub(crate) image: Option<(String, Vec<u8>)>,
    pub(crate) files: Vec<(String, Vec<u8>)>,
    /// How many attachments the sender attached but the parser did not return.
    pub(crate) attachments_dropped: u32,
    /// MSGR-DELIVERY: the hash of the message being confirmed (`min:ack`).
    pub(crate) delivery_ack: Option<[u8; DELIVERY_ACK_LEN]>,
    pub(crate) read_to: Option<f64>,
    pub(crate) reaction: Option<ReactionRef>,
    pub(crate) channel_id: Option<String>,
    pub(crate) edit_ref: Option<EditRef>,
    pub(crate) delete_target_ts: Option<f64>,
    pub(crate) delete_received_ts: Option<f64>,
    pub(crate) relayed_from: Option<String>,
    pub(crate) typing: bool,
    pub(crate) roster_leave: Option<String>,
    pub(crate) roster_remove: Option<RosterRemoveRef>,
    /// `ONBOARD-3`: the owner's signature from the invite blob (`min:rost_join`).
    pub(crate) roster_join_sig: Option<[u8; ROSTER_JOIN_SIG_LEN]>,
    pub(crate) kp_request: bool,
    pub(crate) kp_response: Option<Vec<u8>>,
    pub(crate) mls_welcome: Option<Vec<u8>>,
    pub(crate) mls_commit: Option<Vec<u8>>,
    pub(crate) group_msg: Option<GroupMessageRef>,
    pub(crate) welcome_relay: Option<WelcomeRelayRef>,
    pub(crate) mls_left: Option<Vec<u8>>,
    pub(crate) mls_kicked: Option<Vec<u8>>,
    pub(crate) qr_invite_token: Option<Vec<u8>>,
    pub(crate) diag_pair: Option<[u8; DIAG_PAIR_CODE_LEN]>,
    pub(crate) noss: Option<bool>,
    pub(crate) nofwd: Option<bool>,
    pub(crate) avatar: Option<Vec<u8>>,
    pub(crate) profile: Option<Vec<u8>>,
    pub(crate) photo: Option<crate::PhotoVersion>,
    pub(crate) ss_taken: bool,
    pub(crate) member_block: Option<MemberBlockRef>,
    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: one fragment of a split
    /// (`min:group_meta_frag`).
    pub(crate) group_meta_frag: Option<GroupMetaFragRef>,
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: invite blob pushed by a roster
    /// owner (`min:rost_inv`).
    pub(crate) roster_invite_blob: Option<Vec<u8>>,
    /// `GROUP-CONTROL-NO-APPLY-ACK`: a member's confirmation that it applied
    /// a Welcome/Commit at some epoch (`min:group_ack`).
    pub(crate) group_ack: Option<GroupAckRef>,
    /// TASK-170 §5: `min:group_catchup`.
    pub(crate) group_catchup: Option<GroupCatchup>,
    /// TASK-220: `min:group_nack`.
    pub(crate) group_nack: Option<GroupNack>,
    /// TASK-332: `min:file`.
    pub(crate) file_ref: Option<FileRef>,
    /// TASK-332: `min:file` was on the wire but did not decode.
    pub(crate) file_ref_refused: bool,
    /// TASK-332: `min:voice`.
    pub(crate) voice: bool,
    /// TASK-338: `min:file_got`.
    pub(crate) file_got: Option<[u8; FILE_REF_ID_LEN]>,
    /// TASK-426: `min:heard`.
    pub(crate) heard: Vec<f64>,
    /// TASK-686: `min:need` names a feature this build does not know, or
    /// its value is malformed.
    pub(crate) not_understood: bool,
}

impl MinFields {
    /// TASK-686: what is left of a message this build does not understand:
    /// where it belongs (`min:channel`, `min:rel_from`) and how long it
    /// lives (`min:ttl_s`). Everything that changes other state (edits,
    /// deletes, reactions, receipts, memberships, group control) and every
    /// attachment is dropped here, at the one place every receive path
    /// parses through, so no consumer can apply a part of it.
    fn withheld(self) -> Self {
        Self {
            ttl_secs: self.ttl_secs,
            channel_id: self.channel_id,
            relayed_from: self.relayed_from,
            not_understood: true,
            ..Self::default()
        }
    }
}

/// Parsed payload (RORO — instead of a "very complex" tuple).
pub(crate) struct DecodedPayload {
    pub(crate) timestamp: f64,
    pub(crate) title: Vec<u8>,
    pub(crate) content: Vec<u8>,
    pub(crate) fields: MinFields,
    /// TASK-700: see [`crate::LxmfMessage::not_understood_meta`].
    pub(crate) not_understood_meta: bool,
}

/// Decoding of the msgpack payload `[timestamp, title, content, fields, …]`.
/// `fields` is parsed **tolerantly** (E2/MSGR-REPLY): we extract only
/// `0xFD → {"min:ttl_s":uint, "min:reply":str}`; foreign fields/types/bytes
/// ⇒ the corresponding field is `None`, but NOT an error (forward-compat: a foreign
/// LXMF client with FIELD_TELEMETRY and the like next to it must not break receipt).
/// The optional stamp (`[4]`) is ignored.
pub(crate) fn decode_payload(
    payload: &[u8],
    caps: GroupMetaCaps,
) -> Result<DecodedPayload, LxmfError> {
    let mut cursor = Cursor::new(payload);

    let array_len = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    if !(SIGNED_PAYLOAD_ARITY..=STAMPED_PAYLOAD_ARITY).contains(&array_len) {
        return Err(LxmfError::BadPayloadShape);
    }

    let timestamp = read_f64_flexible(&mut cursor)?;
    let title = read_bin_or_str(&mut cursor, MAX_TITLE_BYTES)?;
    let content = read_bin_or_str(&mut cursor, MAX_CONTENT_BYTES)?;
    // fields[0xFD] — Min extensions; everything else is skipped tolerantly.
    // stamp ([4]) is not read (we need only [3]).
    let fields = decode_min_fields(&mut cursor, caps);
    // TASK-686: a message this build does not understand gives up its body
    // too — the stub stands in for it.
    // TASK-700: a marked message with no body is meta; it has no place to
    // show the stub, so the receiver writes no row for it.
    let not_understood_meta = fields.not_understood
        && title.is_empty()
        && content.is_empty()
        && fields.image.is_none()
        && fields.files.is_empty()
        && fields.file_ref.is_none()
        && fields.attachments_dropped == 0;
    let (title, content, fields) = if fields.not_understood {
        (Vec::new(), Vec::new(), fields.withheld())
    } else {
        (title, content, fields)
    };
    Ok(DecodedPayload {
        timestamp,
        title,
        content,
        fields,
        not_understood_meta,
    })
}

/// Tolerantly extract Min fields from `fields[0xFD]` (element `[3]`). NEVER
/// an error — any deviation ⇒ the corresponding field is `None`. The outer
/// loop does not desync: the value of each entry is skipped by `skip_value`
/// over its byte span; parsing of `0xFD` is isolated
/// (a malformed `0xFD` ⇒ empty fields, not a parse failure).
pub(crate) fn decode_min_fields(cursor: &mut Cursor<&[u8]>, caps: GroupMetaCaps) -> MinFields {
    let mut out = MinFields::default();
    let Some(n) = peek_map_len(cursor) else {
        return out; // not a map ⇒ no fields (LXMF is always a map)
    };
    for _ in 0..n {
        // FIELD keys = int; a desync is unacceptable → return what we have.
        let Ok(key) = rmp::decode::read_int::<u64, _>(cursor) else {
            return out;
        };
        let start = cursor.position() as usize;
        if skip_value(cursor, 0).is_err() {
            return out;
        }
        let end = cursor.position() as usize;
        let Some(slice) = cursor.get_ref().get(start..end) else {
            continue;
        };
        // Merge (NOT replace — the order 0x05<0x06<0xFD, otherwise 0xFD
        // would overwrite image/files). Each field is isolated by span,
        // malformed ⇒ that field is default, parse does NOT fail (forward-compat).
        if key == u64::from(FIELD_CUSTOM_META) {
            // Functional record update instead of 29 lines `out.X = m.X`:
            // `extract_min_fields` does not touch image/files (they are set only
            // in the 0x06/0x05 branches below), so transferring all the other fields
            // at once is equivalent — and dropping a field stops being possible
            // silently; the compiler catches it.
            let meta = extract_min_fields(slice, caps);
            out = MinFields {
                image: out.image,
                files: out.files,
                attachments_dropped: out.attachments_dropped,
                // TASK-686: a repeated 0xFD cannot clear the mark either.
                not_understood: out.not_understood || meta.not_understood,
                ..meta
            };
        } else if key == u64::from(FIELD_IMAGE) {
            // Field 0x06 was on the wire; nothing was returned ⇒ this is a loss, not
            // "the pictures were not attached". See `MinFields::attachments_dropped`.
            match parse_image_field(slice) {
                Some(image) => out.image = Some(image),
                None => out.attachments_dropped += 1,
            }
        } else if key == u64::from(FIELD_FILE_ATTACHMENTS) {
            let ParsedFiles { files, dropped } = parse_files_field(slice);
            out.files = files;
            out.attachments_dropped += dropped;
        }
    }
    settle_attachments(&mut out);
    out
}

/// TASK-332 (`plans/large-files.md` §8): one receive path per attachment
/// form. A Min sender builds exactly one of inline, voice and reference
/// (`crate::Attach`), so a mix is refused rather than read one way or the
/// other, and the refusal is counted like any lost attachment.
///
/// - an undecodable `min:file` is a lost attachment;
/// - a reference beside an inline attachment or a voice marker refuses all
///   of them: reading either half would be a guess;
/// - the voice marker names the one `fields[0x05]` entry; beside any other
///   shape it is ignored and the files stay files.
fn settle_attachments(out: &mut MinFields) {
    if out.file_ref_refused {
        out.attachments_dropped += 1;
    }
    let inline = out.files.len() as u32 + u32::from(out.image.is_some());
    if out.file_ref.is_some() && (inline > 0 || out.voice) {
        out.attachments_dropped += inline + 1;
        out.file_ref = None;
        out.image = None;
        out.files.clear();
    }
    out.voice = out.voice && out.files.len() == 1 && out.image.is_none();
}

/// `fields[0x06]` = `[type:str, bytes]` → `(type, bytes)`. Any
/// structural failure ⇒ `None` (parse does NOT fail; forward-compat).
pub(crate) fn parse_image_field(bytes: &[u8]) -> Option<(String, Vec<u8>)> {
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 2 {
        return None;
    }
    let itype = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    let idata = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES).ok()?;
    Some((String::from_utf8(itype).ok()?, idata))
}

/// Parse `fields[0x05]` (RORO): what arrived and how many entries did **not**
/// arrive. The second field exists so that a refusal can be expressed —
/// see [`LxmfMessage::attachments_dropped`].
pub(crate) struct ParsedFiles {
    pub(crate) files: Vec<(String, Vec<u8>)>,
    pub(crate) dropped: u32,
}

/// `fields[0x05]` = `[[fname:str, bytes], …]` → `Vec<(fname, bytes)>`.
/// Tolerant: a broken element aborts the parse (the collected part is returned).
/// The aborted tail is **counted**: earlier an attachment beyond the cap
/// [`MAX_BIN_OR_STR_BYTES`] disappeared without a trace.
pub(crate) fn parse_files_field(bytes: &[u8]) -> ParsedFiles {
    let mut files = Vec::new();
    let mut c = Cursor::new(bytes);
    let Ok(n) = rmp::decode::read_array_len(&mut c) else {
        // The array header is not read ⇒ how many entries the sender attached
        // the sender is unknown; but field 0x05 was on the wire, that is, the sender attached
        // at least one.
        return ParsedFiles { files, dropped: 1 };
    };
    // `files.len() <= n` by construction (at most one push per iteration),
    // so the difference is exactly the declared but not returned tail.
    let give_up = |files: Vec<(String, Vec<u8>)>| {
        let dropped = n - files.len() as u32;
        ParsedFiles { files, dropped }
    };
    for _ in 0..n {
        if rmp::decode::read_array_len(&mut c).ok() != Some(2) {
            return give_up(files);
        }
        let Ok(name) = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES) else {
            return give_up(files);
        };
        let Ok(data) = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES) else {
            return give_up(files);
        };
        let Ok(name) = String::from_utf8(name) else {
            return give_up(files);
        };
        files.push((name, data));
    }
    ParsedFiles { files, dropped: 0 }
}

/// Read the length of a map marker (`fixmap`/`map16`/`map32`), advancing the
/// cursor. If the next type is NOT a map — `None`.
pub(crate) fn peek_map_len(cursor: &mut Cursor<&[u8]>) -> Option<u32> {
    rmp::decode::read_map_len(cursor).ok()
}

/// An isolated tolerant parse of `{ "min:ttl_s":uint,
/// "min:reply":str, … }` (order-independent). Any structural failure
/// of a specific value ⇒ that field is `None` (the rest are kept;
/// each value is isolated by span — desync-safe).
/// `ttl == 0` ⇒ `None` (off, E1b-UI: `received_at+0` = immediate expiry).
pub(crate) fn extract_min_fields(bytes: &[u8], caps: GroupMetaCaps) -> MinFields {
    let mut out = MinFields::default();
    let mut react_ts: Option<f64> = None;
    let mut react_emoji: Option<String> = None;
    let mut edit_ts: Option<f64> = None;
    let mut edit_content: Option<String> = None;
    let mut rost_rem_r: Option<String> = None;
    let mut rost_rem_m: Option<String> = None;
    let mut reply_sent_ts: Option<f64> = None;
    let mut reply_received_ts: Option<f64> = None;
    let mut c = Cursor::new(bytes);
    let Ok(n) = rmp::decode::read_map_len(&mut c) else {
        return out;
    };
    for _ in 0..n {
        let Ok(key) = read_bin_or_str(&mut c, MAX_BIN_OR_STR_BYTES) else {
            return out;
        };
        let start = c.position() as usize;
        if skip_value(&mut c, 0).is_err() {
            return out;
        }
        let end = c.position() as usize;
        let Some(val) = bytes.get(start..end) else {
            return out;
        };
        if key == MIN_PAD_KEY.as_bytes() {
            // `META-PADDING-POLICY`: padding is a fill of the frame length, not a field;
            // there is nothing to read in it. The branch is written EXPLICITLY so that
            // "the key is not parsed" is a decision, not an omission: an omission here is
            // silent by construction (the message parses, the field is simply
            // absent), and exactly that is guarded by
            // `every_min_key_is_both_written_and_read`.
            continue;
        }
        if key == MIN_TTL_KEY.as_bytes() {
            out.ttl_secs = parse_uint_slice(val)
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&t| t > 0);
        } else if key == MIN_REPLY_KEY.as_bytes() {
            out.reply_quote = parse_capped_reply(val);
        } else if key == MIN_REPLY_SENT_TS_KEY.as_bytes() {
            reply_sent_ts = parse_f64_slice(val).filter(|f| f.is_finite());
        } else if key == MIN_REPLY_RECEIVED_TS_KEY.as_bytes() {
            reply_received_ts = parse_f64_slice(val).filter(|f| f.is_finite());
        } else if key == MIN_READ_TO_KEY.as_bytes() {
            out.read_to = parse_f64_slice(val);
        } else if key == MIN_ACK_KEY.as_bytes() {
            out.delivery_ack = parse_delivery_ack_slice(val);
        } else if key == MIN_REACT_TS_KEY.as_bytes() {
            // f64 + finite guard (NaN/Inf ⇒ None — incomparable with the cursor)
            react_ts = parse_f64_slice(val).filter(|f| f.is_finite());
        } else if key == MIN_REACT_EMOJI_KEY.as_bytes() {
            react_emoji = parse_capped_emoji(val);
        } else if key == MIN_CHANNEL_KEY.as_bytes() {
            out.channel_id = parse_channel_id_slice(val);
        } else if key == MIN_EDIT_TS_KEY.as_bytes() {
            edit_ts = parse_f64_slice(val).filter(|f| f.is_finite());
        } else if key == MIN_EDIT_CONTENT_KEY.as_bytes() {
            edit_content = parse_capped_edit_content(val);
        } else if key == MIN_DELETE_TS_KEY.as_bytes() {
            out.delete_target_ts = parse_f64_slice(val).filter(|f| f.is_finite());
        } else if key == MIN_DELETE_RECEIVED_TS_KEY.as_bytes() {
            out.delete_received_ts = parse_f64_slice(val).filter(|f| f.is_finite());
        } else if key == MIN_REL_FROM_KEY.as_bytes() {
            out.relayed_from = parse_rel_from_slice(val);
        } else if key == MIN_TYPING_KEY.as_bytes() {
            // MSGR-TYPING: we expect boolean true. Any other type/value
            // ⇒ typing=false (forward-compat: a foreign client with min:typing=str
            // is not counted as a typing marker).
            out.typing = parse_bool_slice(val).unwrap_or(false);
        } else if key == MIN_ROST_LEAVE_KEY.as_bytes() {
            out.roster_leave = parse_roster_id_hex_slice(val);
        } else if key == MIN_ROST_REM_R_KEY.as_bytes() {
            rost_rem_r = parse_roster_id_hex_slice(val);
        } else if key == MIN_ROST_REM_M_KEY.as_bytes() {
            rost_rem_m = parse_member_identity_hex_slice(val);
        } else if key == MIN_ROST_JOIN_KEY.as_bytes() {
            out.roster_join_sig = parse_roster_join_sig_slice(val);
        } else if key == MIN_KP_REQ_KEY.as_bytes() {
            // GROUP-FS F3: we expect boolean true (mirror of min:typing).
            // Any other type/value ⇒ kp_request=false (forward-compat).
            out.kp_request = parse_bool_slice(val).unwrap_or(false);
        } else if key == MIN_KP_RESP_KEY.as_bytes() {
            out.kp_response = parse_kp_response_slice(val);
        } else if key == MIN_MLS_WELCOME_KEY.as_bytes() {
            out.mls_welcome = parse_welcome_slice(val, caps.welcome);
        } else if key == MIN_MLS_COMMIT_KEY.as_bytes() {
            out.mls_commit = parse_commit_slice(val, caps.commit);
        } else if key == MIN_MLS_APP_MSG_KEY.as_bytes() {
            out.group_msg = parse_group_msg_slice(val);
        } else if key == MIN_MLS_WELCOME_RELAY_KEY.as_bytes() {
            out.welcome_relay = parse_welcome_relay_slice(val, caps.welcome);
        } else if key == MIN_MLS_LEFT_KEY.as_bytes() {
            out.mls_left = parse_mls_left_slice(val);
        } else if key == MIN_MLS_KICKED_KEY.as_bytes() {
            out.mls_kicked = parse_mls_kicked_slice(val);
        } else if key == MIN_QR_INVITE_KEY.as_bytes() {
            out.qr_invite_token = parse_qr_invite_slice(val);
        } else if key == MIN_DIAG_PAIR_KEY.as_bytes() {
            out.diag_pair = parse_diag_pair_slice(val);
        } else if key == MIN_NOSS_KEY.as_bytes() {
            // SCRSEC-2 A: a bool policy (true/false). Not a bool ⇒ None
            // (forward-compat: a foreign client with min:noss=str is ignored).
            out.noss = parse_bool_slice(val);
        } else if key == MIN_NOFWD_KEY.as_bytes() {
            // FWD-POLICY: a bool policy. Not a bool ⇒ None (forward-compat).
            out.nofwd = parse_bool_slice(val);
        } else if key == MIN_AVATAR_KEY.as_bytes() {
            // MSGR-PROFILE: RECEIVE ceiling. A foreign client may send anything at
            // all — longer than the ceiling we do not take at all, rather than truncating: the
            // avatar
            // is either whole or absent.
            out.avatar = parse_avatar_slice(val);
        } else if key == MIN_PROFILE_KEY.as_bytes() {
            // TASK-619: whole or absent, as the avatar.
            out.profile = parse_profile_slice(val);
        } else if key == MIN_PHOTO_KEY.as_bytes() {
            // TASK-402: exactly the version's length, or absent.
            out.photo = parse_fixed_bin::<PHOTO_VERSION_LEN>(val)
                .map(|raw| crate::PhotoVersion::from_bytes(&raw));
        } else if key == MIN_SS_TAKEN_KEY.as_bytes() {
            // SCRSEC-2 notification: we expect bool true (mirror of min:typing).
            out.ss_taken = parse_bool_slice(val).unwrap_or(false);
        } else if key == MIN_MEMBER_BLOCK_KEY.as_bytes() {
            out.member_block = parse_member_block_slice(val);
        } else if key == MIN_GROUP_META_FRAG_KEY.as_bytes() {
            out.group_meta_frag = parse_group_meta_frag_slice(val);
        } else if key == MIN_ROST_INVITE_KEY.as_bytes() {
            out.roster_invite_blob = parse_roster_invite_slice(val);
        } else if key == MIN_GROUP_ACK_KEY.as_bytes() {
            out.group_ack = parse_group_ack_slice(val);
        } else if key == MIN_GROUP_CATCHUP_KEY.as_bytes() {
            out.group_catchup = parse_group_catchup_slice(val);
        } else if key == MIN_GROUP_NACK_KEY.as_bytes() {
            out.group_nack = parse_group_nack_slice(val);
        } else if key == MIN_FILE_KEY.as_bytes() {
            out.file_ref = parse_file_ref_slice(val);
            out.file_ref_refused = out.file_ref.is_none();
        } else if key == MIN_VOICE_KEY.as_bytes() {
            out.voice = parse_bool_slice(val) == Some(true);
        } else if key == MIN_FILE_GOT_KEY.as_bytes() {
            out.file_got = parse_file_got_slice(val);
        } else if key == MIN_HEARD_KEY.as_bytes() {
            out.heard = parse_heard_slice(val).unwrap_or_default();
        } else if key == MIN_NEED_KEY.as_bytes() {
            // TASK-686: `|=` — a second copy of the key cannot clear the first.
            out.not_understood |= !need_is_understood(val);
        }
    }
    // TASK-433: a reply names one target; both keys at once name none.
    out.reply_to = match (reply_sent_ts, reply_received_ts) {
        (Some(ts), None) => Some(ReplyTarget::Sent(ts)),
        (None, Some(ts)) => Some(ReplyTarget::Received(ts)),
        _ => None,
    };
    // Atomic assembly: both keys are mandatory (forward-compat —
    // a single key ⇒ malformed ⇒ silently ignored).
    if let (Some(t), Some(e)) = (react_ts, react_emoji) {
        out.reaction = Some(ReactionRef {
            target_ts: t,
            emoji: e,
        });
    }
    if let (Some(t), Some(c)) = (edit_ts, edit_content) {
        out.edit_ref = Some(EditRef {
            target_ts: t,
            new_content: c,
        });
    }
    if let (Some(r), Some(m)) = (rost_rem_r, rost_rem_m) {
        out.roster_remove = Some(RosterRemoveRef {
            roster_id_hex: r,
            member_identity_hex: m,
        });
    }
    out
}
