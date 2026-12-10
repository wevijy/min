// SPDX-License-Identifier: Apache-2.0
//! Parsers of individual values of the `min:` keys.

use std::io::Cursor;

#[allow(unused_imports)]
use crate::*;

/// The common body of the hex-string parsers of fixed length: declared-span gate →
/// [`read_bin_or_str`] → exact length → ASCII-hex alphabet.
///
/// `max_span` is passed in, not derived from `expect_len`: the four call sites have
/// historically different gates (64/192/96), and proving them interchangeable turned out
/// cheaper than simply keeping each one.
pub(crate) fn parse_fixed_hex_slice(
    bytes: &[u8],
    max_span: u64,
    expect_len: usize,
) -> Option<String> {
    if bytes.len() as u64 > max_span {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != expect_len {
        return None;
    }
    let s = String::from_utf8(raw).ok()?;
    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(s)
}

/// The common body of the msgpack-bin parsers of exactly `N` bytes: declared-span gate
/// (`N + 8`, the value plus the msgpack-bin header) → read → exact length.
pub(crate) fn parse_fixed_bin<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    if bytes.len() as u64 > N as u64 + 8 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != N {
        return None;
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Some(out)
}

/// GROUP-leave/remove-wire: msgpack-str → roster_id_hex (32 char hex).
/// Invalid hex/length ⇒ `None` (forward-compat, like `parse_rel_from_slice`).
pub(crate) fn parse_roster_id_hex_slice(bytes: &[u8]) -> Option<String> {
    parse_fixed_hex_slice(bytes, 64, ROSTER_ID_HEX_LEN)
}

/// GROUP-remove-wire: msgpack-str → member_identity_hex (128 char hex).
/// Invalid hex/length ⇒ `None` (forward-compat).
pub(crate) fn parse_member_identity_hex_slice(bytes: &[u8]) -> Option<String> {
    parse_fixed_hex_slice(bytes, 192, MEMBER_IDENTITY_HEX_LEN)
}

/// MSGR-GROUP G-S1: msgpack-str slice → relayed_from hex (Ed25519 pubkey).
/// Accepts strictly [`REL_FROM_HEX_LEN`] ASCII-hex characters.
pub(crate) fn parse_rel_from_slice(bytes: &[u8]) -> Option<String> {
    parse_fixed_hex_slice(bytes, 96, REL_FROM_HEX_LEN)
}

/// MSGR-EDITDEL: msgpack-str slice → capped UTF-8 edit content. Declared-
/// span gate (+headroom) + raw-length gate (the input is capped by [`MAX_EDIT_CONTENT_BYTES`])
/// +
/// UTF-8 validity. Invalid → `None` (forward-compat: the field is dropped,
/// and the edit pair is then invalid atomically).
pub(crate) fn parse_capped_edit_content(bytes: &[u8]) -> Option<String> {
    if bytes.len() as u64 > MAX_EDIT_CONTENT_BYTES + 8 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() as u64 > MAX_EDIT_CONTENT_BYTES {
        return None;
    }
    String::from_utf8(raw).ok()
}

/// MSGR-TYPING: msgpack-bool slice → Some(true)/Some(false). Any other
/// marker ⇒ None (forward-compat). `read_bool` accepts both `c2/c3` markers.
pub(crate) fn parse_bool_slice(bytes: &[u8]) -> Option<bool> {
    let mut c = Cursor::new(bytes);
    rmp::decode::read_bool(&mut c).ok()
}

/// The common DoS-resistant parser of a msgpack-bin/str slice with a cap on the assembled
/// length.
/// Declared-span gate (`bytes.len() > cap + 16`: early rejection of an
/// adversarial blob before allocation based on a malicious length) + raw-length gate
/// against `cap`. `reject_empty=true` ⇒ an empty result → `None` (the group_id path).
/// Any structural failure / oversize ⇒ `None` (forward-compat). A single
/// helper for the 5 `parse_*_slice` with an identical body (the difference is the cap and the
/// empty check).
pub(crate) fn parse_capped_bin(bytes: &[u8], cap: u64, reject_empty: bool) -> Option<Vec<u8>> {
    if bytes.len() as u64 > cap + 16 {
        return None; //         return None; // the declared span itself is too large
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() as u64 > cap || (reject_empty && raw.is_empty()) {
        return None;
    }
    Some(raw)
}

/// GROUP-FS F3: msgpack-bin slice → KeyPackage bytes. Cap [`MAX_KP_RESP_BYTES`].
pub(crate) fn parse_kp_response_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_KP_RESP_BYTES, false)
}

/// MSGR-DELIVERY: msgpack-bin slice → hash of the message being acknowledged.
/// Length exactly [`DELIVERY_ACK_LEN`]; otherwise ⇒ `None` (forward-compat/fuzz).
pub(crate) fn parse_delivery_ack_slice(bytes: &[u8]) -> Option<[u8; DELIVERY_ACK_LEN]> {
    parse_fixed_bin::<DELIVERY_ACK_LEN>(bytes)
}

/// GROUP-FS F4: msgpack-bin slice → MLS Welcome bytes. The `cap` comes from the
/// parse (`GroupMetaCaps`), and is not taken as a constant:
/// `GROUP-SIZE-CEILING-IS-SILENT` gives the same field a different ceiling
/// depending on which carrier the message arrived by.
pub(crate) fn parse_welcome_slice(bytes: &[u8], cap: u64) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, cap, false)
}

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: msgpack-bin slice → invite blob
/// (`MRI1`) bytes, capped at [`MAX_ROSTER_INVITE_BYTES`]. The content is not
/// parsed or verified here; the caller runs
/// `min_store::roster_invite::parse_invite` (min-lxmf does not depend on
/// min-store).
pub(crate) fn parse_roster_invite_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_ROSTER_INVITE_BYTES, true)
}

/// `GROUP-CONTROL-NO-APPLY-ACK`: `[bin group_id, uint epoch]` →
/// [`GroupAckRef`]. Any structural fault ⇒ `None` (forward-compat, parse
/// does not fail). `group_id` non-empty ≤ [`MAX_GROUP_ID_BYTES`]; `epoch`
/// any `u64`.
pub(crate) fn parse_group_ack_slice(bytes: &[u8]) -> Option<GroupAckRef> {
    // declared-span gate (group_id + epoch uint + msgpack headers).
    if bytes.len() as u64 > MAX_GROUP_ID_BYTES + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 2 {
        return None;
    }
    let group_id = read_capped_nonempty(&mut c, MAX_GROUP_ID_BYTES)?;
    let epoch = rmp::decode::read_int::<u64, _>(&mut c).ok()?;
    Some(GroupAckRef { group_id, epoch })
}

/// GROUP-FS F6: msgpack-bin slice → MLS Commit bytes. `cap` is as for
/// [`parse_welcome_slice`], from the carrier.
pub(crate) fn parse_commit_slice(bytes: &[u8], cap: u64) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, cap, false)
}

/// GROUP-FS F8 S2: bin → group_id. Forward-compat: empty / overlong ⇒
/// `None` (we do not break receive). The cap mirrors [`MAX_GROUP_ID_BYTES`].
pub(crate) fn parse_mls_left_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_GROUP_ID_BYTES, true)
}

/// GROUP-FS F9 S3: mirror of [`parse_mls_left_slice`] for `min:mls_kicked`.
/// The same contract (raw group_id bytes, cap [`MAX_GROUP_ID_BYTES`],
/// forward-compat, non-empty).
pub(crate) fn parse_mls_kicked_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_GROUP_ID_BYTES, true)
}

/// Read from the cursor a msgpack-bin/str that is non-empty and not longer than `cap`.
///
/// The common step of the group parsers (`member_block`, `group_msg`,
/// `welcome_relay`): all of them read `group_id`/`ciphertext`/`welcome`
/// exactly this way. Their field order is DIFFERENT, so a common "prologue"
/// does not fit them: only these two primitives turned out to be common.
pub(crate) fn read_capped_nonempty(c: &mut Cursor<&[u8]>, cap: u64) -> Option<Vec<u8>> {
    let v = read_bin_or_str(c, MAX_BIN_OR_STR_BYTES).ok()?;
    if v.is_empty() || (v.len() as u64) > cap {
        return None;
    }
    Some(v)
}

/// Read from the cursor a msgpack-bin/str of exactly `N` bytes into an array.
pub(crate) fn read_exact_bin<const N: usize>(c: &mut Cursor<&[u8]>) -> Option<[u8; N]> {
    let raw = read_bin_or_str(c, MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != N {
        return None;
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Some(out)
}

/// GROUP-ROLES S6c: `[bin group_id, bin target_dest_hash(24), bool blocked]`
/// → [`MemberBlockRef`]. Any structural failure ⇒ `None` (forward-compat,
/// parse does not fail). Caps: `group_id` non-empty ≤ [`MAX_GROUP_ID_BYTES`];
/// `target` exactly [`DESTINATION_LEN`] bytes; `blocked` is strictly a msgpack bool
/// (not a bool ⇒ `None`). The semantics (authz/LWW) are checked by the receive handler.
pub(crate) fn parse_member_block_slice(bytes: &[u8]) -> Option<MemberBlockRef> {
    // declared-span gate (group_id + target + bool + msgpack headers).
    if bytes.len() as u64 > MAX_GROUP_ID_BYTES + DESTINATION_LEN as u64 + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 3 {
        return None;
    }
    let group_id = read_capped_nonempty(&mut c, MAX_GROUP_ID_BYTES)?;
    let target_dest_hash = read_exact_bin::<DESTINATION_LEN>(&mut c)?;
    let blocked = rmp::decode::read_bool(&mut c).ok()?;
    Some(MemberBlockRef {
        group_id,
        target_dest_hash,
        blocked,
    })
}

/// GROUP-FS F10 S4: bin → 32-byte QR-invite token. A length ≠
/// [`QR_INVITE_TOKEN_LEN`] ⇒ `None` (forward-compat: the parse does not fail).
/// Strictly 32 bytes (mirrors the plan "the token checks the one-time nature of the KP init-
/// key" —
/// the token has a fixed form, consumed in the pending table).
pub(crate) fn parse_qr_invite_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    // DoS cap before the read: msgpack header + payload ≈ 2 + QR_INVITE_TOKEN_LEN.
    if bytes.len() > QR_INVITE_TOKEN_LEN + 16 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() != QR_INVITE_TOKEN_LEN {
        return None;
    }
    Some(raw)
}

/// TASK-361: bin → the pair-report code. A length ≠ [`DIAG_PAIR_CODE_LEN`]
/// ⇒ `None` (forward-compat: the parse does not fail).
pub(crate) fn parse_diag_pair_slice(bytes: &[u8]) -> Option<[u8; DIAG_PAIR_CODE_LEN]> {
    // DoS cap before the read: msgpack header + payload ≈ 2 + DIAG_PAIR_CODE_LEN.
    if bytes.len() > DIAG_PAIR_CODE_LEN + 16 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    raw.try_into().ok()
}

/// `ONBOARD-3`: bin → 64-byte owner signature from the invite blob. A length ≠
/// [`ROSTER_JOIN_SIG_LEN`] ⇒ `None` (forward-compat: the parse does not fail).
/// The strict length is not decoration here: there is nothing to feed the verifier that is
/// shorter/longer, and `copy_from_slice` on a mismatched length panics.
pub(crate) fn parse_roster_join_sig_slice(bytes: &[u8]) -> Option<[u8; ROSTER_JOIN_SIG_LEN]> {
    // DoS cap before the read: msgpack header + payload ≈ 2 + ROSTER_JOIN_SIG_LEN.
    if bytes.len() > ROSTER_JOIN_SIG_LEN + 16 {
        return None;
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    let sig: [u8; ROSTER_JOIN_SIG_LEN] = raw.try_into().ok()?;
    Some(sig)
}

/// MSGR-PROFILE: `bin` micro-avatar → bytes. Receive cap: longer than
/// [`MAX_AVATAR_BYTES`] is not taken AT ALL (the avatar is either whole or absent);
/// the DoS cap is in place before the read, as for the other bin fields.
pub(crate) fn parse_avatar_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_AVATAR_BYTES as u64, true)
}

/// TASK-619: `bin` profile → bytes; longer than [`MAX_PROFILE_BYTES`] is
/// not taken at all.
pub(crate) fn parse_profile_slice(bytes: &[u8]) -> Option<Vec<u8>> {
    parse_capped_bin(bytes, MAX_PROFILE_BYTES as u64, true)
}

/// GROUP-FS F5: msgpack-array[bin gid, bin ct] → [`GroupMessageRef`].
/// Atomic pair: both halves are valid or the field is dropped (forward-
/// compat). Declared-span gate + per-field cap. Any structural failure
/// (not an array / wrong length / oversize) ⇒ `None`.
pub(crate) fn parse_group_msg_slice(bytes: &[u8]) -> Option<GroupMessageRef> {
    if bytes.len() as u64 > MAX_GROUP_ID_BYTES + MAX_GROUP_MSG_BYTES + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 2 {
        return None;
    }
    Some(GroupMessageRef {
        group_id: read_capped_nonempty(&mut c, MAX_GROUP_ID_BYTES)?,
        ciphertext: read_capped_nonempty(&mut c, MAX_GROUP_MSG_BYTES)?,
    })
}

/// GROUP-FS F6 S4: `[target_dest_hash bin 24, welcome_bytes bin ≤cap,
/// group_id bin ≤cap, forwarders bin WELCOME_FORWARDERS·DESTINATION_LEN]`. Any structural
/// failure ⇒ `None` (forward-compat).
/// Size caps: target exactly [`DESTINATION_LEN`] bytes; welcome ≤ `cap`
/// (from the carrier, see [`parse_welcome_slice`]); group_id ≤
/// `MAX_GROUP_ID_BYTES`.
pub(crate) fn parse_welcome_relay_slice(bytes: &[u8], cap: u64) -> Option<WelcomeRelayRef> {
    const FORWARDERS_LEN: usize = WELCOME_FORWARDERS * DESTINATION_LEN;
    if bytes.len() as u64
        > cap + DESTINATION_LEN as u64 + MAX_GROUP_ID_BYTES + FORWARDERS_LEN as u64 + 32
    {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 4 {
        return None;
    }
    let target_dest_hash = read_exact_bin::<DESTINATION_LEN>(&mut c)?;
    let welcome_bytes = read_capped_nonempty(&mut c, cap)?;
    let group_id = read_capped_nonempty(&mut c, MAX_GROUP_ID_BYTES)?;
    let packed = read_exact_bin::<FORWARDERS_LEN>(&mut c)?;
    let mut forwarders = [[0u8; DESTINATION_LEN]; WELCOME_FORWARDERS];
    for (slot, chunk) in forwarders
        .iter_mut()
        .zip(packed.chunks_exact(DESTINATION_LEN))
    {
        slot.copy_from_slice(chunk);
    }
    Some(WelcomeRelayRef {
        target_dest_hash,
        welcome_bytes,
        group_id,
        forwarders,
    })
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: `[bin blob_id(8), uint index,
/// uint total, bin chunk]` → [`GroupMetaFragRef`]. Any structural failure ⇒
/// `None` (forward-compat). `total==0`, `index>=total`, or `total` above
/// [`MAX_GROUP_META_FRAG_PARTS`] ⇒ `None`
/// (malformed: the receiver can neither assemble the split nor tell a duplicate
/// from the last chunk).
pub(crate) fn parse_group_meta_frag_slice(bytes: &[u8]) -> Option<GroupMetaFragRef> {
    // declared-span gate: blob_id + two uints + chunk + msgpack headers.
    if bytes.len() as u64 > MAX_GROUP_META_FRAG_CHUNK_BYTES + GROUP_META_FRAG_ID_LEN as u64 + 32 {
        return None;
    }
    let mut c = Cursor::new(bytes);
    if rmp::decode::read_array_len(&mut c).ok()? != 4 {
        return None;
    }
    let blob_id = read_exact_bin::<GROUP_META_FRAG_ID_LEN>(&mut c)?;
    let index = u16::try_from(rmp::decode::read_int::<u64, _>(&mut c).ok()?).ok()?;
    let total = u16::try_from(rmp::decode::read_int::<u64, _>(&mut c).ok()?).ok()?;
    if total == 0 || index >= total || total > MAX_GROUP_META_FRAG_PARTS {
        return None;
    }
    let chunk = read_capped_nonempty(&mut c, MAX_GROUP_META_FRAG_CHUNK_BYTES)?;
    Some(GroupMetaFragRef {
        blob_id,
        index,
        total,
        chunk,
    })
}

/// Extract an `f64` from one msgpack marker (`0xCB` = float64 BE). Any
/// other marker ⇒ `None` (forward-compat: the field is silently ignored).
/// TASK-426: `min:heard` → the voice stamps. Strictly an array of
/// 1..=[`MAX_HEARD_PER_RECEIPT`] finite msgpack f64; anything else, one bad
/// entry included, ⇒ `None` (forward-compat: silent discard). The length is
/// checked before any entry is read, so a huge declared array costs nothing.
pub(crate) fn parse_heard_slice(bytes: &[u8]) -> Option<Vec<f64>> {
    let mut c = Cursor::new(bytes);
    let n = rmp::decode::read_array_len(&mut c).ok()? as usize;
    if !(1..=MAX_HEARD_PER_RECEIPT).contains(&n) {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let t = rmp::decode::read_f64(&mut c).ok()?;
        if !t.is_finite() {
            return None;
        }
        out.push(t);
    }
    (c.position() as usize == bytes.len()).then_some(out)
}

/// TASK-686: whether this build understands every feature `min:need`
/// names ([`UNDERSTOOD_FEATURES`]).
///
/// Unlike every other `min:` parser here, a value of the wrong shape is NOT
/// silently discarded: it answers `false`. Not an array, more than
/// [`MAX_NEED_FEATURES`] names, a name empty, longer than
/// [`MAX_NEED_FEATURE_BYTES`] or not UTF-8 — the reader cannot tell what the
/// message needs, and guessing "nothing" is exactly the misreading the mark
/// exists to prevent. An empty array needs nothing.
pub(crate) fn need_is_understood(bytes: &[u8]) -> bool {
    let mut c = Cursor::new(bytes);
    let Ok(n) = rmp::decode::read_array_len(&mut c) else {
        return false;
    };
    if n as usize > MAX_NEED_FEATURES {
        return false;
    }
    for _ in 0..n {
        let Ok(name) = read_bin_or_str(&mut c, MAX_NEED_FEATURE_BYTES) else {
            return false;
        };
        let Ok(name) = std::str::from_utf8(&name) else {
            return false;
        };
        if name.is_empty() || !UNDERSTOOD_FEATURES.contains(&name) {
            return false;
        }
    }
    c.position() as usize == bytes.len()
}

pub(crate) fn parse_f64_slice(bytes: &[u8]) -> Option<f64> {
    let mut c = Cursor::new(bytes);
    rmp::decode::read_f64(&mut c).ok()
}

/// msgpack-int slice → `u64` (isolated; a non-int ⇒ `None`).
pub(crate) fn parse_uint_slice(bytes: &[u8]) -> Option<u64> {
    rmp::decode::read_int::<u64, _>(&mut Cursor::new(bytes)).ok()
}

/// MSGR-CHANNEL: msgpack-str/bin slice → roster_id_hex. We accept
/// **strictly** [`ROSTER_ID_HEX_LEN`] ASCII-hex characters (length + alphabet =
/// the guarantee that C-S2 can `hex::decode` without a second check). Otherwise
/// `None` (forward-compat: silent discard).
pub(crate) fn parse_channel_id_slice(bytes: &[u8]) -> Option<String> {
    parse_fixed_hex_slice(bytes, 64, ROSTER_ID_HEX_LEN)
}

/// MSGR-REACT: msgpack-str slice → capped UTF-8 emoji. Differences from
/// [`parse_capped_reply`]: (1) **an empty string is OK** (`""` = unreact:
/// the semantic difference "no key" vs "explicitly cleared"); (2) the cap
/// [`MAX_REACT_EMOJI_BYTES`] / [`MAX_REACT_EMOJI_CHARS`] (8 chars,
/// 32 bytes of UTF-8 covers a ZWJ family).
pub(crate) fn parse_capped_emoji(bytes: &[u8]) -> Option<String> {
    if bytes.len() as u64 > MAX_REACT_EMOJI_BYTES + 8 {
        return None; //         return None; // the declared span is too large
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() as u64 > MAX_REACT_EMOJI_BYTES {
        return None;
    }
    let s = String::from_utf8(raw).ok()?;
    // char-safe cap (does NOT break UTF-8/ZWJ); empty ⇒ we keep it (unreact).
    Some(s.chars().take(MAX_REACT_EMOJI_CHARS).collect())
}

/// msgpack-str/bin slice → capped UTF-8 String. Too long
/// (> [`MAX_REPLY_BYTES`]) ⇒ `None` (the value is ignored, parse does NOT
/// fail). Invalid UTF-8 ⇒ `None`. Empty ⇒ `None`. char-safe cap.
pub(crate) fn parse_capped_reply(bytes: &[u8]) -> Option<String> {
    if bytes.len() as u64 > MAX_REPLY_BYTES + 8 {
        return None; // the declared span itself is large → we do not allocate
    }
    let raw = read_bin_or_str(&mut Cursor::new(bytes), MAX_BIN_OR_STR_BYTES).ok()?;
    if raw.len() as u64 > MAX_REPLY_BYTES {
        return None;
    }
    let capped: String = String::from_utf8(raw)
        .ok()?
        .chars()
        .take(MAX_REPLY_CHARS)
        .collect();
    (!capped.is_empty()).then_some(capped)
}
