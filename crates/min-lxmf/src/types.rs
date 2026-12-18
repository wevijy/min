// SPDX-License-Identifier: Apache-2.0
//! Message types and its reference fields, plus `LxmfError`.

use thiserror::Error;

#[allow(unused_imports)]
use crate::*;

/// MSGR-EDITDEL B2: the pair (target_ts, new_content) from `fields[0xFD]`
/// (`min:edit_t`+`min:edit_c`). Atomic: both keys are mandatory (forward-
/// compat — a single one ⇒ malformed ⇒ ignored).
#[derive(Clone, Debug, PartialEq)]
pub struct EditRef {
    /// The LXMF wire timestamp of the message being edited (identifies the row
    /// in inbox/outbox by `lxmf_timestamp_f64`). Finite by construction.
    pub target_ts: f64,
    /// The new UTF-8 text, capped at [`MAX_EDIT_CONTENT_BYTES`].
    pub new_content: String,
}

/// MSGR-REACT: the atomic pair `(target_ts, emoji)` from `fields[0xFD]`
/// (Min extension). Constructed only if BOTH keys
/// (`min:react_t` + `min:react_e`) are present and target_ts is finite;
/// otherwise `None` in [`LxmfMessage::reaction`]. `emoji == ""` =
/// a semantic unreact (an explicit removal).
#[derive(Clone, Debug, PartialEq)]
pub struct ReactionRef {
    /// The LXMF wire timestamp of the message being reacted to (f64
    /// seconds, identical to `outbox.lxmf_timestamp_f64`/`inbox.lxmf_
    /// timestamp_f64`). Finite (not NaN/Inf) by construction in parse.
    pub target_ts: f64,
    /// UTF-8 emoji ≤ [`MAX_REACT_EMOJI_CHARS`]. `""` = unreact.
    pub emoji: String,
}

/// TASK-433: the message a 1:1 reply answers, named the way the wire names
/// a message of a chat: whose it is, seen from the reply's sender, and its
/// LXMF timestamp (finite by construction).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ReplyTarget {
    /// A message the reply's sender sent (`min:reply_t`).
    Sent(f64),
    /// A message the reply's sender received from the reply's recipient
    /// (`min:reply_r`).
    Received(f64),
}

impl ReplyTarget {
    /// The target's LXMF timestamp.
    pub fn lxmf_ts(self) -> f64 {
        match self {
            Self::Sent(ts) | Self::Received(ts) => ts,
        }
    }
}

/// A parsed LXMF message: the wire header, the payload and the Min
/// extension fields decoded from it.
#[derive(Clone, Debug, PartialEq)]
pub struct LxmfMessage {
    /// The recipient's LXMF delivery destination.
    pub destination_hash: [u8; DESTINATION_LEN],
    /// The sender's LXMF delivery destination (not its identity hash).
    pub source_hash: [u8; DESTINATION_LEN],
    /// Ed25519 signature of the sender over the signed part (see the crate
    /// doc).
    pub signature: [u8; SIGNATURE_LEN],
    /// The sender's timestamp, in seconds as an `f64`.
    pub timestamp: f64,
    /// The title bytes from the payload.
    pub title: Vec<u8>,
    /// The content bytes from the payload.
    pub content: Vec<u8>,
    /// MSGR-EPHEMERAL E2: the per-message TTL (sec) from `fields[0xFD]
    /// ["min:ttl_s"]` (Min extension). `None` if the field is absent, the sender
    /// is not Min, or the structure is malformed — forward-compat: `parse()`
    /// does NOT fail on foreign/broken fields (interop survival).
    pub ttl_secs: Option<u32>,
    /// MSGR-REPLY R1: the quote snippet from `fields[0xFD]["min:reply"]`
    /// (Min extension, the same tolerant forward-compat contract).
    /// `None` if absent / not Min / malformed / too long (capped).
    pub reply_quote: Option<String>,
    /// TASK-433: the message this one replies to (`min:reply_t` or
    /// `min:reply_r`). `None` if absent, malformed, or both keys present.
    pub reply_to: Option<ReplyTarget>,
    /// MSGR-ATTACH (R4b): the image from `fields[0x06]` =
    /// `(type, bytes)` (LXMF reserved FIELD_IMAGE). `None` if absent /
    /// malformed — forward-compat (parse does NOT fail).
    pub image: Option<(String, Vec<u8>)>,
    /// MSGR-FILE (R4b): the attachments from `fields[0x05]` =
    /// `[(filename, bytes), …]` (LXMF reserved FIELD_FILE_ATTACHMENTS).
    /// Empty if absent / malformed.
    pub files: Vec<(String, Vec<u8>)>,
    /// How many attachments (`fields[0x05]` + `fields[0x06]`) the sender attached
    /// but the parse **did not return**: a length beyond the receive cap, or a malformed
    /// element. `0` — no loss.
    ///
    /// The field exists so that the refusal is **expressible**. Before it, an empty
    /// `files` with `Ok(_)` meant at once "there were no attachments" and
    /// "the attachment vanished", and the layer above could not tell them apart: the user saw
    /// an empty bubble without an error and without a log. Measurement of the boundary —
    /// `measure_oversize_attachment_vanishes_without_error`: 524 288 B ⇒
    /// `files=1`, 524 289 B ⇒ `files=0`, `Ok` in both cases.
    ///
    /// Why a marker and not `Err`: parsing `fields` in this crate is
    /// forward-compat by contract (a foreign client with an unknown field must not break
    /// receipt), and tests of neighbouring crates rely on `Ok` at this point.
    /// The marker gives the same knowledge without changing the contract.
    pub attachments_dropped: u32,
    /// MSGR-READ: the read-receipt cursor from `fields[0xFD]["min:read_to"]`
    /// (Min extension). `Some(ts_f64)` ⇒ the sender read all
    /// messages with `lxmf_timestamp <= ts_f64` from this peer. `None`
    /// for ordinary messages (forward-compat — not a Min client / no
    /// field).
    pub read_to: Option<f64>,
    /// MSGR-DELIVERY: `Some(msg_hash)` ⇒ this is a delivery confirmation
    /// (`fields[0xFD]["min:ack"]`), empty content/title. The recipient of such a
    /// message is the original sender: it marks its own outbox row with this
    /// `msg_hash` as delivered. Ordinary messages — `None`.
    /// SEC-5 strip: unverified ⇒ `None` (a delivery cannot be confirmed by a
    /// foreign signature, and thus a retry cannot be stopped that way).
    pub delivery_ack: Option<[u8; DELIVERY_ACK_LEN]>,
    /// MSGR-REACT: a reaction reference from `fields[0xFD]`
    /// (the pair `min:react_t`+`min:react_e`, Min extension). `Some` ⇒
    /// the sender reacts to its own message `target_ts` with the emoji
    /// string (empty ⇒ unreact). `None` if at least one key is
    /// absent / target_ts is invalid (forward-compat: parse does not
    /// fail on foreign/broken fields).
    pub reaction: Option<ReactionRef>,
    /// MSGR-CHANNEL C-S1: `Some(roster_id_hex)` ⇒ this is a fan-out copy of a
    /// channel post from the roster `roster_id_hex`. The recipient looks at
    /// the roster, validates source_hash == owner.dest_hash and emits
    /// `ChannelPostReceived` instead of `LxmfReceived` (C-S2). `None` for an
    /// ordinary direct LXMF. Forward-compat: an invalid hex / a non-standard
    /// length ⇒ `None` (the field is silently ignored).
    pub channel_id: Option<String>,
    /// MSGR-EDITDEL B2: an edit meta message (the `min:edit_t`+`min:edit_c` pair).
    /// `Some(EditRef)` + empty content+title ⇒ the author edits the target.
    /// node.rs applies it via `inbox_set_edit`/`outbox_set_edit` AND does NOT
    /// emit `LxmfReceived`. An unverified edit is rejected (`from_parsed`).
    pub edit_ref: Option<EditRef>,
    /// MSGR-EDITDEL B2: a delete meta message (`min:del_t` single). `Some(ts)` +
    /// empty content+title ⇒ the author deletes its message with that stamp;
    /// the node erases our copy (TASK-417). An unverified delete is rejected
    /// (`from_parsed`).
    pub delete_target_ts: Option<f64>,
    /// TASK-417: a request to delete OUR message with that stamp, the one we
    /// sent to the source (`min:del_r` single, "delete for everyone" of a
    /// message the source received). The node erases our outbox copy, only
    /// in the chat with the source. An unverified one is rejected.
    pub delete_received_ts: Option<f64>,
    /// MSGR-GROUP G-S1: hex Ed25519 pubkey of the original author (if the
    /// post came via the owner relay). The UI draws "Bob: hello" in the
    /// roster view. Sender verification is not weakened (the source must still
    /// be the roster's owner); rel_from is an additional attribution.
    /// `None` for channels (policy=Channel) and for direct owner posts.
    pub relayed_from: Option<String>,
    /// MSGR-TYPING (meta-LXMF): `true` ⇒ this is a typing marker (the sender is typing).
    /// `false` (default) for ordinary messages. The receiver emits
    /// `TypingReceived`, NOT inbox_insert (transient). Forward-compat:
    /// if the field is absent / not a bool ⇒ `false`.
    pub typing: bool,
    /// GROUP-leave-wire: `Some(roster_id_hex)` ⇒ this is a leave meta message
    /// (the sender asks to remove itself from the roster). Empty content/title.
    /// SEC-5 strip: unverified ⇒ `None` (leave cannot be initiated by a foreign
    /// signature). Forward-compat: an invalid hex/length ⇒ `None`.
    pub roster_leave: Option<String>,
    /// GROUP-remove-wire: `Some((roster_id_hex, member_identity_hex))` ⇒
    /// this is a remove meta message from the owner. Empty content/title. Receiver:
    /// if member == me → delete the roster locally; otherwise → remove the
    /// member from its copy of the roster. SEC-5 strip on !verified.
    pub roster_remove: Option<RosterRemoveRef>,
    /// `ONBOARD-3` join-wire: `Some(sig)` ⇒ the sender asks the owner to
    /// accept it into the roster, marked with the paired `channel_id`. `sig` — the owner's
    /// signature, cut out of the invite blob; the owner reassembles the
    /// signed payload from its own roster row and verifies it.
    /// Empty content/title. SEC-5 strip: unverified ⇒ `None` (a foreign
    /// signature cannot initiate joining on behalf of a third party).
    pub roster_join_sig: Option<[u8; ROSTER_JOIN_SIG_LEN]>,
    /// GROUP-FS F3: `true` ⇒ this is a KeyPackage-request marker (the owner asks
    /// the future member for a fresh MLS KeyPackage). Empty content/title.
    /// Forward-compat: a foreign client with `min:kp_req=str` ⇒ `false`.
    pub kp_request: bool,
    /// GROUP-FS F3: `Some(kp_bytes)` ⇒ a KeyPackage response with the
    /// serialized MLS KeyPackage (`tls_serialize_detached`).
    /// Empty content/title. Cap [`MAX_KP_RESP_BYTES`]; exceeding it ⇒
    /// `None` (forward-compat, parse does not fail).
    pub kp_response: Option<Vec<u8>>,
    /// GROUP-FS F4: `Some(welcome_bytes)` ⇒ an MLS Welcome to a new member.
    /// Empty content/title. `welcome_bytes` = `tls_serialize_detached`
    /// of the `MlsMessageOut` after `Session::add_member`. Cap
    /// [`MAX_WELCOME_BYTES`]; exceeding it ⇒ `None` (forward-compat).
    pub mls_welcome: Option<Vec<u8>>,
    /// GROUP-FS F6: `Some(commit_bytes)` ⇒ an MLS Commit for existing
    /// members (fan-out from the owner/admin). Empty content/title.
    /// `commit_bytes` = `tls_serialize_detached` of the `MlsMessageOut`
    /// after `Session::add_member`/`remove_member_by_identity`. Cap
    /// [`MAX_COMMIT_BYTES`]; exceeding it ⇒ `None` (forward-compat).
    pub mls_commit: Option<Vec<u8>>,
    /// GROUP-FS F5: `Some(GroupMessageRef)` ⇒ a group application message.
    /// Empty content/title (the plaintext is INSIDE the ciphertext).
    /// Caps [`MAX_GROUP_ID_BYTES`]/[`MAX_GROUP_MSG_BYTES`]; exceeding them
    /// or the absence of the paired field ⇒ `None` (forward-compat).
    pub group_msg: Option<GroupMessageRef>,
    /// GROUP-FS F6 S4: `Some(WelcomeRelayRef)` ⇒ the owner asks a current-
    /// epoch member to forward `welcome_bytes` to `target_dest_hash`
    /// (a mesh-realistic fallback when the owner does not know a path to the new member,
    /// but another member does). Forge protection — the relay receiver does a
    /// membership check (peek group_id from welcome_bytes). Atomic pair
    /// `[target, welcome]`; invalid ⇒ `None` (forward-compat).
    pub welcome_relay: Option<WelcomeRelayRef>,
    /// GROUP-FS F8 S2: `Some(group_id_bytes)` ⇒ the leaving member sent a
    /// `min:mls_left` hint (UI "X has left the group"). Cap
    /// [`MAX_GROUP_ID_BYTES`]; exceeding it ⇒ `None` (forward-compat).
    /// **NOT an MLS Commit** — the receiver does no auto-Commit; a UI hint only.
    /// SEC-5 strip on !verified.
    pub mls_left: Option<Vec<u8>>,
    /// GROUP-FS F9 S3: `Some(group_id_bytes)` ⇒ the owner sent a
    /// `min:mls_kicked` hint to the removed member. The receiver marks
    /// `previous_membership=true` locally and drops the entry. Cap
    /// [`MAX_GROUP_ID_BYTES`]; exceeding it ⇒ `None` (forward-compat).
    /// SEC-5 strip on !verified.
    pub mls_kicked: Option<Vec<u8>>,
    /// GROUP-FS F10 S4: `Some(token_bytes)` ⇒ the scanner sent
    /// `min:qr_invite` with the 32-byte token from the `min://invite` QR. The inviter
    /// (handler in `node.rs`) validates the token against the pending table;
    /// on a match — consume + trigger AddGroupMember(source_hash). A length ≠
    /// [`QR_INVITE_TOKEN_LEN`] ⇒ `None` (forward-compat, parse does not fail).
    pub qr_invite_token: Option<Vec<u8>>,
    /// TASK-361: `Some(code)` ⇒ the peer asks for a bug report keyed by
    /// `code` (`min:diag_pair`). Any other length / not a bin ⇒ `None`.
    /// Empty content/title.
    pub diag_pair: Option<[u8; DIAG_PAIR_CODE_LEN]>,
    /// SCRSEC-2 A (screen policy): `Some(true/false)` ⇒ the peer reported its
    /// policy "do not screenshot our chat". `None` for ordinary messages / non-Min /
    /// malformed (forward-compat: not a bool ⇒ `None`). Empty content/title.
    /// The receiver persists it per conversation and sets FLAG_SECURE on this chat's screen.
    pub noss: Option<bool>,
    /// FWD-POLICY (unit 15): `Some(true/false)` ⇒ the peer reported the policy
    /// "do not take my messages out of the chat". It travels in the same policy message as
    /// [`Self::noss`]. `None` — the key was absent (old client / ordinary
    /// message / not a bool) ⇒ read as "did not ask".
    pub nofwd: Option<bool>,
    /// MSGR-PROFILE: `Some(bytes)` ⇒ the peer sent its micro-avatar (WebP,
    /// not longer than [`MAX_AVATAR_BYTES`]). Longer than the ceiling / not a bin ⇒ `None`
    /// (the receive cap is applied at parse, so that a foreign client cannot make us
    /// hold whatever it sends in memory). Empty content/title.
    pub avatar: Option<Vec<u8>>,
    /// TASK-619: `Some(bytes)` ⇒ the peer sent its profile (`min:profile`,
    /// not longer than [`MAX_PROFILE_BYTES`]; longer ⇒ `None`). Empty
    /// content/title; the node decodes the bytes.
    pub profile: Option<Vec<u8>>,
    /// TASK-402: `Some(version)` ⇒ the peer told the version of its full
    /// profile photo (`min:photo`); size `0` ⇒ it has none any more.
    pub photo: Option<PhotoVersion>,
    /// SCRSEC-2 notification: `true` ⇒ the peer took a screenshot of our chat
    /// (a boolean marker, mirror of `typing`). Empty content/title. The receiver emits
    /// `ScreenshotTaken`, NOT inbox_insert. Forward-compat: absent / not a bool ⇒ `false`.
    pub ss_taken: bool,
    /// GROUP-ROLES S6c: `Some(MemberBlockRef)` ⇒ a signed admin-block action
    /// (`min:member_block`). Empty content/title.
    /// The authz + LWW by the signed ts is applied by the receive handler (`node.rs`);
    /// verified-only strip in `from_parsed`. `None` for ordinary / non-Min /
    /// malformed messages.
    pub member_block: Option<MemberBlockRef>,
    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: `Some(GroupMetaFragRef)` ⇒
    /// this is one fragment of an opaque split of a larger `min:` message
    /// (Welcome/Commit/burst), made AFTER the signature of the sending node.
    /// node.rs buffers the fragments by `(source, blob_id)` and, once it has
    /// `total` pieces, concatenates the chunks into the original signed wire and
    /// runs it again through `parse`/`verify`/the dispatcher — the existing receive
    /// path stays unchanged. `None` for ordinary messages / non-Min /
    /// malformed (forward-compat).
    pub group_meta_frag: Option<GroupMetaFragRef>,
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: `Some(invite_blob)` ⇒ a roster
    /// owner pushed us an invite blob (`MRI1`, `min:rost_inv`) instead of a QR
    /// code or share link. Self-verifying (owner identity and signature inside
    /// the blob, checked by `min_store::roster_invite::parse_invite` in the
    /// receive handler); stripped for unverified senders in `from_parsed`.
    /// `None` for ordinary, non-Min and malformed messages.
    pub roster_invite_blob: Option<Vec<u8>>,
    /// `GROUP-CONTROL-NO-APPLY-ACK`: `Some(GroupAckRef)` ⇒ a member confirms
    /// it applied a Welcome/Commit at `epoch` (`min:group_ack`). Empty
    /// content/title. Unicast to whoever delivered that Welcome/Commit;
    /// the receive handler clears only that target's outstanding retry
    /// entry. `None` for ordinary, non-Min and malformed messages.
    pub group_ack: Option<GroupAckRef>,
    /// TASK-170 §5: `Some(GroupCatchup)` ⇒ group messages a member sent us
    /// outside MLS, over our PQ pair (`min:group_catchup`). Empty
    /// content/title. `None` for ordinary, non-Min and malformed messages.
    pub group_catchup: Option<GroupCatchup>,
    /// TASK-220: `Some(GroupNack)` ⇒ a member names group messages we
    /// carried to it that it can never open in MLS (`min:group_nack`).
    /// Empty content/title. `None` for ordinary, non-Min and malformed
    /// messages.
    pub group_nack: Option<GroupNack>,
    /// TASK-332: `Some(FileRef)` ⇒ the message carries a reference to a
    /// sealed file the receiver pulls (`min:file`), and no inline attachment.
    /// A reference beside an inline attachment or a voice marker is refused
    /// with them and counted in [`Self::attachments_dropped`].
    pub file_ref: Option<FileRef>,
    /// TASK-338: `Some(file_id)` ⇒ the sender has the file it was sent
    /// whole (`min:file_got`), a meta message with empty content and title.
    pub file_got: Option<[u8; FILE_REF_ID_LEN]>,
    /// TASK-426: the LXMF timestamps of voice notes the receiver of this
    /// message sent and its sender started to play (`min:heard`), a meta
    /// message with empty content and title. Empty for ordinary, non-Min
    /// and malformed messages.
    pub heard: Vec<f64>,
    /// TASK-332: `true` ⇒ the one entry of [`Self::files`] is a voice note
    /// (`min:voice`). Stated by the sender, never guessed from the name;
    /// `false` beside any shape other than exactly one file.
    pub voice: bool,
    /// TASK-686: `true` ⇒ `min:need` names a feature this build does not
    /// know ([`UNDERSTOOD_FEATURES`]), or its value is malformed. The parse
    /// has then already emptied the message: title, content, attachments
    /// and every field that changes other state are gone; only `ttl_secs`,
    /// `channel_id` and `relayed_from` (where the message belongs and how
    /// long it lives) are kept. The receiver stores and shows it as a
    /// message with nothing to show, which the interface draws as "needs a
    /// newer version of Min".
    pub not_understood: bool,
    /// TASK-700: `true` ⇒ [`Self::not_understood`], and the message had no
    /// body before it was emptied: no title, no content, no attachment
    /// (kept or dropped). Every meta message is such (an edit, a receipt, a
    /// group message, whose text travels inside the MLS ciphertext), and
    /// none has a place where its stub could be shown: the receiver applies
    /// nothing, writes no row and shows nothing. A marked message with a
    /// body keeps its row, the place of the stub. A sender that wants the
    /// stub shown gives its message a body.
    pub not_understood_meta: bool,
}

/// `GROUP-CONTROL-NO-APPLY-ACK`: the pair `(group_id, epoch)` from
/// `fields[0xFD]["min:group_ack"]`. Caps by construction: `group_id`
/// non-empty and at most [`MAX_GROUP_ID_BYTES`].
#[derive(Clone, Debug, PartialEq)]
pub struct GroupAckRef {
    /// The MLS group id of the applied Welcome/Commit.
    pub group_id: Vec<u8>,
    /// The MLS epoch the member reached by applying it.
    pub epoch: u64,
}

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: one fragment of a split from
/// `fields[0xFD]["min:group_meta_frag"]` — `array[bin blob_id(8), uint index,
/// uint total, bin chunk]`. `blob_id` groups the fragments of one split from
/// one sender (it distinguishes concurrent splits); `index < total` and
/// `total >= 1` are guaranteed by the parser (otherwise `None` as a whole — a malformed
/// split can neither be assembled nor told apart: a duplicate from the last chunk).
/// The chunk cap [`MAX_GROUP_META_FRAG_CHUNK_BYTES`] is the decoder's protection, not
/// the sender's budget (the real budget is computed by `min_packet::mtu` on the
/// send side).
#[derive(Clone, Debug, PartialEq)]
pub struct GroupMetaFragRef {
    /// Id shared by all fragments of one split from one sender.
    pub blob_id: [u8; GROUP_META_FRAG_ID_LEN],
    /// Position of this fragment, `0..total`.
    pub index: u16,
    /// Number of fragments in the split, at least 1.
    pub total: u16,
    /// This fragment's piece of the original signed wire; non-empty.
    pub chunk: Vec<u8>,
}

/// GROUP-FS F6 S4: the triple `(target_dest_hash, welcome_bytes, group_id)`
/// from `fields[0xFD]["min:mls_welcome_relay"]`. **`group_id` is explicitly in the wire**,
/// because a peek from welcome_bytes is impossible (an MLS Welcome message
/// encrypts group_info with the joiner_secret; the receiving relayer has no
/// access to it). The owner knows the group_id and writes it; the relayer reads it to perform the
/// forge-protection check (`am_member_of(group_id)`).
///
/// Caps are validated by construction in parse: `target=[u8; DESTINATION_LEN]` (the LXMF
/// dest_hash length), `welcome ≤ MAX_WELCOME_BYTES`, `group_id ≤
/// MAX_GROUP_ID_BYTES`.
#[derive(Clone, Debug, PartialEq)]
pub struct WelcomeRelayRef {
    /// The joiner the Welcome is to be forwarded to.
    pub target_dest_hash: [u8; DESTINATION_LEN],
    /// The MLS Welcome message, as serialized by the owner.
    pub welcome_bytes: Vec<u8>,
    /// The MLS group id the Welcome admits to, written by the owner.
    pub group_id: Vec<u8>,
    /// TASK-234: the members the owner named to forward this Welcome.
    pub forwarders: WelcomeForwarders,
}

/// TASK-234: the members named to forward a Welcome, padded by repetition
/// to [`WELCOME_FORWARDERS`](crate::WELCOME_FORWARDERS).
pub type WelcomeForwarders = [[u8; DESTINATION_LEN]; crate::WELCOME_FORWARDERS];

/// GROUP-ROLES S6c: the triple `(group_id, target_dest_hash, blocked)` from
/// `fields[0xFD]["min:member_block"]`. The carrier of a signed admin-block action.
/// `blocked`: `true` = block, `false` = unblock.
/// Authz (the actor owner/admin, Kick hierarchy) + LWW convergence by the signed
/// LXMF ts — the receive handler (`node.rs`); the codec does not know the semantics. Caps by
/// construction in parse: `group_id` non-empty ≤ [`MAX_GROUP_ID_BYTES`], `target`
/// exactly [`DESTINATION_LEN`] bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct MemberBlockRef {
    /// The MLS group id the action applies in.
    pub group_id: Vec<u8>,
    /// The member being blocked or unblocked.
    pub target_dest_hash: [u8; DESTINATION_LEN],
    /// `true` blocks the member, `false` unblocks it.
    pub blocked: bool,
}

/// GROUP-remove-wire: the pair (roster_id_hex, member_identity_hex). Atomic:
/// both keys are mandatory (forward-compat — a single one ⇒ malformed ⇒
/// `roster_remove=None`, like the REACT/EDIT pair).
#[derive(Clone, Debug, PartialEq)]
pub struct RosterRemoveRef {
    /// Hex 32 chars (16 bytes of truncated dest_hash). Valid by construction.
    pub roster_id_hex: String,
    /// Hex 128 chars (64 bytes of member identity = sign+enc). Valid by
    /// construction in parse.
    pub member_identity_hex: String,
}

/// GROUP-FS F5: the atomic pair `(group_id, ciphertext)` from
/// `fields[0xFD]["min:mls_app_msg"]`. `group_id` — raw bytes
/// (`Session::group_id_bytes()`), not a truncated_hash; `ciphertext` —
/// `tls_serialize_detached` of the MLS `PrivateMessage` (`Session::encrypt`).
/// The caps [`MAX_GROUP_ID_BYTES`] and [`MAX_GROUP_MSG_BYTES`] are validated by
/// construction in parse: invalid sizes ⇒ `LxmfMessage.group_msg=None`
/// (forward-compat).
#[derive(Clone, Debug, PartialEq)]
pub struct GroupMessageRef {
    /// The MLS group_id — a pointer to the session in the local `GroupRegistry`.
    pub group_id: Vec<u8>,
    /// The MLS PrivateMessage ciphertext. The MLS decryption itself does the sender
    /// verification inside; the LXMF transport verify merely protects the structural
    /// fields (the group_id pointer from substitution).
    pub ciphertext: Vec<u8>,
}

/// `GROUP-SIZE-CEILING-IS-SILENT`: a group control message the sender is not
/// allowed to write, because the field meant to carry it caps shorter.
///
/// Until this existed the encoder filtered the oversized field out and handed
/// back a well-formed, empty meta-LXMF. The newcomer then got a message with
/// no Welcome in it and the sender was told nothing, so a group that outgrew
/// [`MAX_WELCOME_BYTES`] stopped admitting members without a single line
/// anywhere saying so. The refusal is named here so every send path has
/// something to report and to count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum GroupMetaTooLarge {
    /// The Welcome is longer than [`MAX_WELCOME_CARRIED_BYTES`].
    #[error("MLS Welcome is {len} B, over the {cap} B cap of `min:mls_welcome`")]
    Welcome {
        /// Length of the Welcome, in bytes.
        len: usize,
        /// The cap it exceeded, in bytes.
        cap: u64,
    },
    /// The Commit is longer than [`MAX_COMMIT_CARRIED_BYTES`].
    #[error("MLS Commit is {len} B, over the {cap} B cap of `min:mls_commit`")]
    Commit {
        /// Length of the Commit, in bytes.
        len: usize,
        /// The cap it exceeded, in bytes.
        cap: u64,
    },
}

/// Why an LXMF message or propagation batch could not be parsed, verified
/// or encoded.
#[derive(Debug, Error)]
pub enum LxmfError {
    /// The buffer ends before the fixed header (two addresses and the
    /// signature).
    #[error("wire buffer too short: {got} bytes (minimum {min})")]
    TooShort {
        /// Length of the buffer received, in bytes.
        got: usize,
        /// Length of the header, in bytes.
        min: usize,
    },
    /// The msgpack reader failed; carries its error text.
    #[error("msgpack decode error: {0}")]
    MsgpackDecode(String),
    /// The msgpack is well-formed but not the expected structure: wrong
    /// array length or element type.
    #[error("unexpected payload structure: expected a msgpack array of 4 elements")]
    BadPayloadShape,
    /// The Ed25519 signature does not verify against the signer's key.
    #[error("signature invalid")]
    BadSignature,
    /// The given public identity does not hash to the message's `source_hash`.
    #[error("source public key invalid")]
    BadSourceKey,
    /// A propagation batch to encode holds more than `u32::MAX` messages;
    /// carries the count.
    #[error("batch contains too many messages: {0} > u32::MAX")]
    BatchTooLarge(usize),
}

/// TASK-402: the version of a full profile photo, as `min:photo` carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhotoVersion {
    /// The first [`crate::PHOTO_HASH_LEN`] bytes of the photo's SHA-256.
    pub hash: [u8; crate::PHOTO_HASH_LEN],
    /// The photo's size in bytes; `0` ⇒ no photo.
    pub size: u32,
}

impl PhotoVersion {
    /// The wire form: hash, then size big-endian.
    pub fn to_bytes(self) -> [u8; crate::PHOTO_VERSION_LEN] {
        let mut out = [0u8; crate::PHOTO_VERSION_LEN];
        out[..crate::PHOTO_HASH_LEN].copy_from_slice(&self.hash);
        out[crate::PHOTO_HASH_LEN..].copy_from_slice(&self.size.to_be_bytes());
        out
    }

    /// From the wire form.
    pub fn from_bytes(raw: &[u8; crate::PHOTO_VERSION_LEN]) -> Self {
        let mut hash = [0u8; crate::PHOTO_HASH_LEN];
        hash.copy_from_slice(&raw[..crate::PHOTO_HASH_LEN]);
        let mut size = [0u8; 4];
        size.copy_from_slice(&raw[crate::PHOTO_HASH_LEN..]);
        Self {
            hash,
            size: u32::from_be_bytes(size),
        }
    }
}
