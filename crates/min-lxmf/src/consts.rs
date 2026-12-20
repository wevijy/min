// SPDX-License-Identifier: Apache-2.0
//! Protocol constants: field ids, all `min:` extension keys and length caps.

use min_identity::ADDRESS_LEN;

#[allow(unused_imports)]
use crate::*;

pub const DESTINATION_LEN: usize = ADDRESS_LEN;

/// Length of the Ed25519 signature in the LXMF header, in bytes.
pub const SIGNATURE_LEN: usize = min_identity::ED25519_SIG_LEN;

pub(crate) const HEADER_LEN: usize = DESTINATION_LEN + DESTINATION_LEN + SIGNATURE_LEN; // 112
pub(crate) const MESSAGE_HASH_LEN: usize = 32;

/// LXMF `FIELD_CUSTOM_META` (`LXMF/LXMF.py:36`, python-LXMF 0.9.8) —
/// the single LXMF-sanctioned slot for arbitrary metadata.
/// A Min extension puts here a map with the `min:` namespace convention (NOT
/// squatting on the unallocated `0x10`, which risks a collision with a future standard).
pub(crate) const FIELD_CUSTOM_META: u8 = 0xFD;

/// LXMF `FIELD_FILE_ATTACHMENTS` (`LXMF/LXMF.py:12`, REAL python-LXMF;
/// reserved — NOT a `min:` extension, otherwise interop with Sideband/
/// Columba breaks). Value = msgpack array `[[fname:str, bytes], …]`
/// (Sideband convention). Pinned to the REAL source (red-line
/// like 0xFD): a byte mismatch means a foreign client will not show the attachment.
pub(crate) const FIELD_FILE_ATTACHMENTS: u8 = 0x05;

/// LXMF `FIELD_IMAGE` (`LXMF/LXMF.py:13`). Value = msgpack
/// `[type:str, bytes]`, type ∈ "png"/"jpg"/"webp" (Sideband convention).
pub(crate) const FIELD_IMAGE: u8 = 0x06;

/// TTL key inside `fields[0xFD]`. The `min:` namespace is the project-wide
/// convention for future Min extensions (a new feature = a new key).
pub(crate) const MIN_TTL_KEY: &str = "min:ttl_s";

/// MSGR-REPLY R1: the quote-snippet key inside `fields[0xFD]` (the same
/// 0xFD meta-map as `min:ttl_s`). A snippet of text, sent for receivers that
/// do not read [`MIN_REPLY_SENT_TS_KEY`] / [`MIN_REPLY_RECEIVED_TS_KEY`]; a
/// receiver that does shows its own copy of the target instead (TASK-433).
pub(crate) const MIN_REPLY_KEY: &str = "min:reply";

/// TASK-433: the reply answers a message its SENDER sent, the one with this
/// LXMF timestamp (f64). A key of its own per side, as
/// `min:del_t`/`min:del_r`: the two directions of a chat may share a stamp.
pub(crate) const MIN_REPLY_SENT_TS_KEY: &str = "min:reply_t";

/// TASK-433: the reply answers a message its sender RECEIVED from the
/// recipient, the one with this LXMF timestamp (f64).
pub(crate) const MIN_REPLY_RECEIVED_TS_KEY: &str = "min:reply_r";

/// MSGR-READ: the read-receipt cursor key inside `fields[0xFD]` —
/// f64 seconds (the LXMF wire timestamp of the last message read from the
/// sender). On receipt the sender marks all outbox messages to that peer
/// with `lxmf_timestamp <= read_to` as read.
pub(crate) const MIN_READ_TO_KEY: &str = "min:read_to";

/// TASK-426: the "heard" receipt — msgpack array of f64, the LXMF timestamps
/// of voice notes the RECEIVER of this receipt sent and its sender started
/// to play. One entry per voice, not a cursor like [`MIN_READ_TO_KEY`]: a
/// chat can be read without listening, and voices are heard out of order,
/// so "everything up to T" would clear marks of voices nobody heard. The
/// stamps address the voices as `min:reply_t` / `min:del_t` do.
pub(crate) const MIN_HEARD_KEY: &str = "min:heard";

/// TASK-426: the most voices one `min:heard` receipt names; the decoder
/// refuses a longer list, the builder writes no key for one.
///
/// Set by the geometry of ONE opportunistic packet, as
/// [`MAX_AVATAR_BYTES`]: each entry is a msgpack f64 (9 B), and 16 of them
/// with the key and the array header keep the signed receipt within
/// `min_packet::mtu::ENCRYPTED_MDU` with headroom. A sender owing more
/// sends more than one receipt. The test `heard_receipt_at_the_cap_fits_a_single_packet`
/// (min-node, where both constants are available) holds the number to the MTU.
pub const MAX_HEARD_PER_RECEIPT: usize = 16;

/// MSGR-DELIVERY (SIM-FIND-8): delivery confirmation — a 16-byte
/// `truncated_hash` of the signed LXMF wire of the message that the recipient
/// successfully decrypted AND stored. The sender finds the queue row by this hash
/// and moves it to "delivered".
///
/// Why a hash and not a timestamp cursor (like `min:read_to`): a cursor confirms
/// "everything up to moment T", which is correct for reading but wrong for delivery —
/// messages in the mesh arrive out of order, and one delivered message does not mean
/// the previous ones were delivered. An exact binding to the message is mandatory, otherwise a
/// retry of a
/// lost one would be cancelled by the confirmation of the next.
///
/// It travels the same path as the body (inside MLS on the secure session) ⇒ an observer
/// does not see it. No ACK is sent for an ACK, otherwise it loops.
pub(crate) const MIN_ACK_KEY: &str = "min:ack";

/// The length of a `min:ack` value is 16 bytes (`min_identity::TRUNCATED_HASH_LEN`).
pub const DELIVERY_ACK_LEN: usize = 16;

/// MSGR-REACT: target_ts of a reaction is an f64 (the LXMF wire timestamp of the
/// message being reacted to). Paired with [`MIN_REACT_EMOJI_KEY`]:
/// a `ReactionRef` is assembled only if both keys are present (decode
/// atomicity). The paired keys are a deliberate continuation of the flat convention
/// `min:ttl_s`/`min:reply`/`min:read_to`; the alternative (nested map)
/// would complicate the decoder for no gain.
pub(crate) const MIN_REACT_TS_KEY: &str = "min:react_t";

/// MSGR-REACT: the reaction emoji is a str (UTF-8). An empty `""` = "remove my
/// reaction from target_ts" (unreact); the key pair is still sent —
/// the recipient distinguishes "no reaction" (no keys) from "explicitly removed"
/// (`""`).
pub(crate) const MIN_REACT_EMOJI_KEY: &str = "min:react_e";

/// MSGR-CHANNEL C-S1: the roster_id_hex key in `fields[0xFD]`. Each
/// fan-out copy of a channel post carries this tag; the recipient resolves the
/// roster in the local DB, validates source==owner, and emits
/// `ChannelPostReceived`. The value is always hex of length `ROSTER_ID_HEX_LEN`
/// (16-byte truncated hash → 32 hex). Forward-compat: unknown lengths/
/// types are silently ignored (as for other min: fields).
pub(crate) const MIN_CHANNEL_KEY: &str = "min:channel";

/// 16 bytes roster_id × 2 hex = 32 chars. Hard cap at decode.
pub const ROSTER_ID_HEX_LEN: usize = 32;

/// MSGR-EDITDEL B2: the target lxmf_timestamp of the edited message (f64,
/// the same primitive as MSGR-REACT/READ). Paired with [`MIN_EDIT_CONTENT_KEY`].
pub(crate) const MIN_EDIT_TS_KEY: &str = "min:edit_t";

/// The new text (UTF-8, capped). Paired with [`MIN_EDIT_TS_KEY`]; forward-compat:
/// a single key ⇒ edit_ref=None (atomic pair, mirror of REACT).
pub(crate) const MIN_EDIT_CONTENT_KEY: &str = "min:edit_c";

/// MSGR-EDITDEL B2: the target lxmf_timestamp of the deleted message (f64). A single
/// key (not a pair) — there is no content; deleting the body by target_ts is enough.
pub(crate) const MIN_DELETE_TS_KEY: &str = "min:del_t";

/// TASK-417: the target lxmf_timestamp (f64) of a message the RECIPIENT sent
/// to the sender, which the sender asks it to delete ("delete for everyone"
/// of a message the sender received). A key of its own, apart from
/// [`MIN_DELETE_TS_KEY`]: the two name messages of opposite directions,
/// which may share a stamp.
pub(crate) const MIN_DELETE_RECEIVED_TS_KEY: &str = "min:del_r";

/// Cap on edit content on the decode side (DoS resistance + UI sanity). 8 KiB —
/// more than a normal chat bubble (~1 KiB of UTF-8 Cyrillic), less than the full LXMF body cap.
pub const MAX_EDIT_CONTENT_BYTES: u64 = 8192;

/// MSGR-GROUP G-S1 owner-relay: the ASCII hex of the 32-byte Ed25519 pubkey
/// of the original author (for group-policy posts that travel through the owner
/// relay). Decode requires exactly 64 chars, all hex. Paired with
/// `min:channel` — without the channel label rel_from is ignored.
pub(crate) const MIN_REL_FROM_KEY: &str = "min:rel_from";

/// 32 bytes of Ed25519 pubkey × 2 hex = 64 chars. Hard cap at decode.
pub const REL_FROM_HEX_LEN: usize = 64;

/// MSGR-TYPING (transient meta-LXMF): a boolean marker "the sender is now
/// typing". The receiver sees it → emits a `TypingReceived` event and does NOT
/// insert into the inbox (transient meta-message, like read_to/react/edit/delete).
/// Send side is throttled (Android: ≥5s between sends); the receive-side
/// indicator is visible for 8s after the last typing event.
pub(crate) const MIN_TYPING_KEY: &str = "min:typing";

/// SCRSEC-2 (screen policy A): a cooperative request "do not take a screenshot
/// of our chat". The value is a bool (`true` = ask for FLAG_SECURE, `false` =
/// remove it). Sent as a standalone meta-LXMF when the chat is opened and on each toggle flip;
/// the receiver persists it per conversation. An honest Min sets FLAG_SECURE on
/// this chat's screen; a camera or a foreign client bypasses it (like secret
/// chats in Telegram). Verified-only (SEC-5 strip).
pub(crate) const MIN_NOSS_KEY: &str = "min:noss";

/// FWD-POLICY (unit 15): a cooperative request "do not take my messages
/// out of this chat" — do not store them yourself and do not forward them. The value is a bool
/// (`true` = ask, `false` = remove), carried in the SAME policy message as
/// [`MIN_NOSS_KEY`]: the chat policy is one, and sending two packets on each
/// chat opening instead of one would be a cost for nothing. An absent key
/// (an old client) ⇒ `None` ⇒ "did not ask". Verified-only (SEC-5 strip).
pub(crate) const MIN_NOFWD_KEY: &str = "min:nofwd";

/// MSGR-PROFILE (unit 15+1): the owner's micro-avatar — WebP bytes that the
/// peer stores as the contact's photo. Carried in a separate empty meta-LXMF on
/// chat opening (mirror of `min:noss`); there is no room for it in the announce:
/// the business-card budget is 300 B for ALL of app_data.
pub(crate) const MIN_AVATAR_KEY: &str = "min:avatar";

/// TASK-619: the sender's profile — its name and status, as one opaque
/// blob the node codes (`min_node::profile`). Sent to a contact over the
/// pair in a separate empty meta-LXMF, the announce that carried it before
/// being gone (TASK-592).
pub(crate) const MIN_PROFILE_KEY: &str = "min:profile";

/// TASK-402: the version of the sender's full profile photo — its hash and
/// size ([`PHOTO_VERSION_LEN`] bytes, [`PhotoVersion`]). Sent to a contact
/// over the pair beside `min:profile`; the contact pulls the photo itself
/// over the pair's Link when the hash is new to it.
pub(crate) const MIN_PHOTO_KEY: &str = "min:photo";

/// TASK-402: bytes of a full photo's hash: the first 16 of its SHA-256.
pub const PHOTO_HASH_LEN: usize = 16;

/// TASK-402: bytes of `min:photo`: the hash and the size, `u32` big-endian.
pub const PHOTO_VERSION_LEN: usize = PHOTO_HASH_LEN + 4;

/// TASK-402: the largest full profile photo, in bytes (decision
/// 2026-12-17: 256 px, at most 16 KB).
pub const MAX_PHOTO_BYTES: usize = 16 * 1024;

/// TASK-830: the largest large profile photo, in bytes — the one opened
/// full screen, 1024 px at most, pulled over the pair's Link only when a
/// person taps the avatar. Decision 2026-12-20: 1 MB, as the phone
/// counts sizes. Not 1 MiB: the answer (a 20-byte header and the photo)
/// is one Resource, whose payload is at most 1 MiB - 1
/// (`min_resource::consts::MAX_EFFICIENT_SIZE`), so a photo of 1 MiB could
/// be set and never served. The worst square measured on the device, 1024
/// px of noise at q75, is 647 150 bytes. It never rides an LXMF; it lives
/// here beside [`MAX_PHOTO_BYTES`].
pub const MAX_LARGE_PHOTO_BYTES: usize = 1_000_000;

/// `META-PADDING-POLICY`: the carrier of padding up to the packet boundary.
///
/// Decision 2026-08-23: **the bucket = a whole packet** (`ENCRYPTED_MDU` under a
/// single envelope, `LINK_MDU` under a Link), not round numbers and not a
/// BLE fragment — the size of a fragment at padding time is unknown
/// in principle (padding is end-to-end, fragmentation is per hop).
///
/// The key is an existing `fields[0xFD]`, not a new envelope: `decode_min_fields`
/// skips unknown keys by byte span, so a build without padding support
/// will simply not notice it. The value is zeros; they carry no meaning,
/// they only fill the length.
pub(crate) const MIN_PAD_KEY: &str = "min:pad";

/// The avatar ceiling on the wire, in bytes.
///
/// Derived from the geometry of ONE opportunistic packet, not from taste. A measurement
/// (`probe` run of unit 16): an empty meta-LXMF = 142 B, the key + msgpack bin
/// header ≈ 14 B, and under the plaintext of a SINGLE packet
/// `min_packet::mtu::ENCRYPTED_MDU` = 375 B remains. Hence the limit ≈ 219 B; we take
/// **208** — with headroom for variance in the msgpack framing. The test
/// `avatar_at_the_cap_fits_a_single_packet` (min-node, where both constants are available) does
/// not let the number drift silently from the MTU.
///
/// What this means for the picture is also a measurement, and it twice refuted expectations.
/// On the host (PIL) a WebP 16×16 gave 74–114 B, and it seemed that even
/// 48×48 would fit. On the DEVICE the Android encoder is different: WebP has a floor of ≈ 570 B
/// at ANY size and quality (16×16 q20 → 566 B), JPEG ≈ 790 B, and only
/// **PNG** compresses for real: 16×16 RGB565 → 193 B, 32×32 → 309 B.
/// Therefore the avatar over the network is a PNG 16×16 (in a 46 dp circle it is blurry, and that
/// is
/// the honest price of one packet at MTU 500 without a Resource).
pub const MAX_AVATAR_BYTES: usize = 208;

/// TASK-619: the profile ceiling on the wire, in bytes — the avatar's
/// geometry (one opportunistic packet), one byte less for the key one byte
/// longer. The sender fits the status into what the name leaves; the test
/// `profile_at_the_cap_fits_a_single_packet` (min-node) pins it to the MTU.
pub const MAX_PROFILE_BYTES: usize = MAX_AVATAR_BYTES - 1;

/// SCRSEC-2 (notification): "I took a screenshot of our chat" —
/// a boolean marker (mirror of `min:typing`). Receiver → a row "N took a
/// screenshot". Fires only when the screen is NOT locked (otherwise a screenshot
/// is physically impossible). Verified-only (SEC-5 strip).
pub(crate) const MIN_SS_TAKEN_KEY: &str = "min:ss_taken";

/// GROUP-leave-wire: hex roster_id (16 bytes truncated dest_hash → 32 hex chars) —
/// a member-initiated "I am leaving" from the roster. The recipient (owner)
/// validates that the sender is a member and removes it from the roster.
pub(crate) const MIN_ROST_LEAVE_KEY: &str = "min:rost_leave";

/// GROUP-remove-wire: paired (roster_id_hex, member_identity_hex) —
/// an owner-initiated "X removed" from the roster. All remaining members
/// receive it and remove the member from their local copies. Sender verify =
/// the owner of the roster (a full mirror of the C-S2 channel-post path).
pub(crate) const MIN_ROST_REM_R_KEY: &str = "min:rost_rem_r";

pub(crate) const MIN_ROST_REM_M_KEY: &str = "min:rost_rem_m";

/// 64 bytes of member_identity (Ed25519 sign + X25519 enc) × 2 hex = 128 chars.
pub const MEMBER_IDENTITY_HEX_LEN: usize = 128;

/// `ONBOARD-3` join-wire: the owner's signature, cut out of the invite blob
/// (`MRI1`), which the one who joins by link returns to the owner as
/// proof that "I really do have the link".
/// It cannot be reproduced without the owner's private key, so this one
/// field is enough: the owner knows the rest of the invite's content from the same
/// roster row and reassembles it himself.
///
/// The roster_id does NOT travel here but in the paired [`MIN_CHANNEL_KEY`]: the same label
/// as the channel post's. This is not a saving of the key: `is_channel_post` in
/// `min-node/src/handlers.rs` relies precisely on `min:channel`, and without it an
/// empty join request would create an empty row for the owner in the conversation.
/// Body = `bin` of exactly [`ROSTER_JOIN_SIG_LEN`] bytes; a foreign length ⇒ `None`
/// (forward-compat, mirror `min:qr_invite`). SEC-5 strip on !verified.
pub(crate) const MIN_ROST_JOIN_KEY: &str = "min:rost_join";

/// The Ed25519 owner signature in the invite blob: 64 bytes.
pub const ROSTER_JOIN_SIG_LEN: usize = 64;

/// GROUP-FS F3: KeyPackage-request marker. The owner asks the future member
/// for its fresh MLS KeyPackage. Boolean=true (mirror `min:typing`); body/title
/// empty. The sender is the requester's address (by source_hash).
pub(crate) const MIN_KP_REQ_KEY: &str = "min:kp_req";

/// GROUP-FS F3: KeyPackage response — `bin` of the serialized MLS
/// KeyPackage (`Identity::keypackage()` → `tls_serialize_detached`). For the
/// ciphersuite `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` the real size is ~500 B;
/// the cap [`MAX_KP_RESP_BYTES`] is kept with headroom
/// for future extensions, not tuned to a specific number.
pub(crate) const MIN_KP_RESP_KEY: &str = "min:kp_resp";

/// DoS resistance: a cap on the declared length for `min:kp_resp` (decode), and on encode
/// a refusal to write a field longer than this. 3 KiB of headroom over the actual
/// ~500 B of the current KP. The sender path for large KPs may choose
/// Resource-over-Link (like attachments R4b), but the cap here protects the
/// receiver from an adversarial huge blob via 0xFD.
pub const MAX_KP_RESP_BYTES: u64 = 3072;

/// GROUP-FS F4: MLS Welcome — `bin` of the serialized `MlsMessageOut`
/// (`Session::add_member().welcome` → `tls_serialize_detached`). The size
/// depends on the number of group members and extensions; for 2–4 members under
/// `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` ≈ 1.5–2.5 KiB.
/// The Welcome to a new member goes ONCE; existing members receive the
/// Commit (F6). Encoded into `fields[0xFD]["min:mls_welcome"]`.
pub(crate) const MIN_MLS_WELCOME_KEY: &str = "min:mls_welcome";

/// DoS-resistance cap for `min:mls_welcome` that arrived as ONE ordinary packet.
/// Such a packet costs the sender one `min_crypto::pair_envelope::seal`, and this number is
/// the bound of the allocation that can be requested by them.
///
/// It no longer sets the group size (`GROUP-SIZE-CEILING-IS-SILENT`): a
/// Welcome that arrived by carrier has its own ceiling,
/// [`MAX_WELCOME_CARRIED_BYTES`]. A measurement, while this cap was the only one
/// (`probe_welcome_cap_group_size`): 34 members with a Welcome of 8027 B, and at
/// the 35th: 8238 B.
pub const MAX_WELCOME_BYTES: u64 = 8192;

/// `GROUP-SIZE-CEILING-IS-SILENT`: the cap of the same `min:mls_welcome`, when the
/// message arrived by a CARRIER that has already paid for the entry: fragment assembly
/// `min:group_meta_frag` or a Resource over an established Link.
///
/// Two caps, not one raised, because [`MAX_WELCOME_BYTES`] guards
/// not the size of the group but ONE ordinary packet: that costs the attacker one
/// `min_crypto::pair_envelope::seal`, and the cap is exactly the bound of the allocation that such
/// a
/// packet can request. The carrier has its own intake: fragment assembly is limited by the
/// number of parts and the number of buffers (`MAX_FRAG_BUFS` in `group/session.rs`), and
/// a Resource requires an established Link and declares its length in advance. Raising
/// the single-packet cap because of large groups would mean paying for them with the
/// side that has nothing to do with groups.
///
/// The value was chosen not to be round for the sake of roundness: together with
/// [`MAX_COMMIT_CARRIED_BYTES`] it must fit into what the segmented carrier can
/// carry ([`MAX_GROUP_META_FRAG_PARTS`] parts
/// minus parity), because an add salvo carries the Welcome and the Commit in ONE
/// message. `GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX` raised both caps
/// together with the parts ceiling; which group size they hold is stated by
/// the `probe_welcome_cap_group_size` measurement, not by this comment. What holds this
/// claim is not arithmetic in a comment, but
/// `min-node/tests/wire_group_meta_budget.rs::carried_caps_fit_the_segmented_carrier`
/// - it builds a real salvo at both caps and counts its parts.
pub const MAX_WELCOME_CARRIED_BYTES: u64 = 128 * 1024;

/// GROUP-FS F6: MLS Commit: `bin` of the serialized `MlsMessageOut`
/// (`Session::add_member().commit` / `Session::remove_member_by_identity().commit`
/// → `tls_serialize_detached`). The size is comparable to the Welcome for small groups
/// (≈ 0.5–2 KiB under `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`).
/// The Commit goes to all existing members on Add/Remove/Update (F6 fan-out).
/// Encoded into `fields[0xFD]["min:mls_commit"]`.
pub(crate) const MIN_MLS_COMMIT_KEY: &str = "min:mls_commit";

/// GROUP-FS F8 S2 (Min extension): a hint from the leaving member to the remaining ones that
/// it voluntarily left the group. The body is raw `group_id` bytes (cap
/// [`MAX_GROUP_ID_BYTES`]). This is a **UI hint** (forgeable; SEC-5 strip
/// when !verified), NOT an MLS Commit. The blocker for a native SelfRemove is not openmls:
/// `leave_group` and `leave_group_via_self_remove` are public there (0.8.1,
/// `mls_group/membership.rs:228,273`); `min-ratchet` has no processing of
/// Proposals at all, see `GROUP-SELF-REMOVE-NO-PROPOSAL`. The recipient
/// (owner) does NOT auto-Commit the removal; instead the UI shows "X
/// has left the group", and the owner can remove manually via
/// `NodeCommand::RemoveGroupMember` (F8 S1).
pub(crate) const MIN_MLS_LEFT_KEY: &str = "min:mls_left";

/// GROUP-FS F9 S3 (Min extension): a hint from the owner to the removed member:
/// "you were removed from the group". The body is raw `group_id` bytes (cap
/// [`MAX_GROUP_ID_BYTES`]). A mirror of `min:mls_left` from the other side of the
/// remove flow. Receive handler: on `am_member_of(gid)` → mark
/// `previous_membership=true` + drop the local entry. SEC-5 strip has already dropped
/// the unverified at the `from_parsed` level; sender-side forge protection
/// (the sender must be a current member of the group) guarantees that
/// a random peer cannot "throw us out" with a single ack-only LXMF.
pub(crate) const MIN_MLS_KICKED_KEY: &str = "min:mls_kicked";

/// GROUP-ROLES S6c (Min extension): a signed admin action blocking a member of the
/// group: this key closes F10-admin-block-sync. It synchronizes the block between nodes
/// over the signed-meta machinery. The form is msgpack
/// `array[bin group_id, bin target_dest_hash(24), bool blocked]` (`true`=block,
/// `false`=unblock). LWW ordering = the signed LXMF timestamp (as in S6a
/// role convergence) ⇒ the wire carries only the state, not the ts. Authz (the actor
/// owner/admin) + convergence = the receive handler (`node.rs`,
/// `apply_member_block`); this layer does not know the semantics. Verified-only: SEC-5
/// strip in `from_parsed`. The `min:` namespace ⇒ python-LXMF ignores it (the red line
/// "wire = RNS/LXMF compat" holds).
pub(crate) const MIN_MEMBER_BLOCK_KEY: &str = "min:member_block";

/// GROUP-FS F10 S4 (Min extension): QR-invite acceptance: the scanner sends the
/// inviter a 32-byte token from the `min://invite?token=…` QR code. The inviter
/// (owner/admin) validates the token against the pending table of the tokens it generated;
/// on a match it atomically consumes it (one-shot) and triggers
/// AddGroupMember(scanner_source_hash) via the usual kp_req flow. The body is `bin`
/// 32 bytes; a foreign length ⇒ `None` (forward-compat). SEC-5 strip on
/// verified: an unverified source may not initiate the invite flow.
pub(crate) const MIN_QR_INVITE_KEY: &str = "min:qr_invite";

/// The token length for `min:qr_invite` (32 B random, generated via OsRng
/// in `GroupRegistry::generate_invite_token`). Not to be confused with the MLS init key:
/// the binding to the KP happens through token consumption + the standard kp_req flow.
pub const QR_INVITE_TOKEN_LEN: usize = 32;

/// TASK-361 (pair report): a request "send me a bug report for our chat",
/// carrying a random code both sides key their report pseudonyms with, so
/// the two reports name each node alike. The value is bin of
/// [`DIAG_PAIR_CODE_LEN`] bytes. Sent as a standalone meta-LXMF; the receiver
/// asks its user and keeps the code only until the report leaves.
/// Verified-only (SEC-5 strip).
pub(crate) const MIN_DIAG_PAIR_KEY: &str = "min:diag_pair";

/// Bytes of the pair-report code: 128 random bits.
pub const DIAG_PAIR_CODE_LEN: usize = 16;

/// DoS-resistance cap for `min:mls_commit` that arrived as ONE ordinary packet:
/// a mirror of [`MAX_WELCOME_BYTES`] and for the same reason. The ceiling of the carried form
/// is [`MAX_COMMIT_CARRIED_BYTES`]. A measurement of the slope
/// (`probe_welcome_cap_group_size`): ≈82 B per member.
pub const MAX_COMMIT_BYTES: u64 = 8192;

/// A mirror of [`MAX_WELCOME_CARRIED_BYTES`] for `min:mls_commit`. It is smaller
/// precisely because the Commit grows more slowly than the Welcome (measurement
/// `probe_welcome_cap_group_size`: ≈82 B per member against ≈211), and both
/// must fit into one salvo.
pub const MAX_COMMIT_CARRIED_BYTES: u64 = 48 * 1024;

/// GROUP-FS F6 S4: Welcome relay: the owner sends existing members
/// `[target_dest_hash, welcome_bytes, group_id, forwarders]`. The recipient
/// (a current-epoch member of the same group), named in `forwarders`, forwards
/// `min:mls_welcome` to target_dest_hash.
/// Form: msgpack `array[bin DESTINATION_LEN, bin ≤cap, bin ≤MAX_GROUP_ID_BYTES,
/// bin WELCOME_FORWARDERS·DESTINATION_LEN]` (`fields::parse_welcome_relay_slice`). Forge-
/// protection: relay-payload
/// is accepted only from a current-epoch member of the same group (group_id →
/// group_registry membership-check).
pub(crate) const MIN_MLS_WELCOME_RELAY_KEY: &str = "min:mls_welcome_relay";

/// TASK-234: how many members the owner names to forward a newcomer's
/// Welcome. Every member forwarding made a join cost the group's size
/// squared on the wire; k named ones make it O(k). The list always holds
/// exactly this many addresses, so the burst stays one length for every
/// recipient whatever the group's size.
pub const WELCOME_FORWARDERS: usize = 3;

/// GROUP-FS F5: MLS application message: an atomic pair
/// `(group_id_bytes, ciphertext_bytes)`. Encoded into
/// `fields[0xFD]["min:mls_app_msg"]` as msgpack `array[bin, bin]`
/// (mirror `min:image` pair-as-array). `ciphertext_bytes` =
/// `tls_serialize_detached` of `MlsMessageOut::PrivateMessage`
/// (`Session::encrypt`). Title/content are empty: the plaintext travels INSIDE
/// the ciphertext, not outside. Member resolution goes by `group_id` in
/// `GroupRegistry`; the transport destination is the LXMF dest of the specific
/// recipient (per-member fan-out).
pub(crate) const MIN_MLS_APP_MSG_KEY: &str = "min:mls_app_msg";

/// DoS-resistance cap for `min:mls_app_msg.ciphertext`: protection of the DECODER, not
/// the sender's budget. The real ceiling is set by the MTU: a group app message on
/// the wire = `plaintext + 412` B at `ORIGINATOR_WIRE_MAX` = 475 then, so
/// text longer than ≈63 bytes already travelled as an oversized packet (measurement
/// `09bd54b`; today's ceiling is pinned by `group_wire_size_gate.rs`).
/// Over TCP/BLE such a packet passes; on an RNS interface with MTU 500 it is lost.
/// Cutting by Resource: the carry `GROUP-WIRE-RESOURCE-CUT`.
pub const MAX_GROUP_MSG_BYTES: u64 = 65_536;

/// GROUP-FS F5: cap of the length of `group_id_bytes` in `min:mls_app_msg`. OpenMLS
/// generates 32-byte `group_id`s in the current ciphersuite; there is headroom
/// for 64-byte identifiers of future ciphersuites.
pub const MAX_GROUP_ID_BYTES: u64 = 64;

/// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: segmentation of group
/// meta traffic (Welcome/Commit/burst) that, in one message, exceeds the
/// honest RNS MTU of 500. Splitting happens at the transport level
/// (node.rs), AFTER signing: each fragment is by itself a valid,
/// separately verifiable `min:` message, so the existing receive path
/// (`parse`/`verify`) does not change. Wire:
/// `array[bin blob_id(8), uint index, uint total, bin chunk]`.
pub(crate) const MIN_GROUP_META_FRAG_KEY: &str = "min:group_meta_frag";

/// The length of `blob_id`, a random identifier of the fragmented blob
/// (it distinguishes concurrent splits from one sender).
pub const GROUP_META_FRAG_ID_LEN: usize = 8;

/// DoS-resistance cap of one chunk of [`MIN_GROUP_META_FRAG_KEY`]. With a margin above the
/// real budget of the originator packet (`min_packet::mtu::ORIGINATOR_WIRE_MAX`
/// = 499 B minus the header/envelope/LXMF wrapping of this same field): the sender
/// splits noticeably less, and the cap here is the decoder's protection from an adversarial
/// huge value, not the sender's budget.
pub const MAX_GROUP_META_FRAG_CHUNK_BYTES: u64 = 512;

/// `GROUP-CEILING-STOPS-AT-THE-FRAGMENT-INDEX`: the most parts one
/// [`MIN_GROUP_META_FRAG_KEY`] cut may declare, parity included.
///
/// `index`/`total` are msgpack `uint` on the wire and always were; the old
/// `u8` in the types capped a cut at 255 parts and, as a side effect, capped
/// what a stranger could make the reassembler allocate for one cut. This
/// constant is that bound named, so widening the type to `u16` does not
/// silently raise it to 65 535. Decode refuses a larger `total`, encode
/// mirrors it. The aggregate budget across cuts lives in the reassembler
/// (`group/session.rs`).
pub const MAX_GROUP_META_FRAG_PARTS: u16 = 1024;

/// Cap of the quote length at ENCODE (characters, char-safe: we do not break UTF-8).
/// UX: enough for a preview; protection against wire inflation.
pub(crate) const MAX_REPLY_CHARS: usize = 120;

/// Cap at DECODE (declared length in bytes): a str longer than this ⇒ the value is
/// skipped (`skip_value`), reply=None: we do NOT allocate megabytes
/// for a malicious sender (DoS resistance, goal item 8). 120 chars ×
/// ≤4 bytes of UTF-8 = 480 → rounded up.
pub(crate) const MAX_REPLY_BYTES: u64 = 512;

/// MSGR-REACT: cap of emoji characters at ENCODE/DECODE (char-safe). 8
/// codepoints cover a single emoji + ZWJ family sequences (flags/families with up to
/// ~7 ZWJ joins). Longer ⇒ the value is ignored (parse does not fail).
pub(crate) const MAX_REACT_EMOJI_CHARS: usize = 8;

/// MSGR-REACT: cap of the UTF-8 bytes of an emoji at DECODE (declared-length gate). 8
/// codepoints × ≤4 bytes = 32 → rounded up. A ZWJ family emoji is ~24 B
/// in practice (Unicode 15). An adversarial gigabyte ⇒ skip + None.
pub(crate) const MAX_REACT_EMOJI_BYTES: u64 = 32;

/// Protection from adversarial deeply nested msgpack in `skip_value`
/// (forward-compat decode): exceeding it ⇒ malformed ⇒ ttl=None, but
/// `parse()` does NOT fail (DoS resistance, goal item 8).
pub(crate) const MAX_SKIP_DEPTH: u32 = 32;

/// The payload arity UNDER the signature: `[timestamp, title, content, fields]`
/// (`LXMF/LXMessage.py:359`). Exactly these elements go into `hashed_part`.
pub(crate) const SIGNED_PAYLOAD_ARITY: u32 = 4;

/// The payload arity ON THE WIRE, when the sender attached a message stamp:
/// `payload.append(stamp)` is done AFTER signing (`LXMF/LXMessage.py:368-370`).
pub(crate) const STAMPED_PAYLOAD_ARITY: u32 = 5;

/// DoS-resistance cap for one bin/str field in `read_bin_or_str`.
/// Bin32/Str32 with an untrusted wire length would allocate up to 4 GiB without this protection.
/// 512 KiB is a reasonable upper limit for any LXMF payload field.
pub(crate) const MAX_BIN_OR_STR_BYTES: u32 = 524_288;

/// DoS-resistance cap for `title` in the LXMF payload (decoding).
pub const MAX_TITLE_BYTES: u32 = 1_024;

/// DoS-resistance cap for `content` in the LXMF payload (decoding).
pub const MAX_CONTENT_BYTES: u32 = 262_144;

/// DoS-resistance cap for the number of elements of one Array16/32 or Map16/32
/// in `skip_value` (flat iteration; the depth guard does not cover a flat loop).
pub(crate) const MAX_SKIP_ELEMENTS: u64 = 65_536;

/// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: meta key of an invite blob a roster
/// owner pushes straight to a known contact instead of a QR code or share
/// link. Value = `bin`, the `MRI1` output of
/// `min_store::roster_invite::sign_invite`, self-verifying (owner identity and
/// signature inside the blob). The receiver runs `parse_invite` and asks the
/// user; receipt never mutates the store. SEC-5 strips it for an unverified
/// sender (mirror `min:qr_invite`).
pub(crate) const MIN_ROST_INVITE_KEY: &str = "min:rost_inv";

/// DoS cap for `min:rost_inv`. The largest invite blob is
/// `HEADER_LEN(2031) + MAX_NAME_LEN(256) + SIG_LEN(64)` = 2351 B
/// (`min_store::roster_invite`); rounded up for headroom. min-node guards the
/// pair with a longest-name invite that must survive build and parse.
pub const MAX_ROSTER_INVITE_BYTES: u64 = 2560;

/// `GROUP-CONTROL-NO-APPLY-ACK` (Min-extension): a member confirms it
/// decrypted and applied a Welcome or Commit, unicast straight back to
/// whoever delivered that Welcome/Commit — not the group owner separately,
/// not the whole group (decision 2026-09-14, "receiver = only the
/// issuer"). Form — msgpack `array[bin group_id, uint epoch]`. Carries
/// exactly `applied, epoch=N` and nothing else (privacy review 2026-09-14:
/// no extra telemetry beyond what the retry queue needs to clear one
/// target's entry). `min:` namespace ⇒ python-LXMF ignores it.
pub(crate) const MIN_GROUP_ACK_KEY: &str = "min:group_ack";

/// TASK-170 §5: group messages sent one peer outside MLS, over the PQ
/// pair (`crate::group_catchup`). `min:` namespace ⇒ python-LXMF ignores it.
pub(crate) const MIN_GROUP_CATCHUP_KEY: &str = "min:group_catchup";

/// TASK-220: a member names the group messages it can never open, back to
/// the member that carried them (`crate::group_nack`). `min:` namespace ⇒
/// python-LXMF ignores it.
pub(crate) const MIN_GROUP_NACK_KEY: &str = "min:group_nack";

/// TASK-332: a reference to a sealed file the receiver pulls
/// (`crate::file_ref`). Value = `bin`, [`crate::FileRef::encode`]. It
/// carries the file key, so it travels only inside an end-to-end encrypted
/// message; a message with it carries no inline attachment.
pub(crate) const MIN_FILE_KEY: &str = "min:file";

/// TASK-338: the recipient of a file has it whole ("downloaded"). Value =
/// `bin`, the 32-byte file id. Only a signed message counts (SEC-5), and
/// only from the peer the file was sent to; the sender then stops holding
/// its copy for that peer.
pub(crate) const MIN_FILE_GOT_KEY: &str = "min:file_got";

/// TASK-332: the one `fields[0x05]` entry is a voice note. Value = `true`.
/// The kind is stated, never guessed from the file name: a document named
/// `x.m4a` is a document.
pub(crate) const MIN_VOICE_KEY: &str = "min:voice";

/// TASK-686 (`plans/user-data-migration.md` §4.2 item 3, §5 M4): the
/// must-understand mark. Value = msgpack array of str, the names of the
/// features without which the message cannot be understood. Every other
/// `min:` key may be skipped by a reader that does not know it; this one
/// may not: a receiver that does not know a listed name applies nothing the
/// message says and shows "needs a newer version of Min" instead of it
/// (`LxmfMessage::not_understood`).
///
/// Names, not numbers: the key is on the wire only when a future feature
/// needs it, so its cost (about 15 B for one short name) falls on rare
/// messages, and a name needs no registry of numbers kept across branches.
pub(crate) const MIN_NEED_KEY: &str = "min:need";

/// TASK-686: the `min:need` feature names this build understands. Empty:
/// no feature of this build needs the mark, so any name is unknown here.
/// A feature that starts writing `min:need` adds its name in the same
/// build.
pub const UNDERSTOOD_FEATURES: &[&str] = &[];

/// TASK-686: the most names one `min:need` carries. A longer list is read
/// as not understood, never truncated: a dropped name could be the one
/// this build does not know.
pub const MAX_NEED_FEATURES: usize = 8;

/// TASK-686: the longest feature name in `min:need`, in bytes; a longer
/// one is read as not understood.
pub const MAX_NEED_FEATURE_BYTES: u32 = 32;

/// Largest inline attachment a receiver returns: the parse cap of one
/// `bin` (`MAX_BIN_OR_STR_BYTES`). A sender holds image and voice to it,
/// since a longer one arrives as a dropped attachment.
pub const MAX_INLINE_ATTACHMENT_BYTES: usize = MAX_BIN_OR_STR_BYTES as usize;
