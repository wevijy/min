// SPDX-License-Identifier: Apache-2.0
//! Events: the records and enums the app receives, `NodeEvent`, and the conversion from the core event.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J); only visibility changed.

use super::*;

/// Side of the Link session. Right now the node emits only Responder
/// (initiator-side keepalive is not wired).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LinkRole {
    Initiator,
    Responder,
}

impl From<CoreLinkRole> for LinkRole {
    fn from(r: CoreLinkRole) -> Self {
        match r {
            CoreLinkRole::Initiator => LinkRole::Initiator,
            CoreLinkRole::Responder => LinkRole::Responder,
        }
    }
}

/// FFI mirror of `min_packet::ProofKind`. `Packet` — Layer-3 receipt (the node received
/// and decrypted), `Lxmf` — application level (the LXMF parser + verify passed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiProofKind {
    Packet,
    Lxmf,
}

impl From<CoreProofKind> for FfiProofKind {
    fn from(k: CoreProofKind) -> Self {
        match k {
            CoreProofKind::Packet => FfiProofKind::Packet,
            CoreProofKind::Lxmf => FfiProofKind::Lxmf,
        }
    }
}

/// FFI mirror of `min_node::SendStatus`. `Delivered` arrives twice —
/// separately for the Packet and Lxmf PROOF. The caller may ignore the Packet variant
/// if it is interested only in the final application ack.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum SendStatus {
    Queued,
    Resolving,
    Sending,
    /// The envelope was accepted by the propagation node for storage (its application verdict,
    /// NOT a transport proof). A terminal status of the offline path: no further
    /// event for this row will come: no one tells the sender about the hand-over
    /// to the addressee.
    StoredOnNode,
    /// `PREKEY-NO-USER-SURFACE`: the direct path did not come together, the offline leg did not
    /// come together either — the mail waits for the addressee to return.
    /// Not an error and not an end:
    /// the row lives in the queue until `queue_ttl_secs` (7 days) and goes out by itself.
    /// The UI must distinguish this from `Sending`: previously both looked like hours "in
    /// transit", and the user saw no difference between "sending right now" and
    /// "waiting a week".
    WaitingForPeer,
    Delivered {
        kind: FfiProofKind,
    },
    Failed {
        reason: String,
    },
}

impl From<CoreSendStatus> for SendStatus {
    fn from(s: CoreSendStatus) -> Self {
        match s {
            CoreSendStatus::Queued => SendStatus::Queued,
            CoreSendStatus::Resolving => SendStatus::Resolving,
            CoreSendStatus::Sending => SendStatus::Sending,
            CoreSendStatus::StoredOnNode => SendStatus::StoredOnNode,
            CoreSendStatus::WaitingForPeer => SendStatus::WaitingForPeer,
            CoreSendStatus::Delivered { kind } => SendStatus::Delivered { kind: kind.into() },
            CoreSendStatus::Failed { reason } => SendStatus::Failed { reason },
        }
    }
}

/// MSGR-ATTACH/FILE R4b: one attachment for FFI/Kotlin. For an image,
/// `name` = type ("png"/"jpg"/"webp"); for a file, `name` = file name.
/// `bytes` — raw content (Kotlin `ByteArray`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct Attachment {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// Step 6 S3: outbound BLE chunk FROM the core TO the Kotlin radio. Kotlin
/// long-polls `recv_ble_outbound` and writes `chunk` to the peer `to`
/// (identity hash of width `ADDRESS_LEN` = 24 bytes, D2) over GATT.
#[derive(Debug, Clone, uniffi::Record)]
pub struct BleOutboundChunk {
    pub to: Vec<u8>,
    pub chunk: Vec<u8>,
}

// ──────────────── ROSTER R-S3: FFI-shapes (MSGR-CHANNEL/GROUP) ────────────────

/// Mirror of `min_store::roster::RosterPolicy` for UniFFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRosterPolicy {
    Group,
}

/// Mirror of `min_store::roster::RosterRole` for UniFFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRosterRole {
    Owner,
    Admin,
    Member,
}

/// Return value of `roster_create` — the id and the invite blob, so the caller has right away
/// something to hand to QR share, without a separate `roster_share` call).
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterCreatedInfo {
    pub roster_id_hex: String,
    pub invite_bytes: Vec<u8>,
}

/// Roster record for FFI/UI.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterInfo {
    pub roster_id_hex: String,
    /// Hex hybrid identity of the owner: [`min_identity::HYBRID_PUBLIC_LEN`] bytes
    /// (X25519 ‖ Ed25519 ‖ ML-DSA-65 pub) = 4032 characters. Key material,
    /// **not an address** — you cannot address the owner with it, see
    /// [`RosterInfo::owner_dest_hash_hex`].
    pub owner_identity_hex: String,
    /// ROSTER-DESTHASH: the owner's LXMF delivery dest ([`ADDRESS_LEN`] bytes,
    /// hex) — the **address** that `send_roster_leave` goes to. Computed by Rust
    /// ([`lxmf_dest_hash_hex`]); the UI takes it ready-made and recomputes nothing.
    pub owner_dest_hash_hex: String,
    pub name: String,
    pub policy: FfiRosterPolicy,
    pub my_role: FfiRosterRole,
    pub created_at_ms: i64,
    pub joined_at_ms: i64,
}

/// Roster member record.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterMemberInfo {
    /// Hex hybrid identity of the member: [`min_identity::HYBRID_PUBLIC_LEN`] bytes
    /// = 4032 characters. Key material, **not an address**; for addressing there is
    /// [`RosterMemberInfo::member_dest_hash_hex`].
    pub member_identity_hex: String,
    /// ROSTER-DESTHASH: the member's LXMF delivery dest ([`ADDRESS_LEN`] bytes,
    /// hex) — the **address** that `send_roster_remove` goes to. Computed by Rust
    /// ([`lxmf_dest_hash_hex`]); the UI takes it ready-made and recomputes nothing.
    pub member_dest_hash_hex: String,
    pub role: FfiRosterRole,
    pub added_at_ms: i64,
}

/// HUNT-C5: result of the owner fan-out of [`NodeApi::roster_post`].
///
/// `send_ids` — one per send successfully enqueued (the caller
/// correlates with `SendReceipt`). `skipped_members` — **LXMF dest_hash** (hex,
/// 48 characters = `ADDRESS_LEN` 24 bytes) of the members the fan-out did NOT reach because
/// the command buffer was full (`try_send` Full): the post did not reach them, and
/// there is no retry ⇒
/// the UI resolves the name by dest_hash and shows "who did not get it"
/// (`HUNT-C5-residual`). Empty = delivered to everyone. A member-side post (non-owner)
/// always gives an empty `skipped_members` (a single send to the owner; there is no partial
/// fan-out there).
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterPostOutcome {
    pub send_ids: Vec<String>,
    pub skipped_members: Vec<String>,
}

/// GROUP-ROLES S7: one `(member, role)` pair in [`NodeEvent::GroupRolesSnapshot`].
/// `dest_hash_hex` — the member's LXMF dest-hash (hex, lowercase); `role` —
/// the stable wire byte `Role::to_u8` (0=Owner/1=Admin/2=Member).
#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupMemberRole {
    pub dest_hash_hex: String,
    pub role: u8,
}

/// R-S4: one persisted channel post (history hydrate for UI-4).
#[derive(Debug, Clone, uniffi::Record)]
pub struct ChannelPostInfo {
    pub roster_id_hex: String,
    pub source_hash_hex: String,
    pub content: String,
    pub lxmf_timestamp_f64: f64,
    pub received_at_ms: i64,
    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: `true` ⇒ the post was written while
    /// transports were off and has not yet been broadcast. See [`GroupHistoryItem::pending`].
    pub pending: bool,
}

/// `CHANNEL-S4`: a channel this node found — heard, read from a
/// propagation node's catalog, or introduced by a link.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DiscoveredChannelInfo {
    pub channel_hex: String,
    /// `true` for a private channel. Authoritative only with `has_card`: an
    /// introduced channel is recorded before its card arrives.
    pub is_private: bool,
    pub card_hash_hex: String,
    /// Empty until an announce or the card names the channel.
    pub name: String,
    /// A person handed the channel over (a link or QR).
    pub introduced: bool,
    pub heard_at_ms: i64,
    /// The card of `card_hash_hex` is fetched and verified.
    pub has_card: bool,
    /// `lxmf.delivery` address of the owner the card binds, to match against
    /// contacts; `None` for a channel on its own key.
    pub owner_lxmf_hex: Option<String>,
}

/// FFI-level event. An analogue of `min_node::NodeEvent` with UTF-8 lossy
/// decoded strings instead of `Vec<u8>` (Kotlin works with `String` more pleasantly).
#[derive(Debug, Clone, uniffi::Enum)]
pub enum NodeEvent {
    AnnounceReceived {
        destination_hash_hex: String,
        /// ANNOUNCE-A5: `null` until the peer's PQ bundle is fetched — the slim card
        /// carries no ML-DSA key, and without it the address cannot be recomputed.
        /// The contact is identified by `destination_hash_hex`, which is always present.
        identity_hash_hex: Option<String>,
        /// RNS `app_data` reference, usually the node's display name.
        /// MSGR-PROFILE: the peer's decoded display name (from profile-v1
        /// app_data or the legacy plain-name fallback). Kotlin puts it in
        /// `ContactStore.cachedName`.
        app_data: String,
        /// MSGR-PROFILE: the peer's status from the announce (profile-v1). Empty if
        /// the peer set no status or sent a legacy plain-name announce.
        /// Kotlin puts it in `ContactStore.cachedStatus`.
        status_text: String,
        /// A wrapped node's current address, if its announce
        /// named one. Android probes it ([`probe_node`]) before rewriting the
        /// saved link of the node with that key.
        endpoint: Option<EndpointHint>,
    },
    LxmfReceived {
        source_hash_hex: String,
        timestamp_unix: f64,
        title: String,
        content: String,
        verified: bool,
        /// MSGR-REPLY R2: quote snippet (`None` = an ordinary message).
        reply_quote: Option<String>,
        /// MSGR-ATTACH R4b: image (`name`=type). `None` means none.
        image: Option<Attachment>,
        /// MSGR-FILE R4b: file attachments (`name`=file name).
        files: Vec<Attachment>,
        /// MSGR-ATTACH-progress receiver-bar: `Some(rhash_hex)` ⇒ the message
        /// arrived via Resource-over-Link (a large attachment). Android
        /// saves it into `ChatMsg.rhashHex` and matches it against
        /// `ResourceReceiveProgress.rhash_hex` to draw the progress bar.
        resource_rhash_hex: Option<String>,
        /// UX-D-3: the packet travelled through relays (transport hops > 0).
        /// Android draws a "↔↔" icon on the bubble.
        via_relay: bool,
    },
    PeerConnected {
        addr: String,
    },
    PeerDisconnected {
        addr: String,
    },
    /// Link session established. Right now it is always `role=Responder` (initiator-side
    /// keepalive is not wired — a known Phase 2 limit, Task #31).
    LinkEstablished {
        link_id_hex: String,
        role: LinkRole,
    },
    /// G7: the initiator identified itself via a LINK_IDENTIFY proof. UI/app may
    /// lock the TOFU binding (carry — UI consumer not wired).
    LinkIdentified {
        link_id_hex: String,
        /// X25519_pub(32) ‖ Ed25519_pub(32) — 128 hex chars.
        pubkey64_hex: String,
    },
    /// Progress/result of an outgoing LXMF (Stage-4 Phase 3a). `send_id` ↔
    /// the row returned from `send_lxmf()`.
    SendReceipt {
        send_id: String,
        status: SendStatus,
    },
    /// A-S4c2: PQXDH→MLS secure session with the peer established. The UI raises the
    /// shield (A-S4d). `dest_hex` = the peer's LXMF dest in hex.
    SecureSessionEstablished {
        dest_hex: String,
        role: LinkRole,
    },
    /// A-S4c2: the secure session was NOT established (timeout/identity-binding/
    /// MLS error/LP rejected). The UI removes "establishing…".
    SecureSessionFailed {
        dest_hex: String,
        reason: String,
    },
    /// MSGR-ATTACH-progress: send progress of a large attachment
    /// (Resource-over-Link, sender-side). `progress ∈ [0.0..1.0]`. UI
    /// shows a LinearProgressIndicator in the sender's Bubble.
    ResourceSendProgress {
        send_id: String,
        progress: f32,
    },
    /// MSGR-ATTACH-progress-rx: RECEIVE progress of a large attachment
    /// (Resource-over-Link, recipient-side). `progress ∈ [0.0..1.0]`.
    /// The receiver has no send_id; the key is `rhash_hex` (32 hex chars).
    /// The UI draws a placeholder on the first event and removes it on the next
    /// LxmfReceived from the same source (when the payload has assembled).
    ResourceReceiveProgress {
        rhash_hex: String,
        progress: f32,
    },
    /// MSGR-READ: an incoming read receipt was applied — the UI must mark the
    /// outbox messages for `peer_hash_hex` with `lxmf_timestamp <=
    /// read_to_f64` as read (✓✓ blue in the Bubble). `count` =
    /// the number of marked rows (0 = idempotent re-mark).
    ReadReceiptApplied {
        peer_hash_hex: String,
        read_to_f64: f64,
        count: u64,
    },
    /// MSGR-REACT (fresh-outbox-ts fix): right after `outbox_set_lxmf_
    /// timestamp` the UI receives the Rust-exact wire ts of the freshly sent
    /// message. The UI patches `ChatMsg.lxmfTimestampF64` by `send_id` —
    /// after that, reactions to the freshly sent message (peer→mine AND self-react)
    /// work live without an app restart.
    OutboxLxmfTimestampSet {
        send_id: String,
        ts_f64: f64,
    },
    /// MSGR-REACT: a reaction was applied to an outbox/inbox row — the UI draws
    /// an emoji chip under the bubble with `lxmf_timestamp == target_ts_f64`.
    /// `side` determines the slot: Mine (our reaction, local echo
    /// SendReaction, or someone else's in the rare self-react case) or Theirs
    /// (the peer's). `emoji=""` ⇒ unreact (the UI removes the chip). `count`=0 ⇒
    /// the store did not find the target_ts (legacy/pre-v9 row); the UI usually
    /// shows it optimistically.
    ReactionApplied {
        peer_hash_hex: String,
        target_ts_f64: f64,
        emoji: String,
        side: ReactionSide,
        count: u64,
    },
    /// MSGR-CHANNEL C-S2: a channel post was accepted. `source_hash_hex` =
    /// the owner's dest-hash (verified sender == roster.owner_identity on the
    /// Rust side). The UI draws the post in the roster view (NOT in a DM). Empty
    /// content = a legal post (Telegram style: a single emoji may be a
    /// "photo" + caption-only — not supported yet). content = UTF-8
    /// text; posts stripped of verified=false do NOT land HERE
    /// (LxmfOutcome::from_parsed zeroes channel_id for !verified).
    ChannelPostReceived {
        roster_id_hex: String,
        source_hash_hex: String,
        timestamp_unix: f64,
        content: String,
        /// MSGR-GROUP G-S1: hex Ed25519 pubkey of the original author if the
        /// post arrived via owner-relay (group policy). The UI draws "Bob:".
        /// `None` for direct owner posts / channels.
        relayed_from_hex: Option<String>,
    },
    /// MSGR-EDITDEL B3: the peer edits its message to us. The UI updates the
    /// Bubble with `lxmf_timestamp_f64 == target_ts_f64` from `peer_hash_hex`:
    /// replace the text with `new_content` and show the "(edited)" label.
    /// `count`=0 ⇒ the store did not find the target (legacy/pre-v12 row).
    EditApplied {
        peer_hash_hex: String,
        target_ts_f64: f64,
        new_content: String,
        edit_at_ms: i64,
        count: u64,
    },
    /// MSGR-EDITDEL B3: the peer deletes its message to us. The UI replaces the
    /// Bubble with a placeholder "(deleted)"; the original content is still in the
    /// store (carry — a tombstone wipe is possible later).
    DeleteApplied {
        peer_hash_hex: String,
        target_ts_f64: f64,
        deleted_at_ms: i64,
        count: u64,
    },
    /// MSGR-TYPING: the peer sent a typing marker. The UI shows "X is typing…"
    /// for 8 seconds; each new event extends the timer. Verified-only.
    TypingReceived {
        peer_hash_hex: String,
    },
    /// SCRSEC-2 A: the peer sent a screen policy. The UI persists it per conversation
    /// and FLAG_SECUREs the chat screen with this peer. Verified-only.
    ScreenPolicyReceived {
        peer_hash_hex: String,
        no_screenshot: bool,
        /// FWD-POLICY (item 15): the second flag of the same policy message —
        /// the peer asks not to take its messages out of the chat. The UI hides actions
        /// that copy someone else's message outward (today that is "Save to
        /// favourites"). An old client does not send the flag ⇒ `false`.
        no_forward: bool,
    },
    /// MSGR-PROFILE (item 16): the peer sent its micro-avatar (WebP,
    /// ≤ `min_lxmf::MAX_AVATAR_BYTES`). The UI puts it on the contact card and
    /// draws it instead of the initial. Verified-only.
    AvatarReceived {
        peer_hash_hex: String,
        avatar: Vec<u8>,
    },
    /// SCRSEC-2 notification: the peer took a screenshot of our chat. The UI shows
    /// a "N took a screenshot" line. Verified-only.
    ScreenshotTaken {
        peer_hash_hex: String,
    },
    /// FT-net4 bug-2/7 (sealed inbound spool, M4): an incoming DM went into the sealed
    /// spool while the DEK was locked (the app is backgrounded). The content is NOT carried
    /// (it arrives on drain after unlock) — only `source_hash_hex`, for a content-less
    /// notification "new message [from X]". MinService (FGS) posts it in the background.
    BackgroundMessageSpooled {
        source_hash_hex: String,
    },
    /// GROUP-leave-wire S2: the owner received a "I am leaving" signal from a member.
    /// node.rs has already run `roster_remove_member`. The UI updates the list.
    /// `member_source_hash_hex` = truncated 16B dest_hash of the sender.
    RosterMemberLeft {
        roster_id_hex: String,
        member_source_hash_hex: String,
    },
    /// `ONBOARD-3` join-wire: the owner checked the invite signature in the join request
    /// and entered the one who joined via the link as a member (node.rs has already run
    /// `roster_add_member`). The UI updates the members list.
    /// `member_source_hash_hex` = truncated 16B dest_hash of the joiner.
    RosterMemberJoined {
        roster_id_hex: String,
        member_source_hash_hex: String,
    },
    /// GROUP-remove-wire S2: the owner of a roster removed member M; this event
    /// is emitted at a member **not equal to M** (another participant). node.rs has already
    /// run `roster_remove_member`. The UI updates the members list.
    /// `member_identity_hex` = 64B pubkey of the excluded one (128 hex chars).
    RosterMemberRemoved {
        roster_id_hex: String,
        member_identity_hex: String,
    },
    /// GROUP-remove-wire S2: I was removed from roster R. node.rs ran
    /// `roster_delete(R)` locally. The UI closes RosterViewScreen and
    /// hides the roster from the list.
    RosterRemovedSelf {
        roster_id_hex: String,
    },
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: a roster owner pushed us an
    /// invite instead of a QR code or share link. The node has verified the
    /// sender, the owner signature inside the blob and that the sender is that
    /// owner, but has NOT mutated the store: the UI asks the user and on accept
    /// calls `roster_accept(invite_bytes)`, the same path as a QR invite.
    RosterInviteReceived {
        roster_id_hex: String,
        name: String,
        policy: FfiRosterPolicy,
        invite_bytes: Vec<u8>,
    },
    /// GROUP-FS F4: an MLS group was created locally (via the `create_group` command
    /// or via handle_welcome from the owner). `group_id_hex` = `Session::
    /// group_id_bytes` (hex). `members_hex` — the LXMF dest hashes of the members known
    /// at this moment (hex, including us). The owner after create_group:
    /// `members=[me]`; a member after Welcome: `members=[owner, me]`.
    ///
    /// F11-S1: `previous_membership` — a sticky flag (rejoin distinction).
    /// `true` ⇒ rejoin (there was a tombstone from F9 leave/remove); `false` ⇒
    /// fresh join or owner. UI: with `true` it draws a separator "new
    /// messages since [this Welcome]".
    GroupCreated {
        group_id_hex: String,
        members_hex: Vec<String>,
        previous_membership: bool,
    },
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: an invitation to a group came from
    /// someone whose key is not pinned, and the node **did not join**. The UI shows a
    /// question line: who sent it (`sender_hex`), which group it is and the name it
    /// is called by. The answer is `answer_group_invite`; `GroupCreated`
    /// arrives only after "yes".
    ///
    /// **Do not generate notifications for this event** — it is part of the rule, not
    /// decoration: the notification stays with the QR invitation, otherwise a
    /// stranger would get a person's shade for the price of a single message.
    GroupInviteOffered {
        sender_hex: String,
        group_id_hex: String,
        owner_dest_hex: String,
        /// Always `true` on this path: without a pin the address from the binding is not
        /// linked to the key next to it. The UI writes "owner not confirmed"
        /// and keeps the mark for the whole life of the group.
        owner_unverified: bool,
        /// How many earlier invitations from this same sender this row
        /// superseded (a sender has exactly one row).
        superseded: u32,
    },
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: invitations from senders for whom
    /// there is no room in the question queue are not shown at all. This is the
    /// only aggregate row under the list; `count` — how many DISTINCT
    /// senders were refused in the current window. Nothing is sent to the senders
    /// themselves: a refusal that replied would confirm that the address is alive.
    GroupInvitesRefused {
        count: u64,
    },
    /// GROUP-FS F4: a pending invite expired (1h TTL). The UI draws "could not
    /// invite X". Within that hour `kp_req` was repeated automatically
    /// (every 5 s tick), so expiry = the addressee never replied at all.
    GroupMemberInviteFailed {
        group_id_hex: String,
        member_source_hash_hex: String,
        reason: String,
    },
    /// GROUP-FS F5: an incoming group application message was decrypted.
    /// The UI finds the chat by `group_id_hex` and draws the UTF-8
    /// `plaintext` from `sender_hex`. The MLS-internal sender verify is already done; the LXMF
    /// transport verify additionally protects the pointer to the session.
    GroupMessageReceived {
        group_id_hex: String,
        sender_hex: String,
        plaintext: Vec<u8>,
        /// TASK-291: `GroupHistoryItem.ts_ms` of the same row; with the
        /// sender and the text it keys the UI's dedup of history and live.
        ts_ms: i64,
    },
    /// GROUP-FS F6 S2: a new member was added to the group (owner side).
    /// UI draws "Y was added to the group". `new_epoch` — the current
    /// epoch, for diagnostics / the F9 rejoin distinction.
    GroupMemberAdded {
        group_id_hex: String,
        member_dest_hash_hex: String,
        new_epoch: u64,
    },
    /// `GROUP-CONTROL-NO-APPLY-ACK`: `member_dest_hash_hex` confirmed
    /// (`min:group_ack`) it applied the Welcome/Commit we sent it. UI
    /// transition (decision 2026-09-14): "Invited" (`GroupMemberAdded`) →
    /// "In group" (this event) — exactly two states, no intermediate.
    GroupMemberJoinConfirmed {
        group_id_hex: String,
        member_dest_hash_hex: String,
        epoch: u64,
    },
    /// GROUP-FS F6 S2: receiver-side emit after `apply_commit` —
    /// an existing member advanced to the new epoch. UI: "group membership
    /// updated" (the concrete add/remove diff is an F11 carry).
    GroupCommitApplied {
        group_id_hex: String,
        new_epoch: u64,
    },
    /// GROUP-FS F8 S1: a member was removed from the group (owner-side emit after
    /// `remove_member` + Commit fan-out). UI draws "X removed Y" and
    /// drops the removed member from its own GroupStore. The removed member learns
    /// it via `GroupCommitApplied` (forward secrecy: its MLS session
    /// stops decrypting new messages).
    GroupMemberRemoved {
        group_id_hex: String,
        member_dest_hash_hex: String,
        new_epoch: u64,
    },
    /// `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: `remove_group_member` was refused,
    /// the group membership did NOT change.
    ///
    /// UI must return the member's row to its original state and show the
    /// `reason`. Until this event the refusal lived only in the Rust log: the button
    /// "remove" did nothing and stayed silent about it.
    ///
    /// `reason` is human-readable text; do not branch on it.
    /// In practice there are three causes: the member's credential is unknown to us (we did not
    /// invite them and joined not via their Welcome), the member is the group's owner,
    /// the member is us (for ourselves there is `leave_group`).
    GroupMemberRemoveFailed {
        group_id_hex: String,
        member_dest_hash_hex: String,
        reason: String,
    },
    /// GROUP-FS F8 S2: self-leave emit. The local state is dropped; the UI
    /// must remove the chat from the list + `GroupStore.forget(group_id)`.
    GroupLeft {
        group_id_hex: String,
    },
    /// GROUP-FS F8 S2: receiver-side emit on an incoming `min:mls_left` hint
    /// from a departing member. The UI draws "X left the group" (NOT an MLS Commit;
    /// the group's epoch is not advanced for the meta recipient — the next
    /// owner Remove is needed). `member_identity_hash_hex` = identity level
    /// (mirror of `GroupMessageReceived.sender_hex`).
    GroupMemberLeft {
        group_id_hex: String,
        member_identity_hash_hex: String,
    },
    /// GROUP-FS F9 S3: kicked-side emit on an incoming `min:mls_kicked` hint
    /// from the owner. The local state is dropped (tombstone-leave); the UI must
    /// remove the chat from the list + `GroupStore.forget(group_id)` + (optionally)
    /// show a toast "you were removed from X". Mirror of the `GroupLeft` self-action.
    GroupKicked {
        group_id_hex: String,
    },
    /// A member other than the inviter confirmed the group we
    /// joined. Sent once; the UI drops the "only the inviter has confirmed"
    /// banner for good.
    GroupLivenessConfirmed {
        group_id_hex: String,
    },
    /// Where the copy of one group message for one member stands. Sent at
    /// fanout, when an unproven copy is parked on the propagation node,
    /// and when the member's proof arrives. Keyed by `msg_ts_ms`, the
    /// timestamp of `SendGroupMessage`.
    GroupCopyStatus {
        group_id_hex: String,
        msg_ts_ms: i64,
        member_dest_hash_hex: String,
        status: GroupCopy,
    },
    /// The role of `target_dest_hash_hex` in the group state changed to
    /// `new_role` (0=Owner/1=Admin/2=Member) after an applied commit.
    /// The UI updates the member's roster badge. Rejected commits never
    /// arrive here.
    GroupRoleChanged {
        group_id_hex: String,
        target_dest_hash_hex: String,
        new_role: u8,
    },
    /// GROUP-ROLES S7: snapshot reply to [`NodeApi::request_group_roles`].
    /// `members` — the roles of the requested members, as `F` reads them over the current
    /// group state; `open` — the group's openness (a Member may invite ⇔ open).
    /// `my_invite_role` (`GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` S5) — our own
    /// invite-authorized role RIGHT NOW (wire byte,
    /// 0=Owner/1=Admin/2=Member) — what `F` gives our leaf key.
    /// The UI hydrates per-member badges and computes
    /// affordances (`GroupPerms.canInvite`) from it, not from `members[self]`.
    /// Unknown group ⇒ empty `members` + `open=false` + `my_invite_role=2`.
    /// Live deltas are `GroupRoleChanged`.
    GroupRolesSnapshot {
        group_id_hex: String,
        members: Vec<GroupMemberRole>,
        open: bool,
        my_invite_role: u8,
        /// Only the inviter has confirmed the epoch we joined at —
        /// the chat shows the banner while this holds.
        only_inviter_vouches: bool,
    },
    /// GROUP-FS F10 S1: ack after `block_group_member`. The UI adds
    /// `member_dest_hash_hex` to the local blocklist (incremental cache).
    /// `inserted=false` ⇒ state did not change here: an idempotent repeat or a
    /// [`NodeApi::request_group_blocklist`] hydration. The UI adds the member
    /// either way (Set semantics); ignoring it would lose the hydration.
    GroupMemberBlocked {
        group_id_hex: String,
        member_dest_hash_hex: String,
        inserted: bool,
    },
    /// GROUP-FS F10 S1: ack after `unblock_group_member`. Mirror of
    /// [`Self::GroupMemberBlocked`].
    GroupMemberUnblocked {
        group_id_hex: String,
        member_dest_hash_hex: String,
        removed: bool,
    },
    /// GROUP-FS F10 S2: `add_group_member` was rejected because the target is
    /// blocked in this group. UI: "cannot invite — the user is blocked".
    /// Mirror of the `GroupMemberInviteFailed`-style.
    GroupMemberBlockedReject {
        group_id_hex: String,
        member_dest_hash_hex: String,
    },
    /// GROUP-FS F10 S4: ack after `generate_invite_token`. The UI builds the QR
    /// `min://invite?gid=<group_id_hex>&inviter=<self_hex>&key=<inviter_key_hex>&token=<token_hex>`.
    ///
    /// `GROUP-FABRICATED-IN-OWNERS-NAME`: `inviter_key_hex` — 64 hex characters of the
    /// Ed25519 signing key of this node. Without it the scanner cannot
    /// tell the inviter's group from a group fabricated in their name.
    InviteTokenGenerated {
        group_id_hex: String,
        inviter_key_hex: String,
        token_hex: String,
    },
    /// GROUP-FS F10 S4: an incoming `min:qr_invite` validated on the owner side.
    /// kp_req to the scanner was sent; the UI gets the usual `GroupMemberAdded`,
    /// the scanner gets `GroupCreated` (welcomed path) after the Welcome. The event serves
    /// logging only (the UI rarely shows this hint).
    QrInviteAccepted {
        group_id_hex: String,
        scanner_dest_hash_hex: String,
    },
    /// `PKT-F10d` **G1**: a mail-pull pass from a propagation node
    /// ([`NodeApi::sync_propagation`]).
    ///
    /// A flat view of the core enum `PropagationSyncStatus` — UniFFI does not carry
    /// nested enums with data across the boundary cheaply, and the UI shows one status line
    /// anyway. `state` — **stable** strings;
    /// Kotlin matches on them:
    /// - `"no_node"` — nothing to pull from (the node is not configured, its path is unknown,
    ///   or it declared that it does not store mail); the reason is in `reason`;
    /// - `"linking"` — setting up a Link to the node;
    /// - `"requested"` — the list was requested;
    /// - `"offered"` — the node replied: `available` offered in this page,
    ///   `wanted` of them requested. There may be several pages per sync
    ///   (`"requested"` → `"offered"` repeat) until the queue runs out;
    ///   `available > wanted` — part of what was offered was already requested in this
    ///   sync (this is not the end), and `wanted = 0` — a guaranteed
    ///   end: there is nothing more to ask for;
    /// - `"failed"` — a refusal from the node or a dropped connection; the reason is in `reason`.
    ///
    /// There is deliberately no terminal "sync complete": the bodies arrive as
    /// separate Resources and appear as ordinary [`NodeEvent::LxmfReceived`].
    PropagationSyncState {
        state: String,
        available: u32,
        wanted: u32,
        reason: String,
    },
    /// A-S1 S4a: the responder detected MLS state drift via a restore-LR.
    /// The UI must show "The session with this contact is out of sync.
    /// Reset and start over?" and (on Reset) call
    /// [`NodeApi::reset_ratchet`] with the same `peer_credential_pk_hex`.
    /// The epochs are given for diagnostics (the UI may show "N vs N").
    SessionDesyncDetected {
        peer_credential_pk_hex: String,
        own_epoch: u64,
        peer_epoch: u64,
    },
    /// `PROP-ACK-MVP`: announce of a propagation node — a mirror of
    /// [`min_node::NodeEvent::PropagationNodeAnnounced`]. Separate from
    /// `AnnounceReceived`, so that Kotlin can build the list of nodes WITHOUT
    /// auto-selecting the first one heard.
    PropagationNodeAnnounced {
        destination_hash_hex: String,
        /// The node accepts mail right now; `false` — show a "does not accept
        /// mail now" badge, do not block the choice.
        enabled: bool,
        /// The PoW cost in bits the node requires for an upload.
        stamp_cost: u32,
        /// The node's name for the UI. May be empty.
        name: String,
    },
    /// `CHANNEL-S4`: the found channels changed — an announce,
    /// a verified card or a catalog; re-read `channels_discovered`.
    ChannelDiscoveryChanged,
    /// `CHANNEL-S4`: a card or catalog fetch failed; `reason` is for the log.
    ChannelDiscoveryFailed {
        reason: String,
    },
    /// `channel_create` hosted the channel; it is announced and
    /// kept in the store from now on.
    ChannelHosted {
        channel_hex: String,
    },
    /// The node refused to host the channel.
    ChannelHostRefused {
        reason: String,
    },
    /// `channel_publish` stored the post on this host.
    ChannelPostPublished {
        channel_hex: String,
        publisher_hex: String,
        seq: u64,
    },
    ChannelPostRefused {
        channel_hex: String,
        reason: String,
    },
    /// The answer to `channel_pull`. `rejected` counts posts that
    /// did not verify or open; `more` — the source holds posts past these.
    ChannelPostsPulled {
        channel_hex: String,
        posts: Vec<channels::PulledChannelPost>,
        rejected: u32,
        more: bool,
    },
    ChannelPullFailed {
        channel_hex: String,
        reason: String,
    },
    /// The archive of `node_hex` took the post.
    ChannelPostArchived {
        channel_hex: String,
        node_hex: String,
    },
    ChannelArchiveFailed {
        channel_hex: String,
        node_hex: String,
        reason: String,
    },
    /// `channel_join` got `keys` content keys; pulls open posts.
    ChannelJoined {
        channel_hex: String,
        keys: u32,
    },
    ChannelJoinFailed {
        channel_hex: String,
        reason: String,
    },
    /// A private channel hosted here started a new key; `members`
    /// remain.
    ChannelKeyRotated {
        channel_hex: String,
        members: u32,
    },
    ChannelMemberRemoveFailed {
        channel_hex: String,
        reason: String,
    },
    /// Distinct readers of a hosted channel in `week`.
    ChannelReadersCounted {
        channel_hex: String,
        week: u32,
        estimate: u64,
    },
    ChannelReadersFailed {
        channel_hex: String,
        reason: String,
    },
}

/// MSGR-REACT: which of the two reaction slots in the row. A mirror of
/// [`min_store::ReactionSide`] for the UniFFI binding (Kotlin enum).
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReactionSide {
    Mine,
    Theirs,
}

impl From<min_store::ReactionSide> for ReactionSide {
    fn from(s: min_store::ReactionSide) -> Self {
        match s {
            min_store::ReactionSide::Mine => Self::Mine,
            min_store::ReactionSide::Theirs => Self::Theirs,
        }
    }
}

/// Conversion core event → FFI event. `None` is reserved for core
/// variants without an FFI mirror (at present there are none — all events
/// pass through); `recv_event` filters out `None`s transparently anyway, as
/// forward-compat insurance for future internal-only variants.
///
/// The match routes each group of variants to its own function, and it
/// stays exhaustive: a new core variant fails the build here, where a
/// catch-all would drop it in silence. A group function sees only the
/// variants routed to it.
pub(super) fn convert_core_event(core: CoreEvent) -> Option<NodeEvent> {
    let ev = match core {
        // ANNOUNCE-A3b: fetching the peer's PQ keys is an internal protocol matter.
        // The UI need not know about it (the user does not choose whether to download
        // the keys), so these are the first variants WITHOUT an FFI mirror — exactly the
        // case `None` is reserved for here. The consumer is
        // A4 (lazy fetch) inside `node_loop`.
        CoreEvent::PqBundleBound { .. }
        | CoreEvent::PqPrekeyBound { .. }
        | CoreEvent::PqBundleFailed { .. } => return None,
        // `LINK-PQ-UPGRADE`: the upgrade of a Link is the protocol's business
        // in the first slice; its caller is inside `node_loop`, and the numbers
        // are counters of the metrics snapshot.
        CoreEvent::LinkPqUpgraded { .. }
        | CoreEvent::LinkPqUpgradeFailed { .. }
        | CoreEvent::LinkPqInboundUpgradeFailed { .. } => return None,
        e @ (CoreEvent::ChannelAnnounced { .. }
        | CoreEvent::ChannelCardFetched { .. }
        | CoreEvent::ChannelCatalogFetched { .. }
        | CoreEvent::ChannelCardFailed { .. }
        | CoreEvent::ChannelCatalogFailed { .. }
        | CoreEvent::ChannelHosted { .. }
        | CoreEvent::ChannelHostRefused { .. }
        | CoreEvent::ChannelPostPublished { .. }
        | CoreEvent::ChannelPostRefused { .. }
        | CoreEvent::ChannelPostsPulled { .. }
        | CoreEvent::ChannelPullFailed { .. }
        | CoreEvent::ChannelPostArchived { .. }
        | CoreEvent::ChannelArchiveFailed { .. }
        | CoreEvent::ChannelJoined { .. }
        | CoreEvent::ChannelJoinFailed { .. }
        | CoreEvent::ChannelKeyRotated { .. }
        | CoreEvent::ChannelMemberRemoveFailed { .. }
        | CoreEvent::ChannelReadersCounted { .. }
        | CoreEvent::ChannelReadersFailed { .. }) => return convert_channel_event(e),
        e @ (CoreEvent::AnnounceReceived { .. }
        | CoreEvent::LxmfReceived { .. }
        | CoreEvent::PeerConnected { .. }
        | CoreEvent::PeerDisconnected { .. }
        | CoreEvent::LinkEstablished { .. }
        | CoreEvent::LinkIdentified { .. }
        | CoreEvent::SendReceipt { .. }
        | CoreEvent::SecureSessionEstablished { .. }
        | CoreEvent::SecureSessionFailed { .. }
        | CoreEvent::ResourceSendProgress { .. }
        | CoreEvent::ResourceReceiveProgress { .. }
        | CoreEvent::ReadReceiptApplied { .. }
        | CoreEvent::ReactionApplied { .. }
        | CoreEvent::OutboxLxmfTimestampSet { .. }
        | CoreEvent::ChannelPostReceived { .. }
        | CoreEvent::EditApplied { .. }
        | CoreEvent::DeleteApplied { .. }
        | CoreEvent::TypingReceived { .. }
        | CoreEvent::ScreenPolicyReceived { .. }
        | CoreEvent::AvatarReceived { .. }
        | CoreEvent::ScreenshotTaken { .. }
        | CoreEvent::BackgroundMessageSpooled { .. }) => return convert_message_event(e),
        e @ (CoreEvent::RosterMemberLeft { .. }
        | CoreEvent::RosterMemberJoined { .. }
        | CoreEvent::RosterMemberRemoved { .. }
        | CoreEvent::RosterRemovedSelf { .. }
        | CoreEvent::RosterInviteReceived { .. }
        | CoreEvent::GroupCreated { .. }
        | CoreEvent::GroupInviteOffered { .. }
        | CoreEvent::GroupInvitesRefused { .. }
        | CoreEvent::GroupMemberInviteFailed { .. }
        | CoreEvent::GroupMessageReceived { .. }
        | CoreEvent::GroupMemberAdded { .. }
        | CoreEvent::GroupMemberJoinConfirmed { .. }
        | CoreEvent::GroupCommitApplied { .. }
        | CoreEvent::GroupMemberRemoved { .. }
        | CoreEvent::GroupMemberRemoveFailed { .. }
        | CoreEvent::GroupLeft { .. }
        | CoreEvent::GroupMemberLeft { .. }
        | CoreEvent::GroupKicked { .. }
        | CoreEvent::GroupLivenessConfirmed { .. }
        | CoreEvent::GroupCopyStatus { .. }) => return convert_membership_event(e),
        e @ (CoreEvent::GroupRoleChanged { .. }
        | CoreEvent::GroupRolesSnapshot { .. }
        | CoreEvent::GroupMemberBlocked { .. }
        | CoreEvent::GroupMemberUnblocked { .. }
        | CoreEvent::GroupMemberBlockedReject { .. }
        | CoreEvent::InviteTokenGenerated { .. }
        | CoreEvent::QrInviteAccepted { .. }) => return convert_group_admin_event(e),
        // `PKT-F10d` G1: flat view of `PropagationSyncStatus`. The status lines
        // are defined HERE and are a contract with Kotlin — do not change them
        // without fixing the UI.
        CoreEvent::PropagationSyncState { status } => {
            use min_node::PropagationSyncStatus as S;
            let (state, available, wanted, reason) = match status {
                S::NoNode { reason } => ("no_node", 0, 0, reason),
                S::Linking => ("linking", 0, 0, String::new()),
                S::Requested => ("requested", 0, 0, String::new()),
                S::Offered { available, wanted } => ("offered", available, wanted, String::new()),
                S::Failed { reason } => ("failed", 0, 0, reason),
            };
            NodeEvent::PropagationSyncState {
                state: state.to_string(),
                available,
                wanted,
                reason,
            }
        }
        CoreEvent::SessionDesyncDetected {
            peer_credential_pk,
            own_epoch,
            peer_epoch,
        } => NodeEvent::SessionDesyncDetected {
            peer_credential_pk_hex: hex::encode(peer_credential_pk),
            own_epoch,
            peer_epoch,
        },
        CoreEvent::PropagationNodeAnnounced {
            destination_hash,
            enabled,
            stamp_cost,
            name,
        } => NodeEvent::PropagationNodeAnnounced {
            destination_hash_hex: hex::encode(destination_hash),
            enabled,
            stamp_cost,
            name,
        },
    };
    Some(ev)
}

/// [`convert_core_event`] for channel discovery, hosting, posts, the archive, membership and readers.
fn convert_channel_event(core: CoreEvent) -> Option<NodeEvent> {
    let ev = match core {
        // `CHANNEL-S4`: the node has recorded what it found; the app re-reads
        // the list.
        CoreEvent::ChannelAnnounced { .. }
        | CoreEvent::ChannelCardFetched { .. }
        | CoreEvent::ChannelCatalogFetched { .. } => NodeEvent::ChannelDiscoveryChanged,
        CoreEvent::ChannelCardFailed { reason, .. }
        | CoreEvent::ChannelCatalogFailed { reason, .. } => {
            NodeEvent::ChannelDiscoveryFailed { reason }
        }
        // Hosting, posts, the archive, membership and readers.
        CoreEvent::ChannelHosted { destination_hash } => NodeEvent::ChannelHosted {
            channel_hex: hex::encode(destination_hash),
        },
        CoreEvent::ChannelHostRefused { reason } => NodeEvent::ChannelHostRefused { reason },
        CoreEvent::ChannelPostPublished {
            destination_hash,
            publisher,
            seq,
            ..
        } => NodeEvent::ChannelPostPublished {
            channel_hex: hex::encode(destination_hash),
            publisher_hex: hex::encode(publisher),
            seq,
        },
        CoreEvent::ChannelPostRefused {
            destination_hash,
            reason,
        } => NodeEvent::ChannelPostRefused {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        CoreEvent::ChannelPostsPulled {
            destination_hash,
            posts,
            rejected,
            more,
        } => NodeEvent::ChannelPostsPulled {
            channel_hex: hex::encode(destination_hash),
            posts: posts.into_iter().map(Into::into).collect(),
            rejected: u32::try_from(rejected.len()).unwrap_or(u32::MAX),
            more,
        },
        CoreEvent::ChannelPullFailed {
            destination_hash,
            reason,
        } => NodeEvent::ChannelPullFailed {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        CoreEvent::ChannelPostArchived {
            destination_hash,
            node,
        } => NodeEvent::ChannelPostArchived {
            channel_hex: hex::encode(destination_hash),
            node_hex: hex::encode(node),
        },
        CoreEvent::ChannelArchiveFailed {
            destination_hash,
            node,
            reason,
        } => NodeEvent::ChannelArchiveFailed {
            channel_hex: hex::encode(destination_hash),
            node_hex: hex::encode(node),
            reason,
        },
        CoreEvent::ChannelJoined {
            destination_hash,
            keys,
        } => NodeEvent::ChannelJoined {
            channel_hex: hex::encode(destination_hash),
            keys: u32::try_from(keys).unwrap_or(u32::MAX),
        },
        CoreEvent::ChannelJoinFailed {
            destination_hash,
            reason,
        } => NodeEvent::ChannelJoinFailed {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        CoreEvent::ChannelKeyRotated {
            destination_hash,
            members,
        } => NodeEvent::ChannelKeyRotated {
            channel_hex: hex::encode(destination_hash),
            members: u32::try_from(members).unwrap_or(u32::MAX),
        },
        CoreEvent::ChannelMemberRemoveFailed {
            destination_hash,
            reason,
        } => NodeEvent::ChannelMemberRemoveFailed {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        CoreEvent::ChannelReadersCounted {
            destination_hash,
            week,
            estimate,
        } => NodeEvent::ChannelReadersCounted {
            channel_hex: hex::encode(destination_hash),
            week,
            estimate,
        },
        CoreEvent::ChannelReadersFailed {
            destination_hash,
            reason,
        } => NodeEvent::ChannelReadersFailed {
            channel_hex: hex::encode(destination_hash),
            reason,
        },
        other => unreachable!("convert_core_event routes {other:?} elsewhere"),
    };
    Some(ev)
}

/// [`convert_core_event`] for announces, messages, peers, Links, receipts, secure sessions, resources
/// and the per-chat signals: reactions, edits, deletes, typing, screen, avatar.
fn convert_message_event(core: CoreEvent) -> Option<NodeEvent> {
    let ev = match core {
        CoreEvent::AnnounceReceived {
            destination_hash,
            identity_hash,
            app_data,
        } => {
            // MSGR-PROFILE: app_data — profile-v1 (name+status) or legacy
            // plain-name; decode tells them apart by tag and falls back.
            let profile = min_node::profile::decode(&app_data);
            NodeEvent::AnnounceReceived {
                destination_hash_hex: hex::encode(destination_hash),
                identity_hash_hex: identity_hash.map(hex::encode),
                app_data: profile.name,
                status_text: profile.status,
                endpoint: profile.endpoint.map(|hint| EndpointHint {
                    node_key_hex: hex::encode(hint.node_key),
                    addr: hint.addr.to_string(),
                }),
            }
        }
        CoreEvent::LxmfReceived {
            source_hash,
            timestamp,
            title,
            content,
            verified,
            reply_quote,
            image,
            files,
            resource_rhash_hex,
            via_relay,
        } => NodeEvent::LxmfReceived {
            source_hash_hex: hex::encode(source_hash),
            timestamp_unix: timestamp,
            title: String::from_utf8_lossy(&title).into_owned(),
            content: String::from_utf8_lossy(&content).into_owned(),
            verified,
            reply_quote,
            image: image.map(|(name, bytes)| Attachment { name, bytes }),
            files: files
                .into_iter()
                .map(|(name, bytes)| Attachment { name, bytes })
                .collect(),
            resource_rhash_hex,
            via_relay,
        },
        CoreEvent::PeerConnected { addr } => NodeEvent::PeerConnected {
            addr: fmt_transport_addr(&addr),
        },
        CoreEvent::PeerDisconnected { addr } => NodeEvent::PeerDisconnected {
            addr: fmt_transport_addr(&addr),
        },
        CoreEvent::LinkEstablished { link_id, role } => NodeEvent::LinkEstablished {
            link_id_hex: hex::encode(link_id),
            role: role.into(),
        },
        CoreEvent::LinkIdentified { link_id, pubkey64 } => NodeEvent::LinkIdentified {
            link_id_hex: hex::encode(link_id),
            pubkey64_hex: hex::encode(pubkey64),
        },
        CoreEvent::SendReceipt { send_id, status } => NodeEvent::SendReceipt {
            send_id,
            status: status.into(),
        },
        CoreEvent::SecureSessionEstablished { dest_hash, role } => {
            NodeEvent::SecureSessionEstablished {
                dest_hex: hex::encode(dest_hash),
                role: role.into(),
            }
        }
        CoreEvent::SecureSessionFailed { dest_hash, reason } => NodeEvent::SecureSessionFailed {
            dest_hex: hex::encode(dest_hash),
            reason,
        },
        CoreEvent::ResourceSendProgress { send_id, progress } => {
            NodeEvent::ResourceSendProgress { send_id, progress }
        }
        CoreEvent::ResourceReceiveProgress {
            rhash_hex,
            progress,
        } => NodeEvent::ResourceReceiveProgress {
            rhash_hex,
            progress,
        },
        CoreEvent::ReadReceiptApplied {
            peer_hash,
            read_to_f64,
            count,
        } => NodeEvent::ReadReceiptApplied {
            peer_hash_hex: hex::encode(peer_hash),
            read_to_f64,
            count,
        },
        CoreEvent::ReactionApplied {
            peer_hash,
            target_ts_f64,
            emoji,
            side,
            count,
        } => NodeEvent::ReactionApplied {
            peer_hash_hex: hex::encode(peer_hash),
            target_ts_f64,
            emoji,
            side: side.into(),
            count,
        },
        CoreEvent::OutboxLxmfTimestampSet { send_id, ts_f64 } => {
            NodeEvent::OutboxLxmfTimestampSet { send_id, ts_f64 }
        }
        CoreEvent::ChannelPostReceived {
            roster_id_hex,
            source_hash,
            timestamp,
            content,
            relayed_from_hex,
        } => NodeEvent::ChannelPostReceived {
            roster_id_hex,
            source_hash_hex: hex::encode(source_hash),
            timestamp_unix: timestamp,
            content: String::from_utf8_lossy(&content).into_owned(),
            relayed_from_hex,
        },
        CoreEvent::EditApplied {
            peer_hash,
            target_ts_f64,
            new_content,
            edit_at_ms,
            count,
        } => NodeEvent::EditApplied {
            peer_hash_hex: hex::encode(peer_hash),
            target_ts_f64,
            new_content: String::from_utf8_lossy(&new_content).into_owned(),
            edit_at_ms,
            count,
        },
        CoreEvent::DeleteApplied {
            peer_hash,
            target_ts_f64,
            deleted_at_ms,
            count,
        } => NodeEvent::DeleteApplied {
            peer_hash_hex: hex::encode(peer_hash),
            target_ts_f64,
            deleted_at_ms,
            count,
        },
        CoreEvent::TypingReceived { peer_hash } => NodeEvent::TypingReceived {
            peer_hash_hex: hex::encode(peer_hash),
        },
        CoreEvent::ScreenPolicyReceived {
            peer_hash,
            no_screenshot,
            no_forward,
        } => NodeEvent::ScreenPolicyReceived {
            peer_hash_hex: hex::encode(peer_hash),
            no_screenshot,
            no_forward,
        },
        CoreEvent::AvatarReceived { peer_hash, avatar } => NodeEvent::AvatarReceived {
            peer_hash_hex: hex::encode(peer_hash),
            avatar,
        },
        CoreEvent::ScreenshotTaken { peer_hash } => NodeEvent::ScreenshotTaken {
            peer_hash_hex: hex::encode(peer_hash),
        },
        CoreEvent::BackgroundMessageSpooled { source_hash } => {
            NodeEvent::BackgroundMessageSpooled {
                source_hash_hex: hex::encode(source_hash),
            }
        }
        other => unreachable!("convert_core_event routes {other:?} elsewhere"),
    };
    Some(ev)
}

/// [`convert_core_event`] for roster members and invites, group creation, invites, members and copies.
fn convert_membership_event(core: CoreEvent) -> Option<NodeEvent> {
    let ev = match core {
        CoreEvent::RosterMemberLeft {
            roster_id_hex,
            member_source_hash,
        } => NodeEvent::RosterMemberLeft {
            roster_id_hex,
            member_source_hash_hex: hex::encode(member_source_hash),
        },
        CoreEvent::RosterMemberJoined {
            roster_id_hex,
            member_source_hash,
        } => NodeEvent::RosterMemberJoined {
            roster_id_hex,
            member_source_hash_hex: hex::encode(member_source_hash),
        },
        CoreEvent::RosterMemberRemoved {
            roster_id_hex,
            member_identity_hex,
        } => NodeEvent::RosterMemberRemoved {
            roster_id_hex,
            member_identity_hex,
        },
        CoreEvent::RosterRemovedSelf { roster_id_hex } => {
            NodeEvent::RosterRemovedSelf { roster_id_hex }
        }
        CoreEvent::RosterInviteReceived {
            roster_id_hex,
            name,
            policy,
            invite_bytes,
        } => NodeEvent::RosterInviteReceived {
            roster_id_hex,
            name,
            policy: policy_to_ffi(policy),
            invite_bytes,
        },
        CoreEvent::GroupCreated {
            group_id,
            members,
            previous_membership,
        } => NodeEvent::GroupCreated {
            group_id_hex: hex::encode(&group_id),
            members_hex: members.iter().map(hex::encode).collect(),
            previous_membership,
        },
        CoreEvent::GroupInviteOffered {
            sender,
            group_id,
            owner_dest,
            owner_unverified,
            superseded,
        } => NodeEvent::GroupInviteOffered {
            sender_hex: hex::encode(sender),
            group_id_hex: hex::encode(&group_id),
            owner_dest_hex: hex::encode(owner_dest),
            owner_unverified,
            superseded,
        },
        CoreEvent::GroupInvitesRefused { count } => NodeEvent::GroupInvitesRefused { count },
        CoreEvent::GroupMemberInviteFailed {
            group_id,
            member_source_hash,
            reason,
        } => NodeEvent::GroupMemberInviteFailed {
            group_id_hex: hex::encode(&group_id),
            member_source_hash_hex: hex::encode(member_source_hash),
            reason,
        },
        CoreEvent::GroupMessageReceived {
            group_id,
            sender,
            plaintext,
            ts_ms,
        } => NodeEvent::GroupMessageReceived {
            group_id_hex: hex::encode(&group_id),
            sender_hex: hex::encode(sender),
            plaintext,
            ts_ms,
        },
        CoreEvent::GroupMemberAdded {
            group_id,
            member_dest_hash,
            new_epoch,
        } => NodeEvent::GroupMemberAdded {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            new_epoch,
        },
        CoreEvent::GroupMemberJoinConfirmed {
            group_id,
            member_dest_hash,
            epoch,
        } => NodeEvent::GroupMemberJoinConfirmed {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            epoch,
        },
        CoreEvent::GroupCommitApplied {
            group_id,
            new_epoch,
        } => NodeEvent::GroupCommitApplied {
            group_id_hex: hex::encode(&group_id),
            new_epoch,
        },
        CoreEvent::GroupMemberRemoved {
            group_id,
            member_dest_hash,
            new_epoch,
        } => NodeEvent::GroupMemberRemoved {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            new_epoch,
        },
        CoreEvent::GroupMemberRemoveFailed {
            group_id,
            member_dest_hash,
            reason,
        } => NodeEvent::GroupMemberRemoveFailed {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            reason,
        },
        CoreEvent::GroupLeft { group_id } => NodeEvent::GroupLeft {
            group_id_hex: hex::encode(&group_id),
        },
        CoreEvent::GroupMemberLeft {
            group_id,
            member_identity_hash,
        } => NodeEvent::GroupMemberLeft {
            group_id_hex: hex::encode(&group_id),
            member_identity_hash_hex: hex::encode(member_identity_hash),
        },
        CoreEvent::GroupKicked { group_id } => NodeEvent::GroupKicked {
            group_id_hex: hex::encode(&group_id),
        },
        CoreEvent::GroupLivenessConfirmed { group_id } => NodeEvent::GroupLivenessConfirmed {
            group_id_hex: hex::encode(&group_id),
        },
        CoreEvent::GroupCopyStatus {
            group_id,
            msg_ts_ms,
            member_dest_hash,
            status,
        } => NodeEvent::GroupCopyStatus {
            group_id_hex: hex::encode(&group_id),
            msg_ts_ms,
            member_dest_hash_hex: hex::encode(member_dest_hash),
            status: status.into(),
        },
        other => unreachable!("convert_core_event routes {other:?} elsewhere"),
    };
    Some(ev)
}

/// [`convert_core_event`] for group roles and blocks, invite tokens and accepted QR invites.
fn convert_group_admin_event(core: CoreEvent) -> Option<NodeEvent> {
    let ev = match core {
        CoreEvent::GroupRoleChanged {
            group_id,
            target_dest_hash,
            new_role,
        } => NodeEvent::GroupRoleChanged {
            group_id_hex: hex::encode(&group_id),
            target_dest_hash_hex: hex::encode(target_dest_hash),
            new_role,
        },
        CoreEvent::GroupRolesSnapshot {
            group_id,
            members,
            open,
            my_invite_role,
            only_inviter_vouches,
        } => NodeEvent::GroupRolesSnapshot {
            group_id_hex: hex::encode(&group_id),
            members: members
                .into_iter()
                .map(|(dest, role)| GroupMemberRole {
                    dest_hash_hex: hex::encode(dest),
                    role,
                })
                .collect(),
            open,
            my_invite_role,
            only_inviter_vouches,
        },
        CoreEvent::GroupMemberBlocked {
            group_id,
            member_dest_hash,
            inserted,
        } => NodeEvent::GroupMemberBlocked {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            inserted,
        },
        CoreEvent::GroupMemberUnblocked {
            group_id,
            member_dest_hash,
            removed,
        } => NodeEvent::GroupMemberUnblocked {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
            removed,
        },
        CoreEvent::GroupMemberBlockedReject {
            group_id,
            member_dest_hash,
        } => NodeEvent::GroupMemberBlockedReject {
            group_id_hex: hex::encode(&group_id),
            member_dest_hash_hex: hex::encode(member_dest_hash),
        },
        CoreEvent::InviteTokenGenerated {
            group_id,
            inviter_key,
            token,
        } => NodeEvent::InviteTokenGenerated {
            group_id_hex: hex::encode(&group_id),
            inviter_key_hex: hex::encode(inviter_key),
            token_hex: hex::encode(token),
        },
        CoreEvent::QrInviteAccepted {
            group_id,
            scanner_dest_hash,
        } => NodeEvent::QrInviteAccepted {
            group_id_hex: hex::encode(&group_id),
            scanner_dest_hash_hex: hex::encode(scanner_dest_hash),
        },
        other => unreachable!("convert_core_event routes {other:?} elsewhere"),
    };
    Some(ev)
}
