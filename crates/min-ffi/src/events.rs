// SPDX-License-Identifier: Apache-2.0
//! Events: the records and enums the app receives and `NodeEvent`; the conversion
//! from the core event is in `event_convert.rs`.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J); only visibility changed.

use super::*;

/// Side of the Link session. Right now the node emits only Responder
/// (initiator-side keepalive is not wired).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LinkRole {
    /// This node started the session.
    Initiator,
    /// The peer started the session; this node answered.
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

/// TASK-406: the kind of link an announce arrived over — Nearby lists only
/// peers heard straight over [`PeerLink::Wifi`] or [`PeerLink::Ble`] and
/// labels them with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PeerLink {
    /// A TCP connection: a node, however near, is not a person nearby.
    Tcp,
    /// AutoInterface over the local network (link-local IPv6 multicast).
    Wifi,
    /// Bluetooth LE.
    Ble,
}

/// TASK-812: how an incoming message reached this phone, for "Message
/// info": the interface its delivering packet came over and the Reticulum
/// header hops it carried (`0` = straight from the sender). Local only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct MessageArrival {
    /// The interface kind.
    pub link: PeerLink,
    /// Header hops as received.
    pub hops: u8,
    /// A mail (storage) node handed it over: [`Self::hops`] count to that
    /// node, not to the sender.
    #[uniffi(default = false)]
    pub mail_node: bool,
}

impl From<min_store::inbox::Arrival> for MessageArrival {
    fn from(a: min_store::inbox::Arrival) -> Self {
        use min_store::inbox::ArrivalLink;
        let link = match a.link {
            ArrivalLink::Tcp => PeerLink::Tcp,
            ArrivalLink::Wifi => PeerLink::Wifi,
            ArrivalLink::Ble => PeerLink::Ble,
        };
        Self {
            link,
            hops: a.hops,
            mail_node: a.mail_node,
        }
    }
}

impl From<&TransportAddr> for PeerLink {
    fn from(addr: &TransportAddr) -> Self {
        match addr {
            TransportAddr::Tcp(_) => Self::Tcp,
            TransportAddr::Udp { .. } => Self::Wifi,
            TransportAddr::Ble(_) => Self::Ble,
        }
    }
}

/// FFI mirror of `min_packet::ProofKind`. `Packet` — Layer-3 receipt (the node received
/// and decrypted), `Lxmf` — application level (the LXMF parser + verify passed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiProofKind {
    /// Transport-level proof: the peer's node received and decrypted the packet.
    Packet,
    /// Application-level proof: the peer parsed and verified the LXMF message.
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

/// TASK-728: FFI mirror of `min_node::SendFailReason`, why a send ended
/// `Failed`. The node owns the list; the app turns a reason into words and
/// never reads text for it. The variants' meaning is documented on the core
/// enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SendFailReason {
    /// No path to the recipient was found.
    NoPath,
    /// The queue's term ran out before delivery.
    Expired,
    /// No secure session to the recipient.
    NoSecureSession,
    /// The message is too large to send.
    TooLarge,
    /// An inline attachment over the cap: send it as a file.
    AttachmentTooLarge,
    /// A file over this device's send limit.
    FileOverLimit,
    /// The queue carries one file per message.
    OneFilePerMessage,
    /// The file is not imported (any more).
    FileMissing,
    /// The file record does not open.
    FileUnreadable,
    /// The file's name or type cannot be sent.
    FileNameRefused,
    /// A restart cut the send.
    InterruptedByRestart,
    /// A queued message in a format no receiver opens any more.
    OldFormat,
    /// Too many messages wait for the peer's keys.
    TooManyWaiting,
    /// The connection carrying the send went away.
    ConnectionLost,
    /// The peer did not answer the transfer.
    PeerSilent,
    /// The peer gave up on the transfer.
    PeerGaveUp,
    /// The transfer did not start.
    TransferNotStarted,
    /// The propagation node could not be reached.
    NodeUnreachable,
    /// The propagation node refused the envelope as malformed.
    NodeMalformed,
    /// The propagation node refused the envelope: stamp not paid.
    NodeNoStamp,
    /// The propagation node's queue is full.
    NodeFull,
    /// The propagation node does not admit this sender.
    NodeNotAdmitted,
    /// The propagation node throttled the upload.
    NodeThrottled,
    /// A step on this device failed (store, encryption, signature).
    DeviceError,
    /// Not a channel post (classic path).
    NotAChannelPost,
    /// The group is not held on this device.
    GroupUnknown,
    /// The group has no known members yet.
    NoGroupMembers,
    /// The roster is not held on this device.
    RosterUnknown,
    /// Only the roster owner invites members.
    NotRosterOwner,
}

impl From<CoreSendFailReason> for SendFailReason {
    fn from(r: CoreSendFailReason) -> Self {
        use CoreSendFailReason as C;
        match r {
            C::NoPath => Self::NoPath,
            C::Expired => Self::Expired,
            C::NoSecureSession => Self::NoSecureSession,
            C::TooLarge => Self::TooLarge,
            C::AttachmentTooLarge => Self::AttachmentTooLarge,
            C::FileOverLimit => Self::FileOverLimit,
            C::OneFilePerMessage => Self::OneFilePerMessage,
            C::FileMissing => Self::FileMissing,
            C::FileUnreadable => Self::FileUnreadable,
            C::FileNameRefused => Self::FileNameRefused,
            C::InterruptedByRestart => Self::InterruptedByRestart,
            C::OldFormat => Self::OldFormat,
            C::TooManyWaiting => Self::TooManyWaiting,
            C::ConnectionLost => Self::ConnectionLost,
            C::PeerSilent => Self::PeerSilent,
            C::PeerGaveUp => Self::PeerGaveUp,
            C::TransferNotStarted => Self::TransferNotStarted,
            C::NodeUnreachable => Self::NodeUnreachable,
            C::NodeMalformed => Self::NodeMalformed,
            C::NodeNoStamp => Self::NodeNoStamp,
            C::NodeFull => Self::NodeFull,
            C::NodeNotAdmitted => Self::NodeNotAdmitted,
            C::NodeThrottled => Self::NodeThrottled,
            C::DeviceError => Self::DeviceError,
            C::NotAChannelPost => Self::NotAChannelPost,
            C::GroupUnknown => Self::GroupUnknown,
            C::NoGroupMembers => Self::NoGroupMembers,
            C::RosterUnknown => Self::RosterUnknown,
            C::NotRosterOwner => Self::NotRosterOwner,
        }
    }
}

/// FFI mirror of `min_node::SendStatus`. `Delivered` arrives twice —
/// separately for the Packet and Lxmf PROOF. The caller may ignore the Packet variant
/// if it is interested only in the final application ack.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum SendStatus {
    /// Stored in the outbox and queued for sending.
    Queued,
    /// Looking for a path to the addressee.
    Resolving,
    /// Handed to the transport; waiting for a delivery proof.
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
    /// A delivery proof arrived. Comes twice: first `Packet`, then `Lxmf`.
    Delivered {
        /// Which proof arrived.
        kind: FfiProofKind,
    },
    /// Terminal: the message will not be delivered (no path, retries exhausted, and the like).
    Failed {
        /// Why, named (TASK-728); the app gives the words.
        reason: SendFailReason,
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
            CoreSendStatus::Failed { reason } => SendStatus::Failed {
                reason: reason.into(),
            },
        }
    }
}

/// TASK-333: FFI mirror of `min_node::events::FileTransferStatus`, where a
/// referenced file's download stands.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FileTransferStatus {
    /// `received` of `size` plaintext bytes are here: verified on disk
    /// after each segment, and (TASK-420) the segment in flight counted while
    /// it crosses, told at most once a second.
    Progress {
        /// Plaintext bytes held and arriving.
        received: u64,
        /// Plaintext size of the file.
        size: u64,
        /// Seconds to the end at the measured rate; `None` before a rate.
        eta_secs: Option<u64>,
    },
    /// Over the auto-download threshold: waits for a tap (`file_download`).
    AskToDownload,
    /// Slow at the measured rate: waits for "continue"
    /// (`file_download(accept_slow = true)`).
    AskSlow {
        /// Seconds to the end at the measured rate.
        eta_secs: u64,
    },
    /// TASK-420: a try starts — the tap's, the automatic download's, a
    /// retry — and nothing of it has crossed yet: "connecting".
    Connecting {
        /// Plaintext bytes already on disk, verified.
        received: u64,
        /// Plaintext size of the file.
        size: u64,
    },
    /// TASK-420: the download may run but waits for another one to end (at
    /// most two run at once); it starts by itself.
    Queued {
        /// Plaintext bytes already on disk, verified.
        received: u64,
        /// Plaintext size of the file.
        size: u64,
    },
    /// TASK-420: this try did not reach the source, or its Link broke; the
    /// pull tries again by itself. Still downloading: no tap is needed.
    Waiting {
        /// Seconds until the next try.
        retry_in_secs: u64,
    },
    /// The download will not go on.
    Refused {
        /// Why.
        reason: FileRefusal,
    },
    /// The file is whole and reads (`file_read`).
    Done,
}

/// TASK-336: FFI mirror of `min_node::events::FileUploadStatus`, where the
/// upload of a sent file to the propagation node stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FileUploadStatus {
    /// Uploading: the node holds `sent` of `size` plaintext bytes.
    Uploading {
        /// Plaintext bytes the node holds.
        sent: u64,
        /// Plaintext size of the file.
        size: u64,
    },
    /// The node holds the whole file for its recipient.
    OnNode,
    /// The node would not take it; the recipient pulls it when both are
    /// online.
    Refused,
    /// Stopped: by the user, or because the recipient pulls directly.
    Cancelled,
}

impl From<min_node::events::FileUploadStatus> for FileUploadStatus {
    fn from(s: min_node::events::FileUploadStatus) -> Self {
        use min_node::events::FileUploadStatus as S;
        match s {
            S::Uploading { sent, size } => Self::Uploading { sent, size },
            S::OnNode => Self::OnNode,
            S::Refused => Self::Refused,
            S::Cancelled => Self::Cancelled,
        }
    }
}

/// TASK-333: why a download will not go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FileRefusal {
    /// Over this device's download limit.
    OverLimit,
    /// The sender does not serve it to this device.
    NotServed,
    /// What the sender served did not open under the message's key.
    Corrupt,
}

impl From<min_node::events::FileTransferStatus> for FileTransferStatus {
    fn from(s: min_node::events::FileTransferStatus) -> Self {
        use min_node::events::FileTransferStatus as S;
        match s {
            S::Progress {
                received,
                size,
                eta_secs,
            } => Self::Progress {
                received,
                size,
                eta_secs,
            },
            S::Connecting { received, size } => Self::Connecting { received, size },
            S::Queued { received, size } => Self::Queued { received, size },
            S::AskToDownload => Self::AskToDownload,
            S::AskSlow { eta_secs } => Self::AskSlow { eta_secs },
            S::Waiting { retry_in_secs } => Self::Waiting { retry_in_secs },
            S::Refused { reason } => Self::Refused {
                reason: reason.into(),
            },
            S::Done => Self::Done,
        }
    }
}

impl From<min_node::events::FileRefusal> for FileRefusal {
    fn from(r: min_node::events::FileRefusal) -> Self {
        use min_node::events::FileRefusal as R;
        match r {
            R::OverLimit => Self::OverLimit,
            R::NotServed => Self::NotServed,
            R::Corrupt => Self::Corrupt,
        }
    }
}

/// MSGR-ATTACH/FILE R4b: one attachment for FFI/Kotlin. For an image,
/// `name` = type ("png"/"jpg"/"webp"); for a file, `name` = file name.
/// `bytes` — raw content (Kotlin `ByteArray`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct Attachment {
    /// Image format ("png"/"jpg"/"webp") for an image; the file name for a file.
    pub name: String,
    /// Raw attachment content.
    pub bytes: Vec<u8>,
}

/// TASK-433: the 1:1 message a reply answers, as this device keys it: its
/// LXMF timestamp (the `lxmf_timestamp_f64` of its history row) and whose
/// it is. The quote of such a reply is this device's copy of the target.
#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct ReplyRef {
    /// The target's LXMF timestamp, Unix seconds.
    pub lxmf_timestamp_f64: f64,
    /// The target is a message this device sent.
    pub mine: bool,
}

impl From<min_store::reply::ReplyTo> for ReplyRef {
    fn from(r: min_store::reply::ReplyTo) -> Self {
        Self {
            lxmf_timestamp_f64: r.lxmf_ts,
            mine: r.mine,
        }
    }
}

impl From<ReplyRef> for min_store::reply::ReplyTo {
    fn from(r: ReplyRef) -> Self {
        Self {
            lxmf_ts: r.lxmf_timestamp_f64,
            mine: r.mine,
        }
    }
}

impl ReplyRef {
    /// The wire form of the target of a reply this device sends; a
    /// non-finite stamp names no message.
    pub(crate) fn outgoing(reply_to: Option<Self>) -> Option<min_node::reply_ref::ReplyTarget> {
        reply_to
            .filter(|r| r.lxmf_timestamp_f64.is_finite())
            .map(|r| min_node::reply_ref::to_outgoing(r.into()))
    }
}

/// Step 6 S3: outbound BLE chunk FROM the core TO the Kotlin radio. Kotlin
/// long-polls `recv_ble_outbound` and writes `chunk` to the peer `to`
/// (identity hash of width `ADDRESS_LEN` = 24 bytes, D2) over GATT.
#[derive(Debug, Clone, uniffi::Record)]
pub struct BleOutboundChunk {
    /// Identity hash of the receiving peer, `ADDRESS_LEN` (24) bytes.
    pub to: Vec<u8>,
    /// Bytes to write to that peer over GATT, unchanged.
    pub chunk: Vec<u8>,
}

// ──────────────── ROSTER R-S3: FFI-shapes (MSGR-CHANNEL/GROUP) ────────────────

/// Mirror of `min_store::roster::RosterPolicy` for UniFFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRosterPolicy {
    /// Any member may post, and the post reaches every member.
    Group,
}

/// Mirror of `min_store::roster::RosterRole` for UniFFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiRosterRole {
    /// Created the roster.
    Owner,
    /// May manage members like the owner; the app enforces this, the node does not.
    Admin,
    /// An ordinary member.
    Member,
}

/// Return value of `roster_create` — the id and the invite blob, so the caller has right away
/// something to hand to QR share, without a separate `roster_share` call).
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterCreatedInfo {
    /// Id of the new roster, hex (16 bytes).
    pub roster_id_hex: String,
    /// Owner-signed invite: share it as a QR code or link; the receiver passes it to `roster_accept`.
    pub invite_bytes: Vec<u8>,
}

/// Roster record for FFI/UI.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RosterInfo {
    /// Roster id, hex (16 bytes).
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
    /// Roster name set by the owner.
    pub name: String,
    /// What the roster allows.
    pub policy: FfiRosterPolicy,
    /// This identity's role in the roster.
    pub my_role: FfiRosterRole,
    /// When the owner created the roster, Unix milliseconds.
    pub created_at_ms: i64,
    /// When this device created or joined the roster, Unix milliseconds; `roster_list` is ordered by it, newest first.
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
    /// The member's role.
    pub role: FfiRosterRole,
    /// When this device recorded the member, Unix milliseconds.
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
    /// One `send_id` per enqueued send; matches `SendReceipt.send_id`.
    pub send_ids: Vec<String>,
    /// LXMF addresses (hex) of the members the post did not reach; empty = sent to all.
    pub skipped_members: Vec<String>,
}

/// GROUP-ROLES S7: one `(member, role)` pair in [`NodeEvent::GroupRolesSnapshot`].
/// `dest_hash_hex` — the member's LXMF dest-hash (hex, lowercase); `role` —
/// the stable wire byte `Role::to_u8` (0=Owner/1=Admin/2=Member).
#[derive(Debug, Clone, uniffi::Record)]
pub struct GroupMemberRole {
    /// The member's LXMF address, lowercase hex.
    pub dest_hash_hex: String,
    /// Role wire byte: 0 = Owner, 1 = Admin, 2 = Member.
    pub role: u8,
}

/// R-S4: one persisted channel post (history hydrate for UI-4).
#[derive(Debug, Clone, uniffi::Record)]
pub struct ChannelPostInfo {
    /// The roster the post belongs to, hex.
    pub roster_id_hex: String,
    /// LXMF address of the post's sender, hex.
    pub source_hash_hex: String,
    /// Post text (UTF-8, lossy).
    pub content: String,
    /// The sender's LXMF timestamp, Unix seconds.
    pub lxmf_timestamp_f64: f64,
    /// When the post was stored on this device, Unix milliseconds.
    pub received_at_ms: i64,
    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: `true` ⇒ the post was written while
    /// transports were off and has not yet been broadcast. See [`GroupHistoryItem::pending`].
    pub pending: bool,
}

/// `CHANNEL-S4`: a channel this node found — heard, read from a
/// propagation node's catalog, or introduced by a link.
#[derive(Debug, Clone, uniffi::Record)]
pub struct DiscoveredChannelInfo {
    /// The channel's address, hex.
    pub channel_hex: String,
    /// `true` for a private channel. Authoritative only with `has_card`: an
    /// introduced channel is recorded before its card arrives.
    pub is_private: bool,
    /// Hash of the channel's card as last announced or recorded, hex.
    pub card_hash_hex: String,
    /// Empty until an announce or the card names the channel.
    pub name: String,
    /// A person handed the channel over (a link or QR).
    pub introduced: bool,
    /// When the channel was last heard (announce or card) or first introduced, Unix milliseconds; the list is ordered by it, newest first.
    pub heard_at_ms: i64,
    /// The card of `card_hash_hex` is fetched and verified.
    pub has_card: bool,
    /// `lxmf.delivery` address of the owner the card binds, to match against
    /// contacts; `None` for a channel on its own key.
    pub owner_lxmf_hex: Option<String>,
}

/// The command a [`NodeEvent::CommandRefused`] names (TASK-274), with what
/// the app needs to undo its wait. Mirror of `min_node::RefusedCommand`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum RefusedCommand {
    /// `create_group`; the name the app queued for the group.
    CreateGroup {
        /// The name passed with the command.
        name: String,
    },
    /// `leave_group`.
    LeaveGroup {
        /// MLS group id, hex.
        group_id_hex: String,
    },
    /// `generate_invite_token`.
    GenerateInviteToken {
        /// MLS group id, hex.
        group_id_hex: String,
    },
    /// `change_group_role`.
    ChangeGroupRole {
        /// MLS group id, hex.
        group_id_hex: String,
        /// LXMF address of the member, hex.
        member_dest_hash_hex: String,
    },
    /// `block_group_member` or `unblock_group_member`.
    SetGroupMemberBlock {
        /// MLS group id, hex.
        group_id_hex: String,
        /// LXMF address of the member, hex.
        member_dest_hash_hex: String,
        /// `true` for a block, `false` for an unblock.
        blocked: bool,
    },
    /// `answer_group_invite`.
    AnswerGroupInvite {
        /// LXMF address of the inviter, hex.
        sender_hex: String,
    },
    /// `forget_contact`: the stored rows stayed and come back after a restart.
    ForgetContact {
        /// LXMF address of the contact, hex.
        peer_hash_hex: String,
    },
}

impl From<min_node::RefusedCommand> for RefusedCommand {
    fn from(c: min_node::RefusedCommand) -> Self {
        use min_node::RefusedCommand as C;
        match c {
            C::CreateGroup { name } => Self::CreateGroup { name },
            C::LeaveGroup { group_id } => Self::LeaveGroup {
                group_id_hex: hex::encode(group_id),
            },
            C::GenerateInviteToken { group_id } => Self::GenerateInviteToken {
                group_id_hex: hex::encode(group_id),
            },
            C::ChangeGroupRole {
                group_id,
                member_dest_hash,
            } => Self::ChangeGroupRole {
                group_id_hex: hex::encode(group_id),
                member_dest_hash_hex: hex::encode(member_dest_hash),
            },
            C::SetGroupMemberBlock {
                group_id,
                member_dest_hash,
                blocked,
            } => Self::SetGroupMemberBlock {
                group_id_hex: hex::encode(group_id),
                member_dest_hash_hex: hex::encode(member_dest_hash),
                blocked,
            },
            C::AnswerGroupInvite { sender } => Self::AnswerGroupInvite {
                sender_hex: hex::encode(sender),
            },
            C::ForgetContact { peer_hash } => Self::ForgetContact {
                peer_hash_hex: hex::encode(peer_hash),
            },
        }
    }
}

/// FFI-level event. An analogue of `min_node::NodeEvent` with UTF-8 lossy
/// decoded strings instead of `Vec<u8>` (Kotlin works with `String` more pleasantly).
// TASK-511: UniFFI packs every `///` line of this enum, its variants and
// their fields into one const metadata buffer of 32 KiB
// (`uniffi_core::metadata::BUF_SIZE`); past it `min-ffi` does not compile
// (`MetadataBuffer::concat_long_str`). Keep each `///` to a summary and put
// the detail of a variant in `//` lines under it, which rustdoc and UniFFI
// both skip.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum NodeEvent {
    /// A peer announced itself; refresh its contact entry.
    AnnounceReceived {
        /// The peer's LXMF address, hex; identifies the contact.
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
        /// TASK-406: relays this copy passed through; `0` = heard from the
        /// announcer itself. Nearby lists only `0`.
        hops: u8,
        /// TASK-406: the neighbour the copy came from, in the `PeerConnected`
        /// format; its `PeerDisconnected` takes the peer off Nearby.
        heard_from: String,
        /// TASK-406: the kind of link `heard_from` names.
        link: PeerLink,
    },
    /// A direct message for this identity arrived.
    LxmfReceived {
        /// The sender's LXMF address, hex.
        source_hash_hex: String,
        /// The sender's LXMF timestamp, Unix seconds. Identifies the message as `target_ts_f64` in reactions, edits and deletes.
        timestamp_unix: f64,
        /// LXMF title (UTF-8, lossy); empty if none.
        title: String,
        /// Message body (UTF-8, lossy).
        content: String,
        /// `true` = the sender's Ed25519 signature was verified against its known identity.
        verified: bool,
        /// MSGR-REPLY R2: quote snippet (`None` = an ordinary message).
        /// With `reply_to` set it is this device's copy of the target, and
        /// `None` means the target is gone (TASK-433).
        reply_quote: Option<String>,
        /// TASK-433: the message this one replies to; `None` for an
        /// ordinary message or a reply in the old format.
        reply_to: Option<ReplyRef>,
        /// MSGR-ATTACH R4b: image (`name`=type). `None` means none.
        image: Option<Attachment>,
        /// MSGR-FILE R4b: file attachments (`name`=file name).
        files: Vec<Attachment>,
        /// TASK-332: the file this message refers to, hex; its name, type
        /// and size come from `file_info`. `None` means none.
        file_id_hex: Option<String>,
        /// TASK-468: the name of the file `file_id_hex` refers to, for the
        /// chat list and a reply's quote; `None` when there is no reference.
        file_name: Option<String>,
        /// TASK-332: the one entry of `files` is a voice note, as the
        /// sender marked it — never guessed from the file name.
        voice: bool,
        /// MSGR-ATTACH-progress receiver-bar: `Some(rhash_hex)` ⇒ the message
        /// arrived via Resource-over-Link (a large attachment). Android
        /// saves it into `ChatMsg.rhashHex` and matches it against
        /// `ResourceReceiveProgress.rhash_hex` to draw the progress bar.
        resource_rhash_hex: Option<String>,
        /// UX-D-3: the packet travelled through relays (transport hops > 0).
        /// Android draws a "↔↔" icon on the bubble.
        via_relay: bool,
        /// TASK-511: when the inbox row was stored, Unix ms.
        received_at_ms: i64,
        /// TASK-700: attachments lost on receipt; live only.
        // Too large or malformed; the history does not keep it. Kept out of
        // the doc line: docs go into the UniFFI metadata of `NodeEvent`,
        // which is near its size limit (`uniffi_core` `BUF_SIZE`).
        attachments_dropped: u32,
        /// TASK-812: how it came; `None` if not known.
        #[uniffi(default = None)]
        arrival: Option<MessageArrival>,
        /// This copy will be erased.
        #[uniffi(default = false)]
        disappears: bool,
    },
    /// A transport-level peer connected.
    PeerConnected {
        /// The peer's transport address: `tcp://host:port`, `udp://[addr%scope]` or `ble://<hex>`.
        addr: String,
    },
    /// TASK-593: the direct neighbour at `addr` is the contact `peer_hash_hex`.
    // As their exchange of tags showed. Once per connection and contact; the
    // `PeerDisconnected` of `addr` ends it. Contacts shows the "nearby" mark
    // from it; a neighbour no such event names is a stranger, counted and
    // not listed. (TASK-657: detail in `//`, the metadata buffer is full.)
    ContactNearby {
        /// The contact's address, hex.
        peer_hash_hex: String,
        /// The neighbour's transport address, in the `PeerConnected` format.
        addr: String,
        /// The kind of link `addr` names.
        link: PeerLink,
    },
    // TASK-657: the metadata buffer above has no room left for `///`, so
    // these three are told in `//` (see the note on this enum).
    // This device's visible window is open: its `code`, its end in wall ms.
    #[allow(missing_docs)]
    VisibleWindow { code: String, until_unix_ms: u64 },
    // The visible window ended; its temporary identity is gone.
    #[allow(missing_docs)]
    VisibleWindowEnded,
    // The direct neighbour at `addr` is visible under `code` for
    // `minutes_left`; its `PeerDisconnected` ends it.
    #[allow(missing_docs)]
    VisibleNearby {
        addr: String,
        code: String,
        minutes_left: u8,
    },
    // TASK-835: this node's pair bug-report request to the peer found no
    // path and waits for one, as a message does.
    #[allow(missing_docs)]
    DiagPairWaiting { peer_hash_hex: String },
    // TASK-835: a request that waited went to the peer once a path was there.
    #[allow(missing_docs)]
    DiagPairSent { peer_hash_hex: String },
    /// A transport-level peer disconnected.
    PeerDisconnected {
        /// The peer's transport address, in the `PeerConnected` format.
        addr: String,
    },
    /// Link session established. Right now it is always `role=Responder` (initiator-side
    /// keepalive is not wired — a known Phase 2 limit, Task #31).
    LinkEstablished {
        /// Link id, hex (16 bytes).
        link_id_hex: String,
        /// Which side of the Link this node is.
        role: LinkRole,
    },
    /// G7: the initiator identified itself via a LINK_IDENTIFY proof. UI/app may
    /// lock the TOFU binding (carry — UI consumer not wired).
    LinkIdentified {
        /// Link id, hex (16 bytes).
        link_id_hex: String,
        /// X25519_pub(32) ‖ Ed25519_pub(32) — 128 hex chars.
        pubkey64_hex: String,
    },
    /// Progress/result of an outgoing LXMF (Stage-4 Phase 3a). `send_id` ↔
    /// the row returned from `send_lxmf()`.
    SendReceipt {
        /// The id `send_lxmf` returned for the message.
        send_id: String,
        /// The message's new status.
        status: SendStatus,
    },
    /// A-S4c2: PQXDH→MLS secure session with the peer established. The UI raises the
    /// shield (A-S4d). `dest_hex` = the peer's LXMF dest in hex.
    SecureSessionEstablished {
        /// The peer's LXMF address, hex.
        dest_hex: String,
        /// `Initiator` = this node asked for the session; `Responder` = the peer did.
        role: LinkRole,
    },
    /// TASK-574: the Link the session with the peer rode died; with
    /// `SecureSessionEstablished` it says whether the peer is on a live Link.
    SecureSessionDetached {
        /// The peer's LXMF address, hex.
        dest_hex: String,
    },
    /// A-S4c2: the secure session was NOT established (timeout/identity-binding/
    /// MLS error/LP rejected). The UI removes "establishing…".
    SecureSessionFailed {
        /// The peer's LXMF address, hex.
        dest_hex: String,
        /// Short diagnostic, for logs.
        reason: String,
    },
    /// ANNOUNCE-A3b: the peer's PQ bundle was verified and bound — the peer is
    /// no longer core-only. TASK-386: an open chat shows "key still arriving"
    /// until then and re-reads the binding on this event.
    PqBundleBound {
        /// The peer's LXMF address, hex.
        dest_hex: String,
    },
    /// TASK-595: the contact card this device took the peer from was used
    /// by somebody else first; the peer said so itself. Messages to it find
    /// nobody until the peer gives a new card. Raised once per card.
    ContactCardTaken {
        /// The peer's LXMF address, hex.
        dest_hex: String,
    },
    /// TASK-581: somebody who is no contact took one of this device's cards
    /// and proved itself — a request for a conversation. Until
    /// `accept_contact_request` its files wait for a tap; the app keeps its
    /// messages out of the chat list, sends no read receipt and notifies
    /// nobody. Raised once; `contact_requests` lists the open ones.
    ContactRequest {
        /// Who asks: its LXMF address, hex.
        dest_hex: String,
    },
    /// MSGR-ATTACH-progress: send progress of a large attachment
    /// (Resource-over-Link, sender-side). `progress ∈ [0.0..1.0]`. UI
    /// shows a LinearProgressIndicator in the sender's Bubble.
    ResourceSendProgress {
        /// The message being sent.
        send_id: String,
        /// Fraction done, 0.0 to 1.0.
        progress: f32,
    },
    /// MSGR-ATTACH-progress-rx: RECEIVE progress of a large attachment
    /// (Resource-over-Link, recipient-side). `progress ∈ [0.0..1.0]`.
    /// The receiver has no send_id; the key is `rhash_hex` (32 bytes, 64 hex chars).
    /// The UI draws a placeholder on the first event and removes it on the next
    /// LxmfReceived from the same source (when the payload has assembled).
    ResourceReceiveProgress {
        /// Resource hash, hex; `LxmfReceived.resource_rhash_hex` carries the same value.
        rhash_hex: String,
        /// Fraction done, 0.0 to 1.0.
        progress: f32,
    },
    /// TASK-333: where the download of a referenced file stands; keyed by
    /// the `file_id_hex` its `LxmfReceived` named.
    FileTransfer {
        /// The file, hex.
        file_id_hex: String,
        /// Where its download stands.
        status: FileTransferStatus,
    },
    /// TASK-334: the recipient of a file this device sent holds `received`
    /// of `size` bytes, read off its request for the next segment and
    /// (TASK-669) for the windows of the segment crossing, at most once a
    /// second and at the segment's last window; keyed by the
    /// `file_id_hex` the sent message named.
    FilePeerProgress {
        /// The file, hex.
        file_id_hex: String,
        /// Who pulls it, LXMF address hex.
        peer_hash_hex: String,
        /// Plaintext bytes the recipient holds.
        received: u64,
        /// Plaintext size of the file.
        size: u64,
    },
    /// TASK-336: where the upload of a file this device sent to the
    /// propagation node stands; keyed by the `file_id_hex` the sent message
    /// named.
    FileUpload {
        /// The file, hex.
        file_id_hex: String,
        /// Where its upload stands.
        status: FileUploadStatus,
    },
    /// TASK-492: files dropped by age.
    FilesDropped {
        /// Files.
        files: u64,
        /// Bytes.
        bytes: u64,
    },
    /// TASK-338: the recipient of a file this device sent has it whole
    /// ("downloaded", signed by that recipient); keyed by the `file_id_hex`
    /// the sent message named.
    FileDownloadedByPeer {
        /// The file, hex.
        file_id_hex: String,
        /// The recipient, LXMF address hex.
        peer_hash_hex: String,
    },
    /// TASK-666: other people's bytes relayed over a metered network today.
    // The answer to each power push. The app shows it beside the daily
    // budget and hands it back with the next push, so the count outlives a
    // node restart.
    RelayMeteredToday {
        /// Local date, days since 1970-01-01.
        local_day: u32,
        /// Bytes relayed.
        bytes: u64,
    },
    /// MSGR-READ: an incoming read receipt was applied — the UI must mark the
    /// outbox messages for `peer_hash_hex` with `lxmf_timestamp <=
    /// read_to_f64` as read (✓✓ blue in the Bubble). `count` =
    /// the number of marked rows, never 0: a re-mark is not sent (TASK-541).
    ReadReceiptApplied {
        /// The peer that read the messages, LXMF address hex.
        peer_hash_hex: String,
        /// Outgoing messages with an LXMF timestamp up to this one (Unix seconds) are read.
        read_to_f64: f64,
        /// Rows marked read, never 0.
        count: u64,
    },
    /// TASK-426: an incoming "heard" receipt was applied — the UI clears the
    /// dot on our voice notes to `peer_hash_hex` whose
    /// `lxmf_timestamp_f64` is in `heard`.
    HeardReceiptApplied {
        /// The peer that started our voice notes, LXMF address hex.
        peer_hash_hex: String,
        /// The LXMF stamps of the voice notes it started, Unix seconds.
        heard: Vec<f64>,
        /// Rows newly marked heard, never 0: a receipt that marked none is not sent.
        count: u64,
    },
    /// MSGR-REACT (fresh-outbox-ts fix): right after `outbox_set_lxmf_
    /// timestamp` the UI receives the Rust-exact wire ts of the freshly sent
    /// message. The UI patches `ChatMsg.lxmfTimestampF64` by `send_id` —
    /// after that, reactions to the freshly sent message (peer→mine AND self-react)
    /// work live without an app restart.
    OutboxLxmfTimestampSet {
        /// The sent message.
        send_id: String,
        /// Its LXMF wire timestamp, Unix seconds; use it as `target_ts_f64` for reactions.
        ts_f64: f64,
    },
    /// MSGR-REACT: a reaction was applied to an outbox/inbox row — the UI draws
    // TASK-835: detail in `//`, the metadata buffer is full.
    // an emoji chip under the bubble with `lxmf_timestamp == target_ts_f64`.
    // `side` determines the slot: Mine (our reaction, local echo
    // SendReaction, or someone else's in the rare self-react case) or Theirs
    // (the peer's). `emoji=""` ⇒ unreact (the UI removes the chip). `count`=0 ⇒
    // the store did not find the target_ts (legacy/pre-v9 row); the UI usually
    // shows it optimistically. Only our own (`Mine`) can carry 0: the peer's
    // reaction to a message not here is not sent (TASK-532).
    ReactionApplied {
        /// The chat peer, LXMF address hex.
        peer_hash_hex: String,
        /// LXMF timestamp of the message the reaction is on.
        target_ts_f64: f64,
        /// The reaction emoji; empty = reaction removed.
        emoji: String,
        /// Whose reaction slot changed.
        side: ReactionSide,
        /// Rows updated; 0 = target message not found.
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
        /// The roster the post belongs to, hex.
        roster_id_hex: String,
        /// LXMF address of the roster owner who sent the post, hex.
        source_hash_hex: String,
        /// The sender's LXMF timestamp, Unix seconds.
        timestamp_unix: f64,
        /// Post text (UTF-8, lossy); may be empty.
        content: String,
        /// MSGR-GROUP G-S1: hex Ed25519 pubkey of the original author if the
        /// post arrived via owner-relay (group policy). The UI draws "Bob:".
        /// `None` for direct owner posts / channels.
        relayed_from_hex: Option<String>,
        /// TASK-511: when the post was stored, Unix ms.
        received_at_ms: i64,
    },
    /// MSGR-EDITDEL B3: the peer edits its message to us. The UI updates the
    /// Bubble with `lxmf_timestamp_f64 == target_ts_f64` from `peer_hash_hex`:
    /// replace the text with `new_content` and show the "(edited)" label.
    /// `count` is never 0: an edit that changed no row is not sent (TASK-541).
    EditApplied {
        /// The peer that edited its message, LXMF address hex.
        peer_hash_hex: String,
        /// LXMF timestamp of the edited message.
        target_ts_f64: f64,
        /// The new message text (UTF-8, lossy).
        new_content: String,
        /// When this device applied the edit, Unix milliseconds.
        edit_at_ms: i64,
        /// Rows updated, never 0.
        count: u64,
    },
    /// TASK-417: the peer asked to delete a message of its chat with us, and
    /// it is erased from this device (no trace stays in the store). The UI
    /// drops the bubble. `mine` says whose message it was.
    DeleteApplied {
        /// The peer that asked, LXMF address hex.
        peer_hash_hex: String,
        /// LXMF timestamp of the deleted message.
        target_ts_f64: f64,
        /// When this device applied the delete, Unix milliseconds.
        deleted_at_ms: i64,
        /// Rows erased; 0 = a locked store erases it at the unlock. A request
        /// for a message that is not here is not sent (it is kept out if it comes).
        count: u64,
        /// The message was ours (sent to the peer), not the peer's.
        mine: bool,
    },
    /// TASK-520: the timer erased a received disappearing message.
    // The notification drops its text, as for `DeleteApplied` (TASK-505).
    MessageExpired {
        /// The sender, LXMF address hex.
        peer_hash_hex: String,
        /// LXMF timestamp of the expired message.
        target_ts_f64: f64,
    },
    /// MSGR-TYPING: the peer sent a typing marker. The UI shows "X is typing…"
    /// for 8 seconds; each new event extends the timer. Verified-only.
    TypingReceived {
        /// The peer that is typing, LXMF address hex.
        peer_hash_hex: String,
    },
    /// SCRSEC-2 A: the peer sent a screen policy. The UI persists it per conversation
    /// and FLAG_SECUREs the chat screen with this peer. Verified-only.
    ScreenPolicyReceived {
        /// The peer that sent the policy, LXMF address hex.
        peer_hash_hex: String,
        /// `true` = the peer asks that this chat not be captured; secure the chat screen.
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
        /// The peer whose avatar this is, LXMF address hex.
        peer_hash_hex: String,
        /// WebP image bytes, at most `min_lxmf::MAX_AVATAR_BYTES`.
        avatar: Vec<u8>,
    },
    /// TASK-619: the peer sent its profile over the pair: the name and
    /// status it calls itself by. The UI keeps the latest by `sent_at_ms`
    /// for a contact or an open request; the user's alias stays above it.
    /// Verified-only.
    ProfileReceived {
        /// The peer whose profile this is, LXMF address hex.
        peer_hash_hex: String,
        /// Its name; may be empty.
        name: String,
        /// Its status; empty when it set none.
        status: String,
        /// The signed send time of the profile, Unix ms.
        sent_at_ms: i64,
    },
    /// TASK-361: the peer asks for a bug report of our chat. The UI asks the
    /// user; on yes, the report is `diag_export_paired(dir, code)`, and the
    /// code is forgotten once it leaves. Verified-only.
    DiagPairRequested {
        /// The peer asking, LXMF address hex.
        peer_hash_hex: String,
        /// The pair code, `min_node::DIAG_PAIR_CODE_LEN` bytes.
        code: Vec<u8>,
    },
    /// SCRSEC-2 notification: the peer took a screenshot of our chat. The UI shows
    /// a "N took a screenshot" line. Verified-only.
    ScreenshotTaken {
        /// The peer that took the screenshot, LXMF address hex.
        peer_hash_hex: String,
    },
    /// FT-net4 bug-2/7 (sealed inbound spool, M4): an incoming DM went into the sealed
    /// spool while the DEK was locked (the app is backgrounded). The content is NOT carried
    /// (it arrives on drain after unlock) — only `source_hash_hex`, for a content-less
    /// notification "new message [from X]". MinService (FGS) posts it in the background.
    BackgroundMessageSpooled {
        /// The sender's LXMF address, hex.
        source_hash_hex: String,
    },
    /// GROUP-leave-wire S2: the owner received a "I am leaving" signal from a member.
    /// node.rs has already run `roster_remove_member`. The UI updates the list.
    /// `member_source_hash_hex` = dest_hash of the sender (`ADDRESS_LEN` bytes, hex).
    RosterMemberLeft {
        /// The roster, hex.
        roster_id_hex: String,
        /// Verified sender hash of the member who left, hex.
        member_source_hash_hex: String,
    },
    /// `ONBOARD-3` join-wire: the owner checked the invite signature in the join request
    /// and entered the one who joined via the link as a member (node.rs has already run
    /// `roster_add_member`). The UI updates the members list.
    /// `member_source_hash_hex` = dest_hash of the joiner (`ADDRESS_LEN` bytes, hex).
    RosterMemberJoined {
        /// The roster, hex.
        roster_id_hex: String,
        /// Verified sender hash of the member who joined, hex.
        member_source_hash_hex: String,
    },
    /// GROUP-remove-wire S2: the owner of a roster removed member M; this event
    /// is emitted at a member **not equal to M** (another participant). node.rs has already
    /// run `roster_remove_member`. The UI updates the members list.
    /// `member_identity_hex` = 64B pubkey of the excluded one (128 hex chars).
    RosterMemberRemoved {
        /// The roster, hex.
        roster_id_hex: String,
        /// Public key of the removed member, hex.
        member_identity_hex: String,
    },
    /// GROUP-remove-wire S2: I was removed from roster R. node.rs ran
    /// `roster_delete(R)` locally. The UI closes RosterViewScreen and
    /// hides the roster from the list.
    RosterRemovedSelf {
        /// The roster this identity was removed from, hex.
        roster_id_hex: String,
    },
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: a roster owner pushed us an
    /// invite instead of a QR code or share link. The node has verified the
    /// sender, the owner signature inside the blob and that the sender is that
    /// owner, but has NOT mutated the store: the UI asks the user and on accept
    /// calls `roster_accept(invite_bytes)`, the same path as a QR invite.
    RosterInviteReceived {
        /// Id of the offered roster, hex.
        roster_id_hex: String,
        /// Roster name from the invite.
        name: String,
        /// Roster policy from the invite.
        policy: FfiRosterPolicy,
        /// The invite; pass it to `roster_accept` if the user accepts.
        invite_bytes: Vec<u8>,
    },
    /// GROUP-FS F4: an MLS group was created locally (`create_group` or a Welcome).
    // GROUP-FS F4: an MLS group was created locally (via the `create_group` command
    // or via handle_welcome from the owner). `group_id_hex` = `Session::
    // group_id_bytes` (hex). `members_hex` — the LXMF dest hashes of the members known
    // at this moment (hex, including us). The owner after create_group:
    // `members=[me]`; a member after Welcome: `members=[owner, me]`.
    //
    // F11-S1: `previous_membership` — a sticky flag (rejoin distinction).
    // `true` ⇒ rejoin (there was a tombstone from F9 leave/remove); `false` ⇒
    // fresh join or owner. UI: with `true` it draws a separator "new
    // messages since [this Welcome]".
    GroupCreated {
        /// MLS group id, hex.
        group_id_hex: String,
        /// LXMF addresses (hex) of the members known now, including this node.
        members_hex: Vec<String>,
        /// `true` = a rejoin of a group this identity had left or was removed from.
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
        /// Verified LXMF address of whoever delivered the invitation, hex.
        sender_hex: String,
        /// MLS id of the group the invitation leads to, hex.
        group_id_hex: String,
        /// Owner address the invitation claims, hex; not verified.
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
        /// Distinct senders refused in the current window.
        count: u64,
    },
    /// GROUP-FS F4: a pending invite expired (1h TTL). The UI draws "could not
    /// invite X". Within that hour `kp_req` was repeated automatically
    /// (every 5 s tick), so expiry = the addressee never replied at all.
    GroupMemberInviteFailed {
        /// MLS group id, hex.
        group_id_hex: String,
        /// LXMF address of the invitee, hex.
        member_source_hash_hex: String,
        /// Diagnostic, for logs.
        reason: String,
    },
    /// GROUP-FS F5: an incoming group application message was decrypted.
    /// The UI finds the chat by `group_id_hex` and draws the UTF-8
    /// `plaintext` from `sender_hex`. The MLS-internal sender verify is already done; the LXMF
    /// transport verify additionally protects the pointer to the session.
    GroupMessageReceived {
        /// MLS group id, hex.
        group_id_hex: String,
        /// The author's LXMF address, hex; `None` while no binding names
        /// it (TASK-317) — the UI shows "group member", never the carrier.
        sender_hex: Option<String>,
        /// The MLS sender's credential, hex. A later message of the same
        /// key that names its author names the earlier ones too.
        sender_key_hex: String,
        /// The message text as UTF-8 bytes.
        plaintext: Vec<u8>,
        /// TASK-291: `GroupHistoryItem.ts_ms` of the same row; with the
        /// sender and the text it keys the UI's dedup of history and live.
        ts_ms: i64,
    },
    /// GROUP-FS F6 S2: a new member was added to the group (owner side).
    /// UI draws "Y was added to the group". `new_epoch` — the current
    /// epoch, for diagnostics / the F9 rejoin distinction.
    GroupMemberAdded {
        /// MLS group id, hex.
        group_id_hex: String,
        /// LXMF address of the added member, hex.
        member_dest_hash_hex: String,
        /// Group epoch after the add.
        new_epoch: u64,
    },
    /// `GROUP-CONTROL-NO-APPLY-ACK`: `member_dest_hash_hex` confirmed
    /// (`min:group_ack`) it applied the Welcome/Commit we sent it. UI
    /// transition (decision 2026-09-14): "Invited" (`GroupMemberAdded`) →
    /// "In group" (this event) — exactly two states, no intermediate.
    GroupMemberJoinConfirmed {
        /// MLS group id, hex.
        group_id_hex: String,
        /// LXMF address of the member that confirmed, hex.
        member_dest_hash_hex: String,
        /// Group epoch the member applied.
        epoch: u64,
    },
    /// GROUP-FS F6 S2: receiver-side emit after `apply_commit` —
    /// an existing member advanced to the new epoch. UI: "group membership
    /// updated" (the concrete add/remove diff is an F11 carry).
    GroupCommitApplied {
        /// MLS group id, hex.
        group_id_hex: String,
        /// Group epoch after the commit.
        new_epoch: u64,
    },
    /// GROUP-FS F8 S1: a member was removed from the group (owner-side emit after
    /// `remove_member` + Commit fan-out). UI draws "X removed Y" and
    /// drops the removed member from its own GroupStore. The removed member learns
    /// it via `GroupCommitApplied` (forward secrecy: its MLS session
    /// stops decrypting new messages).
    GroupMemberRemoved {
        /// MLS group id, hex.
        group_id_hex: String,
        /// LXMF address of the removed member, hex.
        member_dest_hash_hex: String,
        /// Group epoch after the removal.
        new_epoch: u64,
    },
    /// `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: `remove_group_member` was refused,
    /// the group membership did NOT change.
    //
    // UI must return the member's row to its original state and show the
    // `reason`. Until this event the refusal lived only in the Rust log: the button
    // "remove" did nothing and stayed silent about it.
    //
    // `reason` is human-readable text; do not branch on it.
    // In practice there are three causes: the member's credential is unknown to us (we did not
    // invite them and joined not via their Welcome), the member is the group's owner,
    // the member is us (for ourselves there is `leave_group`).
    GroupMemberRemoveFailed {
        /// MLS group id, hex.
        group_id_hex: String,
        /// LXMF address of the member that was not removed, hex.
        member_dest_hash_hex: String,
        /// Human-readable cause; do not branch on it.
        reason: String,
    },
    /// GROUP-FS F8 S2: self-leave emit. The local state is dropped; the UI
    /// must remove the chat from the list + `GroupStore.forget(group_id)`.
    GroupLeft {
        /// MLS id of the group left, hex.
        group_id_hex: String,
    },
    /// GROUP-FS F8 S2: receiver-side emit on an incoming `min:mls_left` hint
    /// from a departing member. The UI draws "X left the group" (NOT an MLS Commit;
    /// the group's epoch is not advanced for the meta recipient — the next
    /// owner Remove is needed). `member_identity_hash_hex` = identity level
    /// (mirror of `GroupMessageReceived.sender_hex`).
    GroupMemberLeft {
        /// MLS group id, hex.
        group_id_hex: String,
        /// Sender address of the departing member, hex.
        member_identity_hash_hex: String,
    },
    /// GROUP-FS F9 S3: kicked-side emit on an incoming `min:mls_kicked` hint
    /// from the owner. The local state is dropped (tombstone-leave); the UI must
    /// remove the chat from the list + `GroupStore.forget(group_id)` + (optionally)
    /// show a toast "you were removed from X". Mirror of the `GroupLeft` self-action.
    GroupKicked {
        /// MLS id of the group this identity was removed from, hex.
        group_id_hex: String,
    },
    /// A member other than the inviter confirmed the group we
    /// joined. Sent once; the UI drops the "only the inviter has confirmed"
    /// banner for good.
    GroupLivenessConfirmed {
        /// MLS group id, hex.
        group_id_hex: String,
    },
    /// Where the copy of one group message for one member stands. Sent at
    /// fanout, when an unproven copy is parked on the propagation node,
    /// and when the member's proof arrives. Keyed by `msg_ts_ms`, the
    /// timestamp of `SendGroupMessage`.
    GroupCopyStatus {
        /// MLS group id, hex.
        group_id_hex: String,
        /// Stamp of the group message, Unix milliseconds; set once at the first send.
        msg_ts_ms: i64,
        /// LXMF address of the member whose copy this is, hex.
        member_dest_hash_hex: String,
        /// Where that copy stands.
        status: GroupCopy,
    },
    /// The role of `target_dest_hash_hex` in the group state changed to
    /// `new_role` (0=Owner/1=Admin/2=Member) after an applied commit.
    /// The UI updates the member's roster badge. Rejected commits never
    /// arrive here.
    GroupRoleChanged {
        /// MLS group id, hex.
        group_id_hex: String,
        /// LXMF address of the member whose role changed, hex.
        target_dest_hash_hex: String,
        /// Role wire byte: 0 = Owner, 1 = Admin, 2 = Member.
        new_role: u8,
    },
    /// GROUP-ROLES S7: snapshot reply to [`NodeApi::request_group_roles`].
    // `members` — the roles of the requested members, as `F` reads them over the current
    // group state; `open` — the group's openness (a Member may invite ⇔ open).
    // `my_invite_role` (`GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` S5) — our own
    // invite-authorized role RIGHT NOW (wire byte,
    // 0=Owner/1=Admin/2=Member) — what `F` gives our leaf key.
    // The UI hydrates per-member badges and computes
    // affordances (`GroupPerms.canInvite`) from it, not from `members[self]`.
    // Unknown group ⇒ empty `members` + `open=false` + `my_invite_role=2`.
    // Live deltas are `GroupRoleChanged`.
    GroupRolesSnapshot {
        /// MLS group id, hex.
        group_id_hex: String,
        /// Roles of the requested members.
        members: Vec<GroupMemberRole>,
        /// `true` = a Member may invite.
        open: bool,
        /// This node's invite-authorized role now, wire byte (0 = Owner, 1 = Admin, 2 = Member).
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
        /// MLS group id, hex.
        group_id_hex: String,
        /// LXMF address of the blocked member, hex.
        member_dest_hash_hex: String,
        /// `false` = already blocked, or a blocklist hydration; add the member either way.
        inserted: bool,
    },
    /// GROUP-FS F10 S1: ack after `unblock_group_member`. Mirror of
    /// [`Self::GroupMemberBlocked`].
    GroupMemberUnblocked {
        /// MLS group id, hex.
        group_id_hex: String,
        /// LXMF address of the unblocked member, hex.
        member_dest_hash_hex: String,
        /// `false` = the member was not blocked.
        removed: bool,
    },
    /// GROUP-FS F10 S2: `add_group_member` was rejected because the target is
    /// blocked in this group. UI: "cannot invite — the user is blocked".
    /// Mirror of the `GroupMemberInviteFailed`-style.
    GroupMemberBlockedReject {
        /// MLS group id, hex.
        group_id_hex: String,
        /// LXMF address of the blocked member the add was refused for, hex.
        member_dest_hash_hex: String,
    },
    /// GROUP-FS F10 S4: ack after `generate_invite_token`. The UI builds the QR
    /// `min://invite?gid=<group_id_hex>&inviter=<self_hex>&key=<inviter_key_hex>&token=<token_hex>`.
    ///
    /// `GROUP-FABRICATED-IN-OWNERS-NAME`: `inviter_key_hex` — 64 hex characters of the
    /// Ed25519 signing key of this node. Without it the scanner cannot
    /// tell the inviter's group from a group fabricated in their name.
    InviteTokenGenerated {
        /// MLS group id, hex.
        group_id_hex: String,
        /// This node's Ed25519 signing key, hex; goes into the QR as `key`.
        inviter_key_hex: String,
        /// Invite token, hex (32 bytes); goes into the QR as `token`.
        token_hex: String,
    },
    /// GROUP-FS F10 S4: an incoming `min:qr_invite` validated on the owner side.
    /// kp_req to the scanner was sent; the UI gets the usual `GroupMemberAdded`,
    /// the scanner gets `GroupCreated` (welcomed path) after the Welcome. The event serves
    /// logging only (the UI rarely shows this hint).
    QrInviteAccepted {
        /// MLS group id, hex.
        group_id_hex: String,
        /// LXMF address of whoever scanned the invite, hex.
        scanner_dest_hash_hex: String,
    },
    /// `PKT-F10d` **G1**: a mail-pull pass from a propagation node
    /// ([`NodeApi::sync_propagation`]).
    //
    // A flat view of the core enum `PropagationSyncStatus` — UniFFI does not carry
    // nested enums with data across the boundary cheaply, and the UI shows one status line
    // anyway. `state` — **stable** strings;
    // Kotlin matches on them:
    // - `"no_node"` — nothing to pull from (the node is not configured, its path is unknown,
    //   or it declared that it does not store mail); the reason is in `reason`;
    // - `"linking"` — setting up a Link to the node;
    // - `"requested"` — the list was requested;
    // - `"offered"` — the node replied: `available` offered in this page,
    //   `wanted` of them requested. There may be several pages per sync
    //   (`"requested"` → `"offered"` repeat) until the queue runs out;
    //   `available > wanted` — part of what was offered was already requested in this
    //   sync (this is not the end), and `wanted = 0` — a guaranteed
    //   end: there is nothing more to ask for;
    // - `"failed"` — a refusal from the node or a dropped connection; the reason is in `reason`.
    //
    // There is deliberately no terminal "sync complete": the bodies arrive as
    // separate Resources and appear as ordinary [`NodeEvent::LxmfReceived`].
    PropagationSyncState {
        /// One of the stable strings listed above.
        state: String,
        /// Messages offered in this page; 0 unless `state` is `"offered"`.
        available: u32,
        /// Of those, how many were requested; 0 unless `state` is `"offered"`.
        wanted: u32,
        /// Cause for `"no_node"` and `"failed"`; empty otherwise.
        reason: String,
    },
    /// A-S1 S4a: the responder detected MLS state drift via a restore-LR.
    /// The UI must show "The session with this contact is out of sync.
    /// Reset and start over?" and (on Reset) call
    /// [`NodeApi::reset_ratchet`] with the same `peer_credential_pk_hex`.
    /// The epochs are given for diagnostics (the UI may show "N vs N").
    SessionDesyncDetected {
        /// The peer's address, hex: the prompt names the contact (TASK-556).
        peer_hash_hex: String,
        /// Key of the peer's MLS state, hex; pass it to `reset_ratchet`.
        peer_credential_pk_hex: String,
        /// This side's MLS epoch.
        own_epoch: u64,
        /// The peer's MLS epoch.
        peer_epoch: u64,
    },
    /// `PROP-ACK-MVP`: announce of a propagation node — a mirror of
    /// [`min_node::NodeEvent::PropagationNodeAnnounced`]. Separate from
    /// `AnnounceReceived`, so that Kotlin can build the list of nodes WITHOUT
    /// auto-selecting the first one heard.
    PropagationNodeAnnounced {
        /// The propagation node's address, hex.
        destination_hash_hex: String,
        /// The node accepts mail right now; `false` — show a "does not accept
        /// mail now" badge, do not block the choice.
        enabled: bool,
        /// The PoW cost in bits the node requires for an upload.
        stamp_cost: u32,
        /// The node's name for the UI. May be empty.
        name: String,
    },
    /// TASK-274: a command the app waits on failed in the node; undo the
    /// wait `command` names. `reason` is for the log; do not branch on it.
    CommandRefused {
        /// The command and what the app needs to undo its wait.
        command: RefusedCommand,
        /// Human-readable cause; do not branch on it.
        reason: String,
    },
    /// `CHANNEL-S4`: the found channels changed — an announce,
    /// a verified card or a catalog; re-read `channels_discovered`.
    ChannelDiscoveryChanged,
    /// `CHANNEL-S4`: a card or catalog fetch failed; `reason` is for the log.
    ChannelDiscoveryFailed {
        /// Diagnostic, for logs.
        reason: String,
    },
    /// `channel_create` hosted the channel; it is announced and
    /// kept in the store from now on.
    ChannelHosted {
        /// Address of the hosted channel, hex.
        channel_hex: String,
    },
    /// The node refused to host the channel.
    ChannelHostRefused {
        /// Why the node refused.
        reason: String,
    },
    /// `channel_publish` stored the post on this host.
    ChannelPostPublished {
        /// The channel's address, hex.
        channel_hex: String,
        /// Identity hash of the publisher, hex.
        publisher_hex: String,
        /// The post's sequence number for that publisher.
        seq: u64,
    },
    /// `channel_publish` was refused.
    ChannelPostRefused {
        /// The channel's address, hex.
        channel_hex: String,
        /// Why the post was refused.
        reason: String,
    },
    /// The answer to `channel_pull`. `rejected` counts posts that
    /// did not verify or open; `more` — the source holds posts past these.
    ChannelPostsPulled {
        /// The channel's address, hex.
        channel_hex: String,
        /// Posts that verified against the channel's card.
        posts: Vec<channels::PulledChannelPost>,
        /// Number of posts that did not verify or open.
        rejected: u32,
        /// `true` = the source holds more posts; pull again with the advanced cursor.
        more: bool,
    },
    /// `channel_pull` ended without posts.
    ChannelPullFailed {
        /// The channel's address, hex.
        channel_hex: String,
        /// Why the pull failed.
        reason: String,
    },
    /// The archive of `node_hex` took the post.
    ChannelPostArchived {
        /// The channel's address, hex.
        channel_hex: String,
        /// Address of the propagation node, hex.
        node_hex: String,
    },
    /// The upload of `channel_archive_latest` did not reach the archive, or the node refused it.
    ChannelArchiveFailed {
        /// The channel's address, hex.
        channel_hex: String,
        /// Address of the propagation node, hex.
        node_hex: String,
        /// Which of the two happened.
        reason: String,
    },
    /// `channel_join` got `keys` content keys; pulls open posts.
    ChannelJoined {
        /// The channel's address, hex.
        channel_hex: String,
        /// Number of content keys received.
        keys: u32,
    },
    /// `channel_join` got no keys: the host refused, or the answer did not come or did not open.
    ChannelJoinFailed {
        /// The channel's address, hex.
        channel_hex: String,
        /// Why the join failed.
        reason: String,
    },
    /// A private channel hosted here started a new key; `members`
    /// remain.
    ChannelKeyRotated {
        /// The channel's address, hex.
        channel_hex: String,
        /// Number of members that remain.
        members: u32,
    },
    /// `channel_remove_member` changed nothing.
    ChannelMemberRemoveFailed {
        /// The channel's address, hex.
        channel_hex: String,
        /// Why nothing changed.
        reason: String,
    },
    /// Distinct readers of a hosted channel in `week`.
    ChannelReadersCounted {
        /// The channel's address, hex.
        channel_hex: String,
        /// Week number: Unix seconds divided by the seconds in a week.
        week: u32,
        /// Estimated number of distinct readers.
        estimate: u64,
    },
    /// `channel_count_readers` failed: an archive's sketch did not come or did not parse.
    ChannelReadersFailed {
        /// The channel's address, hex.
        channel_hex: String,
        /// Why the count failed.
        reason: String,
    },
    // TASK-402: the events past this enum's metadata ceiling, in their own
    // enum. UniFFI codes each type's metadata in its own fixed buffer
    // (`uniffi_core::metadata`, 32 KiB), and this one is full; a variant
    // holding another enum costs only that enum's name here.
    #[allow(missing_docs)]
    More { event: NodeEventMore },
}

/// TASK-402: the node's events that do not fit [`NodeEvent`]'s metadata;
/// they arrive as [`NodeEvent::More`]. New events go here.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum NodeEventMore {
    /// A contact's full profile photo arrived over the pair; empty when the
    /// contact removed it. The app keeps it in its sealed files and shows
    /// it over the micro-avatar.
    ContactPhoto {
        /// The contact, LXMF address hex.
        peer_hash_hex: String,
        /// The photo's bytes (JPEG or WebP, at most 16 KiB); empty: removed.
        photo: Vec<u8>,
    },
    /// TASK-830: a contact's large photo, asked for by
    /// `request_contact_photo_large`, cut with the full photo of `version`.
    ContactPhotoLarge {
        /// The contact, LXMF address hex.
        peer_hash_hex: String,
        /// The full photo's version hash (16 bytes) it belongs to.
        version: Vec<u8>,
        /// The photo's bytes (JPEG or WebP).
        photo: Vec<u8>,
    },
    /// TASK-854: the direct neighbour at `addr`, marked as this contact on
    /// the connection, no longer shows the pair (a delete or block on its
    /// side); the connection stays. Takes the nearby mark off.
    ContactNotNearby {
        /// The contact, LXMF address hex.
        peer_hash_hex: String,
        /// The neighbour's transport address, in the `PeerConnected` format.
        addr: String,
    },
    /// TASK-871: the contact's clock differs from this phone's by half an
    /// hour or more, or, with a smaller `off_secs`, no longer does.
    ContactClock {
        /// The contact, LXMF address hex.
        peer_hash_hex: String,
        /// The contact's clock minus this phone's, seconds.
        off_secs: i64,
    },
}

/// MSGR-REACT: which of the two reaction slots in the row. A mirror of
/// [`min_store::ReactionSide`] for the UniFFI binding (Kotlin enum).
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReactionSide {
    /// This identity's reaction.
    Mine,
    /// The peer's reaction.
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
