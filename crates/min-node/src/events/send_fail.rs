// SPDX-License-Identifier: Apache-2.0
//! TASK-728: why the node gave up on a send, as a named reason.
//!
//! The one list of reasons lives here. A `Failed` receipt carries a
//! [`SendFailReason`], the FFI mirrors it as an enum, and the app only turns
//! it into words: a free-form string used to cross the FFI, and the app read
//! it by matching text, so a wording changed here silently became "unknown
//! reason" there. A dead `outbox` row keeps the reason's [`SendFailReason::code`]
//! in `last_error`, so the reason outlives a restart.
//!
//! The detail a site has (an error, a link id) goes to the log at that site;
//! it is not part of the reason.

use std::fmt;

/// Why a send ended `Failed`. The first group are the refusals of a 1:1
/// message; the last few belong to channel posts, group sends and roster
/// invites, whose bubbles do not show a reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SendFailReason {
    /// The pathfinder ran out of tries (`path_retry.rs`); for a group send,
    /// no member had a path.
    NoPath,
    /// The long-term queue's term ran out before the message was delivered
    /// (`delivery.rs`).
    Expired,
    /// No established secure-MLS session to the recipient
    /// (`secure_send.rs`), or for a roster invite none yet: the node starts
    /// establishing one, and the same action succeeds once it is up.
    NoSecureSession,
    /// `PKT-F12-mtu-policy`: the body does not fit even into a Resource
    /// (`MAX_EFFICIENT_SIZE`, 1 MiB - 1); for a group send, the ciphertext is
    /// over the group message cap.
    TooLarge,
    /// TASK-332: an image, voice note or inline file larger than a receiver
    /// takes from a parse (`file_policy::INLINE_MAX_BYTES`): a large file
    /// goes by reference instead (`NodeCommand::SendFile`).
    AttachmentTooLarge,
    /// TASK-332: a file over this device's send limit
    /// (`FileLimits::max_send_bytes`).
    FileOverLimit,
    /// `QUEUE-REBUILD-DROPS-FILES-BEYOND-THE-FIRST`: the long-term queue
    /// carries one file attachment per row, so a message with two or more
    /// files is refused at the entry rather than silently truncated on a
    /// rebuild.
    OneFilePerMessage,
    /// TASK-332: a `file_id` with no `files` row: never imported, or deleted
    /// since.
    FileMissing,
    /// TASK-332: a `files` row that does not open (locked store, corrupt
    /// row).
    FileUnreadable,
    /// TASK-332: a file whose name or MIME type `min:file` cannot carry
    /// (`min_lxmf::FileRefError`).
    FileNameRefused,
    /// A queue row a restart left without its wire: a path-miss row whose
    /// payload was not saved, or a Resource transfer cut by the restart
    /// (`held_queues.rs`).
    InterruptedByRestart,
    /// TASK-170 §8: a queue row holding a classic envelope, which no receiver
    /// opens any more (`held_queues.rs`).
    OldFormat,
    /// The wait for the peer's keys is full (`outgoing_rows.rs`); for a group
    /// send, the held-send queue was full for every reachable member.
    TooManyWaiting,
    /// The Link carrying the send went away: torn down, vanished after the
    /// upgrade, or its session is no longer active; for a roster invite, the
    /// secure link to the contact is down.
    ConnectionLost,
    /// The transfer got no proof in time (`ticks.rs`).
    PeerSilent,
    /// The receiver gave up on the transfer (RCL, `recv_resource.rs`).
    PeerGaveUp,
    /// The Resource transfer did not start.
    TransferNotStarted,
    /// The PQ channel to the propagation node did not come up.
    NodeUnreachable,
    /// `PKT-F10b`: the propagation node refused the envelope as malformed.
    NodeMalformed,
    /// `PKT-F10b`: the propagation node refused the envelope: stamp not paid.
    NodeNoStamp,
    /// `PKT-F10b`: the propagation node dropped the upload: its queue is full.
    NodeFull,
    /// `PKT-F10b`: the propagation node does not admit this sender.
    NodeNotAdmitted,
    /// `PKT-F10b`: the propagation node throttled the upload after too many
    /// rejects.
    NodeThrottled,
    /// A step on this device failed: the store, the ratchet encrypt, the
    /// signature. The error itself goes to the log.
    DeviceError,
    /// MSGR-CHANNEL C-S1: `SendLxmf` reached the classic path with something
    /// other than a pure channel post.
    NotAChannelPost,
    /// A group send to a group this device does not hold.
    GroupUnknown,
    /// A group send with no known members yet (invites pending).
    NoGroupMembers,
    /// A roster invite for a roster id that does not parse or is not held.
    RosterUnknown,
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: only the roster owner invites
    /// members.
    NotRosterOwner,
}

impl SendFailReason {
    /// Every reason, in declaration order.
    pub const ALL: [SendFailReason; 29] = [
        Self::NoPath,
        Self::Expired,
        Self::NoSecureSession,
        Self::TooLarge,
        Self::AttachmentTooLarge,
        Self::FileOverLimit,
        Self::OneFilePerMessage,
        Self::FileMissing,
        Self::FileUnreadable,
        Self::FileNameRefused,
        Self::InterruptedByRestart,
        Self::OldFormat,
        Self::TooManyWaiting,
        Self::ConnectionLost,
        Self::PeerSilent,
        Self::PeerGaveUp,
        Self::TransferNotStarted,
        Self::NodeUnreachable,
        Self::NodeMalformed,
        Self::NodeNoStamp,
        Self::NodeFull,
        Self::NodeNotAdmitted,
        Self::NodeThrottled,
        Self::DeviceError,
        Self::NotAChannelPost,
        Self::GroupUnknown,
        Self::NoGroupMembers,
        Self::RosterUnknown,
        Self::NotRosterOwner,
    ];

    /// The stable code a dead `outbox` row keeps in `last_error`. Stored on
    /// disk: never change one, only add.
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoPath => "no_path",
            Self::Expired => "expired",
            Self::NoSecureSession => "no_secure_session",
            Self::TooLarge => "too_large",
            Self::AttachmentTooLarge => "attachment_too_large",
            Self::FileOverLimit => "file_over_limit",
            Self::OneFilePerMessage => "one_file_per_message",
            Self::FileMissing => "file_missing",
            Self::FileUnreadable => "file_unreadable",
            Self::FileNameRefused => "file_name_refused",
            Self::InterruptedByRestart => "interrupted_by_restart",
            Self::OldFormat => "old_format",
            Self::TooManyWaiting => "too_many_waiting",
            Self::ConnectionLost => "connection_lost",
            Self::PeerSilent => "peer_silent",
            Self::PeerGaveUp => "peer_gave_up",
            Self::TransferNotStarted => "transfer_not_started",
            Self::NodeUnreachable => "node_unreachable",
            Self::NodeMalformed => "node_malformed",
            Self::NodeNoStamp => "node_no_stamp",
            Self::NodeFull => "node_full",
            Self::NodeNotAdmitted => "node_not_admitted",
            Self::NodeThrottled => "node_throttled",
            Self::DeviceError => "device_error",
            Self::NotAChannelPost => "not_a_channel_post",
            Self::GroupUnknown => "group_unknown",
            Self::NoGroupMembers => "no_group_members",
            Self::RosterUnknown => "roster_unknown",
            Self::NotRosterOwner => "not_roster_owner",
        }
    }

    /// The reason a stored [`code`](Self::code) names. `None` for anything
    /// else: a row buried before TASK-728 kept free text there, and a row
    /// waiting for its next try keeps the last attempt's error.
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.code() == code)
    }
}

impl fmt::Display for SendFailReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[cfg(test)]
mod tests;
