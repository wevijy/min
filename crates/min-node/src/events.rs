// SPDX-License-Identifier: Apache-2.0
//! Events emitted by `node_loop` up to the caller (CLI or FFI), plus commands
//! in the other direction (`NodeCommand`).
//!
//! `NodeEvent` carries raw bytes (`Vec<u8>`) — the UTF-8 lossy decode is done by the caller
//! (the FFI layer, when serialising into a Kotlin `String`).

use min_identity::{ADDRESS_LEN, ED25519_PUB_LEN};
use min_lxmf::{EditRef, ReactionRef, RosterRemoveRef};
use min_packet::ProofKind;
use min_store::roster::RosterPolicy;
use min_store::ReactionSide;
use min_transport::TransportAddr;

/// Address information of a peer, bound to the transport (TCP socket, UDP fe80::*).
pub type PeerAddr = TransportAddr;

/// The side of a Link session. One type for the whole crate, living in [`crate::link::state`]:
/// the directional AAD (WIRE-CRYPTO-2 S4, anti-reflection) must be computed from the
/// SAME role on both layers — a second copy drifts from the first silently, and the
/// cost of the divergence is a packet the peer cannot open.
pub use crate::link::state::LinkRole;

/// TASK-245: the status of one member's copy of a group message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupCopy {
    /// Went out under the member's pair or in a carrying envelope.
    Sent,
    /// Waits for the member's prekey bundle.
    WaitingForBundle,
    /// The member showed no life; the copy went to a storage node.
    OnNode,
    /// The member proved it.
    Proven,
    /// No queue and no storage node took it.
    Lost,
}

/// A command that a refusal names in [`NodeEvent::CommandRefused`], with what
/// the app needs to undo its wait (TASK-274).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusedCommand {
    /// [`NodeCommand::CreateGroup`]; the name the app queued for the group.
    CreateGroup {
        /// The name passed with the command.
        name: String,
    },
    /// [`NodeCommand::LeaveGroup`].
    LeaveGroup {
        /// The group the leave targeted.
        group_id: Vec<u8>,
    },
    /// [`NodeCommand::GenerateInviteToken`].
    GenerateInviteToken {
        /// The group the token was asked for.
        group_id: Vec<u8>,
    },
    /// [`NodeCommand::ChangeGroupRole`].
    ChangeGroupRole {
        /// The group.
        group_id: Vec<u8>,
        /// The member whose role was to change.
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// [`NodeCommand::BlockGroupMember`] or [`NodeCommand::UnblockGroupMember`].
    SetGroupMemberBlock {
        /// The group.
        group_id: Vec<u8>,
        /// The member the block targeted.
        member_dest_hash: [u8; ADDRESS_LEN],
        /// `true` for a block, `false` for an unblock.
        blocked: bool,
    },
    /// [`NodeCommand::AnswerGroupInvite`].
    AnswerGroupInvite {
        /// The sender of the invitation.
        sender: [u8; ADDRESS_LEN],
    },
    /// [`NodeCommand::ForgetContact`]: the stored rows stayed and come back
    /// after a restart.
    ForgetContact {
        /// The contact.
        peer_hash: [u8; ADDRESS_LEN],
    },
}

/// A high-level node event.
#[derive(Debug, Clone)]
pub enum NodeEvent {
    /// A received verified announce.
    AnnounceReceived {
        /// The announcing destination's address; the peer identifier.
        destination_hash: [u8; ADDRESS_LEN],
        /// ANNOUNCE-A5: `Some` only for a peer with its PQ bundle fetched — see
        /// [`AnnounceOutcome::identity_hash`]. The peer identifier is
        /// `destination_hash`.
        identity_hash: Option<[u8; ADDRESS_LEN]>,
        /// Reference RNS app_data — usually the node name in UTF-8.
        app_data: Vec<u8>,
    },
    /// A received LXMF message (for us). `verified=true` means the sender's Ed25519
    /// signature was confirmed via the known PathTable.
    LxmfReceived {
        /// The sender's LXMF delivery address.
        source_hash: [u8; ADDRESS_LEN],
        /// The sender-set LXMF timestamp, Unix seconds.
        timestamp: f64,
        /// The LXMF title as raw bytes.
        title: Vec<u8>,
        /// The LXMF content as raw bytes.
        content: Vec<u8>,
        /// Whether the sender's Ed25519 signature was confirmed.
        verified: bool,
        /// MSGR-REPLY R2: quote snippet from `fields[0xFD]["min:reply"]`
        /// (`None` if absent / not Min / malformed). Persisted: the
        /// `reply_quote` column in `inbox` (sealed at rest), written on receipt
        /// (`handlers.rs`) ⇒ the quote survives a restart.
        reply_quote: Option<String>,
        /// MSGR-ATTACH R4b: image from `fields[0x06]`
        /// `(type, bytes)` (LXMF reserved FIELD_IMAGE). `None` if absent.
        image: Option<(String, Vec<u8>)>,
        /// MSGR-FILE R4b: attachments `fields[0x05]`
        /// `[(filename, bytes), …]` (LXMF FIELD_FILE_ATTACHMENTS).
        files: Vec<(String, Vec<u8>)>,
        /// MSGR-ATTACH-progress receiver-bar: `Some(rhash_hex)` ⇒ this message
        /// arrived via Resource-over-Link (a large attachment); the UI matches
        /// rhash against `NodeEvent::ResourceReceiveProgress.rhash_hex` to draw the
        /// progress bar on the receiver-side Bubble. `None` ⇒ the
        /// opportunistic single-packet path (small attachment / text).
        resource_rhash_hex: Option<String>,
        /// UX-D-3: the packet went through relays (transport-level hops > 0).
        /// The UI draws a '↔↔' icon on the bubble (Bubble.viaRelay), showing
        /// that the message is not direct. Source = `DataPacket.hops` on the
        /// receive side (opportunistic path). Resource-over-Link is currently
        /// always `false` — task `UX-D-3-resource-via-relay`
        /// (requires plumbing hops through 4 resource-completion layers).
        via_relay: bool,
    },
    /// MSGR-CHANNEL C-S2: a channel post was accepted (`fields[0xFD]["min:channel"]`
    /// was present AND passed sender verification: `source_hash ==
    /// hash(roster.owner_identity)`). The UI draws the post in the roster view
    /// (NOT in the DM thread). Unverified channel markers are rejected (SEC-5
    /// ripple via `LxmfOutcome::from_parsed`). Forge protection:
    /// an attacker cannot pass off a DM with `min:channel=<id>` as an owner post —
    /// its signature will not pass the Ed25519 check via owner_identity.
    ChannelPostReceived {
        /// Hex id of the roster the post belongs to.
        roster_id_hex: String,
        /// The verified sender: the roster owner's LXMF delivery address.
        source_hash: [u8; ADDRESS_LEN],
        /// The sender-set LXMF timestamp of the post, Unix seconds.
        timestamp: f64,
        /// The post body as raw bytes.
        content: Vec<u8>,
        /// MSGR-GROUP G-S1: hex Ed25519 pubkey of the original author if the
        /// post came via the owner relay (member → owner → re-fan). The UI
        /// shows 'Bob: hello'. `None` for direct owner posts / channels.
        relayed_from_hex: Option<String>,
    },
    /// MSGR-EDITDEL B3: an incoming edit was applied to an inbox row (the peer
    /// edited its previously sent message). The UI updates the text
    /// in the Bubble and draws an '(edited)' label. `count` = the number of updated
    /// rows (0 = target_ts not found / LWW rejected / deleted state).
    /// An unverified edit is rejected at `LxmfOutcome::from_parsed`
    /// (this event is emitted only after sender verification).
    EditApplied {
        /// The peer that sent the edit.
        peer_hash: [u8; ADDRESS_LEN],
        /// LXMF wire timestamp of the edited message, Unix seconds; it identifies the row.
        target_ts_f64: f64,
        /// The replacement text as UTF-8 bytes.
        new_content: Vec<u8>,
        /// Local time the edit was applied, Unix milliseconds.
        edit_at_ms: i64,
        /// Number of inbox rows updated.
        count: u64,
    },
    /// MSGR-EDITDEL B3: an incoming delete was applied to an inbox row. The UI replaces the
    /// Bubble with a placeholder '(deleted)'. `count` 0 = LWW/missing.
    DeleteApplied {
        /// The peer that sent the delete.
        peer_hash: [u8; ADDRESS_LEN],
        /// LXMF wire timestamp of the deleted message, Unix seconds.
        target_ts_f64: f64,
        /// Local time the delete was applied, Unix milliseconds.
        deleted_at_ms: i64,
        /// Number of inbox rows marked deleted.
        count: u64,
    },
    /// A peer connected to the transport.
    PeerConnected {
        /// Transport address of the peer.
        addr: PeerAddr,
    },
    /// A peer dropped off.
    PeerDisconnected {
        /// Transport address of the peer that dropped off.
        addr: PeerAddr,
    },
    /// A Link session is established. Emitted after `link_registry.insert`,
    /// even if the LP send_to failed — local state treats the link as active.
    LinkEstablished {
        /// Id of the Link.
        link_id: [u8; 16],
        /// Our side of the Link.
        role: LinkRole,
    },
    /// G7: the initiator successfully identified itself via a `LINK_IDENTIFY` proof
    /// (the Ed25519 signature over `link_id ‖ pubkey64` is valid). Mirrors python-rns
    /// `Link.set_remote_identity()`. The UI/app may lock the TOFU binding for
    /// this link_id (carried — UI consumer not wired, scope v1 = emit only).
    LinkIdentified {
        /// The Link the initiator identified itself on.
        link_id: [u8; 16],
        /// X25519_pub(32) ‖ Ed25519_pub(32) of the initiator (mirror
        /// `Identity.get_public_key()`).
        pubkey64: [u8; 64],
    },
    /// `LINK-PQ-UPGRADE` (§9): the Link's key is now `base'`, and `peer` —
    /// `dest_R` at I, the initiator's address at R — is proved by Ed25519 and
    /// ML-DSA-65 over the transcript.
    LinkPqUpgraded {
        /// The upgraded Link.
        link_id: [u8; 16],
        /// The address the upgrade proved.
        peer: [u8; ADDRESS_LEN],
    },
    /// `LINK-PQ-UPGRADE` (§9): an upgrade this node started failed, and the
    /// Link, if there was one, is closed. `link_id` is `None` when the attempt
    /// ended before a Link (`PeerUnknown`, no `LinkProof`).
    LinkPqUpgradeFailed {
        /// The destination the upgrade was aimed at.
        dest_hash: [u8; ADDRESS_LEN],
        /// The Link that was closed, if one was raised.
        link_id: Option<[u8; 16]>,
        /// Why the upgrade failed.
        reason: crate::link::pq::LinkPqFailure,
    },
    /// `LINK-PQ-UPGRADE` (§9): an upgrade a peer started on a Link to us
    /// failed, and the Link is closed.
    LinkPqInboundUpgradeFailed {
        /// The Link that was closed.
        link_id: [u8; 16],
        /// Why the upgrade failed.
        reason: crate::link::pq::LinkPqFailure,
    },
    /// A-S4c2: a PQXDH→MLS secure session with the peer is established (1:1). The UI draws a
    /// shield indicator (A-S4d). `dest_hash` = the peer's LXMF dest. `role`
    /// Initiator/Responder — who sent the BUNDLE_REQUEST to whom.
    SecureSessionEstablished {
        /// The peer's LXMF delivery address.
        dest_hash: [u8; ADDRESS_LEN],
        /// Our side of the handshake.
        role: LinkRole,
    },
    /// A-S4c2: the secure session was NOT established (timeout / identity binding /
    /// MLS join error / LP rejected). The UI must clear 'establishing…'
    /// and leave the shield grey. `reason` — a short diagnostic.
    SecureSessionFailed {
        /// The peer's LXMF delivery address.
        dest_hash: [u8; ADDRESS_LEN],
        /// A short diagnostic.
        reason: String,
    },
    /// A-S1: the session with a peer diverged — several of its messages in a
    /// row did not open (`app_recv.rs`, `emit_session_desync`). **Silent on
    /// the wire** (nothing is sent); the UI should offer the user a `ResetRatchet` (S4
    /// dialog). `peer_credential_pk` = the key in the peer's `mls_state` on our
    /// side (for addressing the reset command).
    SessionDesyncDetected {
        /// Key of the peer's `mls_state` row; pass it to `NodeCommand::ResetRatchet`.
        peer_credential_pk: Vec<u8>,
        /// Our MLS epoch of the session.
        own_epoch: u64,
        /// The epoch from the public header of the peer's last message that did not open.
        peer_epoch: u64,
    },
    /// ANNOUNCE-A3b: the peer's PQ bundle was received, verified against its address (S8c)
    /// and bound to its record — the peer is no longer core-only. An internal
    /// protocol event (no FFI mirror): the UI need not know about key fetching,
    /// and A4 will use it to know that a deferred send can be moved.
    PqBundleBound {
        /// The peer whose bundle was bound.
        dest_hash: [u8; ADDRESS_LEN],
    },
    /// `SIM-FIND-13-S4`: **part B** arrived and was bound — the static ML-KEM
    /// pre-key. From this point the peer can be written to offline (a PQ envelope to a
    /// propagation node); before that, only while it is online.
    ///
    /// A separate event, not a field in [`NodeEvent::PqBundleBound`], because after the
    /// bundle split 'the acquaintance is complete' became **two-stage**:
    /// part A makes the address verifiable (a session can be brought up and one can write to a
    /// present peer), part B is fetched in the background. Merging them into one signal
    /// would mislead about which half is already there.
    PqPrekeyBound {
        /// The peer whose pre-key was bound.
        dest_hash: [u8; ADDRESS_LEN],
    },
    /// ANNOUNCE-A3b: the bundle fetch failed (no path / Link did not come up /
    /// timeout / bundle rejected by verification). An honest refusal instead of silence:
    /// without it A4 could not tell 'keys are not there yet' from 'keys will not come'.
    PqBundleFailed {
        /// The peer whose bundle fetch failed.
        dest_hash: [u8; ADDRESS_LEN],
        /// A short diagnostic.
        reason: String,
    },
    /// Progress/outcome of an LXMF message send (Stage-4 Phase 3a).
    /// `send_id` matches what `NodeApi::send_lxmf` returned to the caller.
    /// `Delivered` is emitted **twice** — separately for the Packet and Lxmf PROOF;
    /// the caller may ignore the intermediate Packet variant.
    SendReceipt {
        /// The `send_id` of the command this receipt is about.
        send_id: String,
        /// The new state of the send.
        status: SendStatus,
    },
    /// MSGR-ATTACH-progress: send progress of a large attachment via
    /// Resource-over-Link (sender side). `progress ∈ [0.0..1.0]`. Emitted
    /// after each REQ batch (~30+ parts = 1 event). The UI shows a
    /// `LinearProgressIndicator` in the sender's Bubble. **Sender side only;**
    /// receiver-side progress — `ResourceReceiveProgress` below.
    ResourceSendProgress {
        /// The `send_id` of the send this progress is about.
        send_id: String,
        /// Fraction sent, from 0.0 to 1.0.
        progress: f32,
    },
    /// MSGR-ATTACH-progress-rx: RECEIVE progress of a large attachment via
    /// Resource-over-Link (recipient-side). `progress ∈ [0.0..1.0]`.
    /// Emitted after each part that advances the transfer. The receiver has no
    /// send_id (the sender assigned it), the key is `rhash_hex`
    /// (32 bytes hex). The UI draws a placeholder on the first event and
    /// removes it when the LxmfReceived with a completed payload arrives.
    ResourceReceiveProgress {
        /// Hex of the Resource hash, the receiver's key for the transfer.
        rhash_hex: String,
        /// Fraction received, from 0.0 to 1.0.
        progress: f32,
    },
    /// MSGR-READ: an incoming read receipt was applied — the UI should mark the
    /// outbox messages to `peer_hash` with `lxmf_timestamp_f64 <= read_to_f64`
    /// as read (✓✓ blue). `count` = the number of marked rows
    /// (0 = idempotent re-mark / no matches).
    ReadReceiptApplied {
        /// The peer that read our messages.
        peer_hash: [u8; ADDRESS_LEN],
        /// The read cursor: an LXMF wire timestamp, Unix seconds.
        read_to_f64: f64,
        /// Number of outbox rows marked read.
        count: u64,
    },
    /// MSGR-REACT (fresh-outbox-ts fix): emitted right after
    /// The `outbox_set_lxmf_timestamp` setter — tells the UI the Rust-exact wire
    /// timestamp of a freshly sent outbox row (the UI itself does not know it; its
    /// System.currentTimeMillis() ≠ Rust SystemTime::now() by milliseconds). The UI patches
    /// `ChatMsg.lxmfTimestampF64` by send_id — after this React (my own self-react and
    /// peer→mine) works live without a restart. Emitted from 4 sites:
    /// the HIT send path (2), MISS-
    /// resume (2); send_id is always in scope.
    OutboxLxmfTimestampSet {
        /// The `send_id` of the outbox row.
        send_id: String,
        /// The LXMF wire timestamp the row was sent with, Unix seconds.
        ts_f64: f64,
    },
    /// MSGR-REACT: a reaction was applied to an outbox/inbox row (mine, when
    /// local-echo SendReaction, OR the peer's on incoming wire). The UI
    /// updates the reaction on the targeted message. `side` = Mine (our reaction)
    /// or Theirs (the other side). `emoji=""` = unreact (slot
    /// cleared). `count`=0 ⇒ target_ts not found (legacy NULL ts) —
    /// the UI usually shows it optimistically; the store side is a no-op.
    ReactionApplied {
        /// The peer of the conversation the reacted message is in.
        peer_hash: [u8; ADDRESS_LEN],
        /// LXMF wire timestamp of the reacted message, Unix seconds.
        target_ts_f64: f64,
        /// The reaction; an empty string clears it.
        emoji: String,
        /// Whose reaction it is: ours or the peer's.
        side: ReactionSide,
        /// Number of rows updated; 0 means the target was not found.
        count: u64,
    },
    /// MSGR-TYPING (meta-LXMF): the peer sent a typing marker. The UI should
    /// show 'X is typing…' for 8 seconds (debounce); each new
    /// TypingReceived extends the timer. Verified-only (SEC-5 strip).
    TypingReceived {
        /// The peer that is typing.
        peer_hash: [u8; ADDRESS_LEN],
    },
    /// SCRSEC-2 A (screen policy): the peer sent `min:noss`. `no_screenshot`
    /// = the current state of the peer's A toggle. The UI persists it per conversation and
    /// FLAG_SECUREs the chat screen with this peer. Verified-only (SEC-5 strip).
    ScreenPolicyReceived {
        /// The peer that sent the policy.
        peer_hash: [u8; ADDRESS_LEN],
        /// `true` asks us not to allow screenshots of this chat.
        no_screenshot: bool,
        /// FWD-POLICY (item 15): the second flag of the same policy message —
        /// 'do not take my messages out of the chat'. An old client does not send the key ⇒
        /// `false` ('did not ask'), so the field is not an `Option`.
        no_forward: bool,
    },
    /// SCRSEC-2 notification: the peer took a screenshot of our chat (`min:ss_taken`).
    /// The UI shows a line 'N took a screenshot'. Verified-only (SEC-5 strip).
    ScreenshotTaken {
        /// The peer that took the screenshot.
        peer_hash: [u8; ADDRESS_LEN],
    },
    /// MSGR-PROFILE (item 16): the peer sent its micro avatar
    /// (`min:avatar`, WebP ≤ `min_lxmf::MAX_AVATAR_BYTES`). The UI puts it in the
    /// contact card and draws it instead of the initial. Verified-only (SEC-5
    /// strip): otherwise a stranger could replace the contact's photo.
    AvatarReceived {
        /// The peer the avatar belongs to.
        peer_hash: [u8; ADDRESS_LEN],
        /// The avatar image bytes.
        avatar: Vec<u8>,
    },
    /// FT-net4 bug-2/7 (sealed inbound spool, M4): an incoming DM arrived while the
    /// DEK was locked (app backgrounded) and went into the sealed spool. The content is NOT
    /// carried (it arrives in the chat on drain after unlock) — only `source_hash`
    /// for the 'new message [from X]' notification. The FGS (`MinService`) catches
    /// this in the background and posts a content-less notification via the same missed ID
    /// that is cleared on return to the foreground. The real insert into the inbox +
    /// `LxmfReceived` — on `drain_inbound_spool` (unlock).
    BackgroundMessageSpooled {
        /// The sender of the spooled message.
        source_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-leave-wire: the owner received a signal from a member 'I am leaving
    /// roster R'. The sender is verified: `member_source_hash` matches
    /// `hash(member_identity)` of one of `roster_list_members(R)`. node.rs
    /// has already done `roster_remove_member`. The UI updates the members list.
    RosterMemberLeft {
        /// Hex id of the roster.
        roster_id_hex: String,
        /// LXMF address of the member who left.
        member_source_hash: [u8; ADDRESS_LEN],
    },
    /// `ONBOARD-3` join-wire: the owner received a join request from a newcomer via a link,
    /// with the invite signature; it checked it and added the sender as a
    /// member (`roster_join::apply_incoming_roster_join` has already run
    /// `roster_add_member`). A forgery / foreign roster / non-owner event does not
    /// produce anything — silent drop, as for `RosterMemberLeft`. The UI updates the list.
    RosterMemberJoined {
        /// Hex id of the roster.
        roster_id_hex: String,
        /// LXMF address of the member who joined.
        member_source_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-remove-wire: the owner of roster R removed member M. This event
    /// is emitted at a member that was **NOT** removed (another member of the
    /// group). The sender is verified as the owner. node.rs has already done
    /// `roster_remove_member`. The UI updates the list. The branch is reachable with
    /// `ROSTER-REMOVE-NO-FANOUT`: the owner sends the notification not only to the removed
    /// member but also to the remaining members via `roster_list_members`
    /// (see `SendRosterRemove`, e2e `roster_remove_fanout_3node.rs`).
    RosterMemberRemoved {
        /// Hex id of the roster.
        roster_id_hex: String,
        /// Hex identity of the removed member, as the roster stores it.
        member_identity_hex: String,
    },
    /// GROUP-remove-wire: I was removed from roster R. node.rs has run
    /// `roster_delete(R)` locally. The UI closes RosterViewScreen and
    /// hides the roster from the list. The sender is verified as the owner.
    RosterRemovedSelf {
        /// Hex id of the roster we were removed from.
        roster_id_hex: String,
    },
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: a roster owner pushed us an
    /// invite (`min:rost_inv`) instead of a QR code or share link. Emitted
    /// only when the LXMF sender is verified (SEC-5), the owner signature
    /// inside the blob checks out (`min_store::roster_invite::parse_invite`),
    /// the sender is the owner named in the blob, and the roster is not held
    /// yet. The store is NOT mutated: membership appears only after an
    /// explicit `NodeApi::roster_accept(invite_bytes)` from the UI, the same
    /// path as a QR invite (`ONBOARD-3`), including the `SendRosterJoin`
    /// round-trip to the owner.
    RosterInviteReceived {
        /// Hex id of the offered roster.
        roster_id_hex: String,
        /// Roster name from the invite blob.
        name: String,
        /// Roster policy from the invite blob.
        policy: RosterPolicy,
        /// The signed invite blob; pass it unchanged to `NodeApi::roster_accept`.
        invite_bytes: Vec<u8>,
    },
    /// GROUP-FS F4: an MLS group was created locally (either via
    /// `NodeCommand::CreateGroup`, or after a successful
    /// `handle_welcome` from the owner). `group_id` — `Session::group_id_bytes`
    /// (16-32 bytes); `members` — the LXMF dest hashes of the members known at this point
    /// (including us). On the owner after create_group, `members=[me]`
    /// (no invitees); as Welcomes arrive via kp_resp,
    /// additional participants will be reflected in the F11 UI through separate
    /// member-update events (carry).
    ///
    /// F11-S1: `previous_membership` — a sticky flag from `mls_groups`.
    /// `true` ⇒ rejoin (we had left this group earlier; the F9 tombstone
    /// kept the flag); `false` ⇒ fresh join. The owner path is always `false`
    /// (create_group emits a fresh entry). The UI draws a separator
    /// 'new messages from [welcome arrival ts]' when `true`.
    GroupCreated {
        /// MLS group id.
        group_id: Vec<u8>,
        /// LXMF addresses of the members known now, including us.
        members: Vec<[u8; ADDRESS_LEN]>,
        /// `true` if we were a member of this group before (a rejoin).
        previous_membership: bool,
    },
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: a Welcome arrived from someone
    /// no QR pin names, so the node did **not** join. The user is asked, and
    /// this event is the question: it says who actually delivered the
    /// invitation, which group it leads to and whose name it carries.
    ///
    /// `sender` is the SEC-5 verified `source_hash` — `from_parsed` zeroes
    /// `mls_welcome` when the signature does not check out, so an unverified
    /// packet never reaches this path.
    ///
    /// **No notification is raised for this event**, deliberately: the
    /// invitation appears as a row and in a counter, and the notification
    /// stays with invitations accepted by QR. Otherwise a stranger would own
    /// the victim's notification shade for the price of one message.
    ///
    /// Answered by [`NodeCommand::AnswerGroupInvite`]; `GroupCreated` follows
    /// only after a "yes".
    GroupInviteOffered {
        /// Verified LXMF address of whoever delivered the Welcome.
        sender: [u8; ADDRESS_LEN],
        /// MLS group id the Welcome leads to.
        group_id: Vec<u8>,
        /// The owner the Welcome's binding claims.
        owner_dest: [u8; ADDRESS_LEN],
        /// Always `true` here: no pin means nothing ties the address in the
        /// binding to the key beside it, so the UI marks the owner as
        /// unverified and keeps the mark for the life of the group.
        owner_unverified: bool,
        /// How many earlier Welcomes from this sender this question replaced
        /// (`UNPINNED_INVITE_PROMPTS_PER_SENDER` = 1).
        superseded: u32,
    },
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: invitations from senders the
    /// queue has no room for are not shown at all, and this is the one
    /// aggregate line that says so — `count` distinct senders turned away
    /// inside the current window. The senders themselves are told nothing: a
    /// refusal that answered would confirm the address is live.
    GroupInvitesRefused {
        /// Distinct senders turned away in the current window.
        count: u64,
    },
    /// GROUP-FS F4: a pending invite expired by TTL (1h). The owner sent a
    /// kp_req to a future member; no KP response came within the hour (offline /
    /// path miss / refusal). The UI draws 'failed to invite X'.
    GroupMemberInviteFailed {
        /// The group of the invite.
        group_id: Vec<u8>,
        /// LXMF address of the invitee.
        member_source_hash: [u8; ADDRESS_LEN],
        /// A short diagnostic.
        reason: String,
    },
    /// GROUP-FS F5: an incoming group application message was decrypted.
    /// `group_id` identifies the chat in the UI; `sender` = the author's dest
    /// (TASK-208, TASK-317) — the MLS-internal sender verification has already run in
    /// `Session::decrypt`. `plaintext` — the UTF-8 bytes of the message. The UI draws it
    /// in the `group_id` chat from `sender` (the member role is resolved via the roster
    /// in F11).
    GroupMessageReceived {
        /// The group the message belongs to.
        group_id: Vec<u8>,
        /// The author's LXMF address: the dest a binding names for the MLS
        /// sender, never the carrier. `None` while no binding is known
        /// (TASK-317); the UI shows "group member".
        sender: Option<[u8; ADDRESS_LEN]>,
        /// The MLS sender's credential. When a later message of the same
        /// key names its author, the UI names the earlier ones with it.
        sender_key: Vec<u8>,
        /// The decrypted message bytes (UTF-8).
        plaintext: Vec<u8>,
        /// TASK-291: the time the row is stored under in `group_inbox` (the
        /// history's `ts_ms`). A UI that loads history and then receives the
        /// same message as a parked event tells the two apart by it.
        ts_ms: i64,
    },
    /// GROUP-FS F6 S2: a new member was added to an existing group
    /// (owner-side emit after a successful `add_member` + fan-out). The UI
    /// draws 'X added Y'. `new_epoch` — the current epoch after the Commit
    /// (for diagnostics / F9 rejoin distinction).
    GroupMemberAdded {
        /// The group.
        group_id: Vec<u8>,
        /// LXMF address of the added member.
        member_dest_hash: [u8; ADDRESS_LEN],
        /// Group epoch after the Commit.
        new_epoch: u64,
    },
    /// `GROUP-CONTROL-NO-APPLY-ACK`: `member_dest_hash` confirmed (via
    /// `min:group_ack`) that it decrypted and applied the Welcome/Commit we
    /// sent it, at `epoch`. This is the second and last of the two UI
    /// states decided 2026-09-14 — 'Invited' (`GroupMemberAdded`, queued)
    /// → 'In group' (this event), no intermediate state. Subsumes
    /// `GROUP-ADD-MEANS-QUEUED-NOT-JOINED`: `GroupMemberAdded` alone used to
    /// be the only signal and UI read it as "joined", when it only meant
    /// "queued" — this event is the actual join confirmation that was
    /// missing.
    GroupMemberJoinConfirmed {
        /// The group.
        group_id: Vec<u8>,
        /// The member that confirmed.
        member_dest_hash: [u8; ADDRESS_LEN],
        /// The epoch the member applied.
        epoch: u64,
    },
    /// GROUP-FS F6 S2: receiver-side emit after `apply_commit` (an existing
    /// member advanced to the new epoch). The UI draws
    /// 'group membership updated'. In F11 it is resolved into a concrete add/remove event
    /// via a diff with the previous snapshot (F9 carry).
    GroupCommitApplied {
        /// The group.
        group_id: Vec<u8>,
        /// Group epoch after the Commit.
        new_epoch: u64,
    },
    /// GROUP-FS F8 S1: a member was removed from the group (owner-side emit after a
    /// successful `remove_member` + Commit fan-out). The UI draws 'X removed
    /// Y'. `new_epoch` — the current epoch after the Remove-Commit (mirror of
    /// `GroupMemberAdded`). The removed member learns of it via `apply_commit`
    /// (its MLS session becomes inactive — forward secrecy).
    GroupMemberRemoved {
        /// The group.
        group_id: Vec<u8>,
        /// LXMF address of the removed member.
        member_dest_hash: [u8; ADDRESS_LEN],
        /// Group epoch after the Remove-Commit.
        new_epoch: u64,
    },
    /// `GROUP-ADMIN-REMOVE-NO-CRED-MAP`: `RemoveGroupMember` was refused, the group
    /// membership did not change.
    ///
    /// Until this event the refusal existed only as a `warn!` line in the log:
    /// the admin pressed 'remove' and nothing happened, and the UI did not
    /// learn of it — no error, no button rollback. Success goes up as a
    /// `GroupMemberRemoved`, so a refusal must go up too, otherwise the UI cannot
    /// tell 'removing' from 'not going to'.
    ///
    /// `reason` — the text of `GroupRegistryError` (for humans), not a code: decisions
    /// must not be made on it; the cases should be told apart by the error variant on the
    /// Rust side. In practice it is one of three: the target's credential is unknown
    /// (we never invited it), the target is the owner, the target is us (for ourselves there is
    /// `LeaveGroup`).
    GroupMemberRemoveFailed {
        /// The group.
        group_id: Vec<u8>,
        /// The member the removal targeted.
        member_dest_hash: [u8; ADDRESS_LEN],
        /// Refusal text for humans; not for matching.
        reason: String,
    },
    /// TASK-274: a command the app waits on failed in the node. Before this
    /// the failure was a `warn!` line only: the app kept waiting for the
    /// success event (a group chat that never closed after "leave", an
    /// invite dialog that stayed on "generating").
    CommandRefused {
        /// The command and what the app needs to undo its wait.
        command: RefusedCommand,
        /// Refusal text for humans; not for matching.
        reason: String,
    },
    /// GROUP-FS F8 S2: self leave emit after `NodeCommand::LeaveGroup`.
    /// The local group state is dropped (`GroupRegistry.groups.remove` +
    /// `mls_groups.delete`); the UI must remove the chat from the list. After the emit the
    /// group is already unrecoverable locally.
    GroupLeft {
        /// The group we left.
        group_id: Vec<u8>,
    },
    /// GROUP-FS F8 S2: receiver-side emit after an incoming `min:mls_left`
    /// hint from a departing member. The UI draws 'X left the group'.
    /// **NOT Commit handling** — the owner can manually do a
    /// `RemoveGroupMember` to advance the MLS epoch (carry: either an
    /// auto-Commit in the future, or the UI prompts for it).
    ///
    /// `member_identity_hash` = the LXMF `source_hash` (identity level,
    /// not the LXMF delivery dest_hash; mirror of `GroupMessageReceived.sender`).
    /// The UI may either match it via the path_table identity side, or
    /// show the hex prefix as a fallback (carry `[GROUP-id-hash-vs-dest-
    /// hash-naming]` for a general refactor of the mapping).
    GroupMemberLeft {
        /// The group.
        group_id: Vec<u8>,
        /// LXMF source address of the member who left.
        member_identity_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F9 S3: kicked-side emit after an incoming `min:mls_kicked`
    /// hint from the owner. The receiver has already marked `previous_membership=true`
    /// and dropped the local entry. The UI draws 'you were removed from X' and removes the chat
    /// from the active list. After the emit the group is locally tombstoned
    /// (mirror of the self-initiated `GroupLeft`, but initiated by the owner).
    GroupKicked {
        /// The group we were removed from.
        group_id: Vec<u8>,
    },
    /// A member other than the inviter confirmed the group we
    /// joined — a group message or a commit from another leaf. Emitted once;
    /// the UI drops the "only the inviter has confirmed" banner for good.
    GroupLivenessConfirmed {
        /// The group whose liveness was confirmed.
        group_id: Vec<u8>,
    },
    /// TASK-245: what became of one member's copy of a group message. The
    /// message is named by its group and stamp (`msg_ts_ms`, set once at
    /// the first send and carried by every copy); one copy reports more
    /// than once over time — sent, then proven or parked on a node.
    GroupCopyStatus {
        /// The group the message was sent to.
        group_id: Vec<u8>,
        /// The message stamp, Unix milliseconds.
        msg_ts_ms: i64,
        /// The member this copy is for.
        member_dest_hash: [u8; ADDRESS_LEN],
        /// What became of the copy.
        status: GroupCopy,
    },
    /// Emitted for each dest whose role `F` now reads differently after an applied
    /// (own or foreign) commit — a role-registry change, a removal with a cascade, or
    /// a queue it unwound. The UI updates the member's roster badge. `new_role` is the
    /// stable wire byte
    /// ([`crate::roles::Role::to_u8`]): 0=Owner/1=Admin/2=Member. Dropped
    /// (forged / insufficient rights / reserved byte) events never reach here.
    GroupRoleChanged {
        /// The group.
        group_id: Vec<u8>,
        /// The member whose role changed.
        target_dest_hash: [u8; ADDRESS_LEN],
        /// The new role as its wire byte: 0 Owner, 1 Admin, 2 Member.
        new_role: u8,
    },
    /// GROUP-ROLES S7: the snapshot reply to [`NodeCommand::RequestGroupRoles`] —
    /// the authoritative roles of the requested members (`F` over the group state) +
    /// the group's openness. The UI (Android) hydrates per-member badges and computes
    /// affordances via [`crate::roles::can`]. `members`: pairs
    /// (dest_hash, role wire byte 0=Owner/1=Admin/2=Member). Unknown
    /// group ⇒ an empty `members` + `open=false`. Live deltas arrive as
    /// separate [`Self::GroupRoleChanged`].
    GroupRolesSnapshot {
        /// The group asked about.
        group_id: Vec<u8>,
        /// Pairs of member address and role wire byte.
        members: Vec<([u8; ADDRESS_LEN], u8)>,
        /// `true` if a Member may invite; `false` for a closed or unknown group.
        open: bool,
        /// `GROUP-BURST-ANCHOR-FROM-RATCHET-TREE` S5: our own invite-
        /// authorized role right now (wire byte, [`crate::group::session::GroupRegistry::own_invite_role`]).
        /// An admin by record whose certificate has not landed yet reads as
        /// `Member` — UI greys the invite affordance instead of offering one
        /// the node will refuse.
        my_invite_role: u8,
        /// Only the inviter has confirmed the epoch we joined at
        /// ([`GroupRegistry::only_inviter_vouches`]). `false` for an unknown
        /// group.
        ///
        /// [`GroupRegistry::only_inviter_vouches`]: crate::group::session::GroupRegistry::only_inviter_vouches
        only_inviter_vouches: bool,
    },
    /// GROUP-FS F10 S1: ack emit after a successful `BlockGroupMember`.
    /// The UI adds dest_hash to the local blocklist. After an app restart the list is
    /// empty; it is hydrated by [`NodeCommand::RequestGroupBlocklist`]
    /// (FFI `request_group_blocklist`, `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`),
    /// answering with this same event.
    /// `inserted=false` ⇒ the state did not change here: an idempotent repeat or
    /// hydration. The UI adds the address in both cases (Set semantics).
    GroupMemberBlocked {
        /// The group.
        group_id: Vec<u8>,
        /// The blocked address.
        member_dest_hash: [u8; ADDRESS_LEN],
        /// `true` if this call added the block.
        inserted: bool,
    },
    /// GROUP-FS F10 S1: ack emit after `UnblockGroupMember`. Mirror of
    /// [`Self::GroupMemberBlocked`]. `removed=false` ⇒ idempotent (was
    /// already unblocked).
    GroupMemberUnblocked {
        /// The group.
        group_id: Vec<u8>,
        /// The unblocked address.
        member_dest_hash: [u8; ADDRESS_LEN],
        /// `true` if a block was removed.
        removed: bool,
    },
    /// GROUP-FS F10 S2: `AddGroupMember` was rejected because
    /// `member_dest_hash` is in the group's admin block list. UI:
    /// 'cannot invite — the user is blocked in this group'.
    /// Emitted INSTEAD of the `GroupMemberAdded` chain (kp_req is not sent).
    GroupMemberBlockedReject {
        /// The group.
        group_id: Vec<u8>,
        /// The blocked address the add was refused for.
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F10 S4: ack after a successful `GenerateInviteToken`. The UI
    /// builds the QR-URL
    /// `min://invite?gid=<group_id_hex>&inviter=<self_hex>&key=<inviter_key_hex>&token=<token_hex>`
    /// and shows the QR code for off-band transfer.
    ///
    /// `GROUP-FABRICATED-IN-OWNERS-NAME`: `inviter_key` — the Ed25519 key of
    /// THIS node, which is also the GroupInfo signer of its Welcomes. It travels as an event
    /// rather than computed in the UI: Android has no access to these 32 bytes, and
    /// they cannot be derived from the address — the address is their hash.
    InviteTokenGenerated {
        /// The group the token invites to.
        group_id: Vec<u8>,
        /// This node's Ed25519 public key.
        inviter_key: [u8; ED25519_PUB_LEN],
        /// The one-shot invite token.
        token: [u8; 32],
    },
    /// GROUP-FS F10 S4: an incoming `min:qr_invite` from the scanner was validated.
    /// Owner-side emit BEFORE the ordinary AddGroupMember flow (kp_req will be
    /// sent right after). UI: 'X accepted your invite' — logging only.
    /// Emitted ONLY if the token is valid + not expired + the group is known
    /// (an invalid token = silent drop without an event).
    QrInviteAccepted {
        /// The group of the invite.
        group_id: Vec<u8>,
        /// LXMF address of whoever scanned the QR.
        scanner_dest_hash: [u8; ADDRESS_LEN],
    },
    /// `PKT-F10d` **G1**: the progress of mail pulling from a propagation node
    /// (`NodeCommand::SyncPropagation`). A port of `propagation_transfer_state`
    /// (`LXMRouter.PR_*`) to the extent we can actually observe.
    PropagationSyncState {
        /// The current sync state.
        status: PropagationSyncStatus,
    },
    /// `PROP-ACK-MVP`: an announce of a propagation node (the `pn_announce` card) —
    /// separate from the ordinary `AnnounceReceived`, so the UI can build a list
    /// WITHOUT auto-selection: the event only reports 'the node has appeared'; the decision
    /// whether to make it active is up to the user.
    PropagationNodeAnnounced {
        /// The announcing propagation node's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Whether the node accepts mail right now.
        enabled: bool,
        /// PoW cost in bits the node requires for an upload.
        stamp_cost: u32,
        /// Node name for the UI; may be empty.
        name: String,
    },
    /// `CHANNEL-S1`: a channel announced itself with a pointer to its card.
    /// Nothing in it is checked yet: [`NodeCommand::FetchChannelCard`] with
    /// this `card_hash` fetches the card that proves it. Emitted instead of
    /// [`NodeEvent::AnnounceReceived`], a channel is not a contact.
    ChannelAnnounced {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Public or private, as the announce claims.
        kind: crate::channel::card::ChannelKind,
        /// SHA-256 of the card the announce points to.
        card_hash: [u8; 32],
        /// Channel name from the announce; unchecked until the card is verified.
        name: String,
    },
    /// `CHANNEL-S1`: the card of `destination_hash` fetched and verified
    /// ([`crate::channel::card::accept_fetched`]); `card` is its bytes.
    ChannelCardFetched {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// The verified card bytes.
        card: Vec<u8>,
    },
    /// `CHANNEL-S1`: a card fetch ended without a verified card.
    ChannelCardFailed {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Why no verified card came.
        reason: String,
    },
    /// `CHANNEL-S1`: [`NodeCommand::HostChannel`] took the channel; it is
    /// announced from now on.
    ChannelHosted {
        /// The hosted channel's address.
        destination_hash: [u8; ADDRESS_LEN],
    },
    /// `CHANNEL-S1`: [`NodeCommand::HostChannel`] refused the card.
    ChannelHostRefused {
        /// Why the card was refused.
        reason: String,
    },
    /// `CHANNEL-S2`: [`NodeCommand::PublishChannelPost`] stored the post on
    /// the host; `post` is its envelope, the bytes every reader pulls.
    ChannelPostPublished {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Identity hash of the publisher.
        publisher: [u8; ADDRESS_LEN],
        /// The publisher's post number in this channel, counted from 1.
        seq: u64,
        /// The sealed post envelope.
        post: Vec<u8>,
    },
    /// `CHANNEL-S2`: [`NodeCommand::PublishChannelPost`] refused.
    ChannelPostRefused {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Why the post was refused.
        reason: String,
    },
    /// `CHANNEL-S2`: the answer to [`NodeCommand::PullChannelPosts`]. `posts`
    /// verified against the reader's card; `rejected` names why the rest did
    /// not; `more` means the host holds posts past this bundle.
    ChannelPostsPulled {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// The posts that verified.
        posts: Vec<PulledPost>,
        /// One reason per post that did not verify.
        rejected: Vec<String>,
        /// The host holds posts past this bundle.
        more: bool,
    },
    /// `CHANNEL-S2`: a pull ended without a bundle.
    ChannelPullFailed {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Why the pull failed.
        reason: String,
    },
    /// `CHANNEL-S3`: the propagation node `node` took the post
    /// [`NodeCommand::ArchiveChannelPost`] uploaded (or held it already).
    ChannelPostArchived {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Address of the archive node.
        node: [u8; ADDRESS_LEN],
    },
    /// `CHANNEL-S3`: the upload did not reach the archive, or the node
    /// refused it; `reason` says which.
    ChannelArchiveFailed {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Address of the archive node.
        node: [u8; ADDRESS_LEN],
        /// Why the upload failed or was refused.
        reason: String,
    },
    /// `CHANNEL-S4`: the catalog of the propagation node `node`
    /// arrived; `channels` are the ones whose cards verified, each recorded
    /// as found. `rejected` counts the cards that did not.
    ChannelCatalogFetched {
        /// Address of the archive node.
        node: [u8; ADDRESS_LEN],
        /// Addresses of the channels whose cards verified.
        channels: Vec<[u8; ADDRESS_LEN]>,
        /// Number of cards that did not verify.
        rejected: usize,
    },
    /// `CHANNEL-S4`: a catalog fetch ended without a catalog.
    ChannelCatalogFailed {
        /// Address of the archive node.
        node: [u8; ADDRESS_LEN],
        /// Why the fetch failed.
        reason: String,
    },
    /// `CHANNEL-S5`: [`NodeCommand::JoinChannel`] got `keys`
    /// content keys of the private channel; later pulls open its posts.
    ChannelJoined {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Number of content keys received.
        keys: usize,
    },
    /// `CHANNEL-S5`: the join ended without keys — the host refused, or the
    /// answer did not come or did not open.
    ChannelJoinFailed {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Why the join failed.
        reason: String,
    },
    /// `CHANNEL-S5`: a private channel hosted here started a new key, after
    /// a removal or on schedule; `members` remain.
    ChannelKeyRotated {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Number of members who remain.
        members: usize,
    },
    /// `CHANNEL-S5`: [`NodeCommand::RemoveChannelMember`] changed nothing.
    ChannelMemberRemoveFailed {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Why nothing changed.
        reason: String,
    },
    /// `CHANNEL-S8`: distinct readers of a hosted channel in
    /// `week`, over the union of this node's sketch and every sketch fetched
    /// from an archive. Answers [`NodeCommand::CountChannelReaders`].
    ChannelReadersCounted {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Week number: Unix seconds divided by the length of a week.
        week: u32,
        /// Estimated number of distinct readers.
        estimate: u64,
    },
    /// `CHANNEL-S8`: an archive's sketch did not come or did not parse.
    ChannelReadersFailed {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Why the sketch was not used.
        reason: String,
    },
}

/// `CHANNEL-S2`: a pulled post that verified, with the envelope it came in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PulledPost {
    /// The opened and verified post.
    pub post: crate::channel::post::ChannelPost,
    /// The envelope bytes as the host served them.
    pub envelope: Vec<u8>,
}

/// `PKT-F10d` **G1**: state of the client sync with the propagation node.
///
/// **There is intentionally no terminal 'sync complete' here.** The envelope bodies come
/// as separate Resources and appear for the user as ordinary
/// [`NodeEvent::LxmfReceived`]; nobody reports 'everything arrived' on the client node,
/// and inventing such an event would promise an accuracy that does not exist.
/// Only what is listed is observable.
#[derive(Debug, Clone, PartialEq)]
pub enum PropagationSyncStatus {
    /// There is nothing to fetch from: the node is not configured (`propagation.node_dest_hex`),
    /// or the path to it is unknown, or it announced that it does not store mail.
    NoNode {
        /// Which case applies, for humans.
        reason: String,
    },
    /// Bringing up a Link to the node.
    Linking,
    /// The list has been requested (`/get`, LXMF `PR_REQUEST_SENT`).
    Requested,
    /// The node replied: how many were offered in THIS page and how many of them we
    /// asked to be sent.
    ///
    /// `PKT-F10d-G1-SYNC-CAP`: the event is about a page, not the whole sync.
    /// The ceiling [`crate::propagation::sync::MAX_SYNC_IDS`] is the limit of one
    /// node reply; a full page means the queue has not ended there,
    /// and the client **itself** asks for the next one (`Requested` → `Offered` again),
    /// until a page arrives incomplete. The queue depth is observable as the sum of
    /// `wanted` over the pages; there is intentionally no separate 'how many remain' field
    /// on the wire (see [`crate::propagation::sync::MAX_SYNC_ROUNDS`]).
    ///
    /// `available > wanted` means exactly one thing: part of what was offered we already
    /// asked for in this sync (this is how a node looks when it does not advance the page).
    /// It is NOT a sign of the end — pages may keep coming. The end is guaranteed by
    /// `wanted = 0`: there is nothing more to ask for, and the sync is closed.
    Offered {
        /// Messages the node offered in this page.
        available: u32,
        /// How many of them we asked for.
        wanted: u32,
    },
    /// The node refused or the Link did not come up.
    Failed {
        /// Why the sync failed.
        reason: String,
    },
}

/// Send statuses. Transitively: `Queued → Sending → Delivered{Packet} →
/// `Delivered{Lxmf}` (the happy path). `Resolving` — the pathfinder is working;
/// it appears in Phase 3b. `Failed` is the terminal branch.
#[derive(Debug, Clone, PartialEq)]
pub enum SendStatus {
    /// The command is queued (the `outbox` insert is done).
    Queued,
    /// The pathfinder is resolving the path (Phase 3b). Not emitted in 3a.
    Resolving,
    /// The wire bytes are sent to the transport. Waiting for the PROOF.
    Sending,
    /// `PROP-UPLOAD-DELIVERED-ON-TRANSPORT-PROOF`: the propagation node accepted the
    /// envelope for storage (verdict `UploadVerdict::Accepted`).
    ///
    /// **Not `Delivered`, nor a step toward it.** The addressee picks up the envelope with its
    /// own sync, the node deletes the record on delete-on-proof, and until then this
    /// fact does not reach the uploader by construction — there is no back channel. Previously this
    /// row was booked as `Delivered { Lxmf }` on the node's OWN Resource proof, so the
    /// transport-level 'bytes are with me' was passed off as delivery to the addressee.
    StoredOnNode,
    /// `PREKEY-NO-USER-SURFACE`: the direct path did not come together, and the offline leg
    /// could not be assembled — the letter waits for the addressee to return.
    ///
    /// **Not terminal and not an error.** The row stays in the queue and goes out as soon as
    /// the addressee appears or the offline leg is assembled
    /// (`queue_ttl_secs` = 7 days). The status exists because from outside this state was
    /// INDISTINGUISHABLE from 'sending right now': the last event of the row stayed `Queued`,
    /// and `outbox.status` was `in_flight`, i.e. the UI showed an 'in transit' clock
    /// for the same seven days.
    ///
    /// **The reason is intentionally NOT put here.** The five refusals of the offline leg
    /// (`OfflineDecline`) distinguish US, not the user: both 'no node' and
    /// 'no pre-key' mean the same thing to the user — the addressee cannot be reached now.
    /// Measured: an arm without a node (a fresh install's default) and one without a pre-key
    /// give the same bytes from outside. That is exactly why key rotation
    /// (`PREKEY-ROTATION` S3) will add a SIXTH reason to this state rather than
    /// a second status.
    WaitingForPeer,
    /// PROOF received — Packet (Layer-3) or Lxmf (application).
    Delivered {
        /// Which PROOF arrived: Packet or Lxmf.
        kind: ProofKind,
    },
    /// Terminal error (NoPath, exhausted retries, etc.).
    Failed {
        /// Why the send failed.
        reason: String,
    },
}

/// The store key as the app hands it to the node: zeroized on drop and
/// kept out of `Debug`, since [`NodeCommand`] derives it.
#[derive(Clone)]
pub struct Dek(zeroize::Zeroizing<[u8; 32]>);

impl Dek {
    /// The key bytes, for the store that opens with them.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for Dek {
    fn from(bytes: [u8; 32]) -> Self {
        Self(zeroize::Zeroizing::new(bytes))
    }
}

impl std::fmt::Debug for Dek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Dek(<redacted>)")
    }
}

/// Commands coming into `node_loop` from the FFI caller over an `mpsc` channel.
/// Mirrors `NodeEvent` in the other direction. In CLI mode the receiver is `None`.
#[derive(Debug, Clone)]
pub enum NodeCommand {
    /// Send an LXMF message. `send_id` is unique within one instance of
    /// `NodeApi` and is used to correlate `SendReceipt`.
    SendLxmf {
        /// Id that correlates `SendReceipt` events with this send.
        send_id: String,
        /// The recipient's LXMF delivery address.
        recipient_hash: [u8; ADDRESS_LEN],
        /// LXMF title bytes.
        title: Vec<u8>,
        /// LXMF content bytes.
        content: Vec<u8>,
        /// MSGR-EPHEMERAL (E1b): TTL in seconds. `None` = does not expire;
        /// `Some(s)` → `outbox.expires_at_ms = created_at_ms + s*1000`
        /// (from-send, own copy). Set per chat in the UI (E1b-UI).
        ttl_secs: Option<u32>,
        /// MSGR-REPLY R2: quote snippet → LXMF wire `fields[0xFD]
        /// ["min:reply"]` (capped in the codec). `None` = an ordinary message.
        reply_quote: Option<String>,
        /// MSGR-ATTACH R4b: image `(type, bytes)` →
        /// `fields[0x06]`. A small one (fits in the MDU) goes as
        /// opportunistic; a large one → Resource-over-Link (R4b-integ).
        image: Option<(String, Vec<u8>)>,
        /// MSGR-FILE R4b: files `[(filename, bytes), …]` →
        /// `fields[0x05]`.
        files: Vec<(String, Vec<u8>)>,
        /// MSGR-CHANNEL C-S1: `Some(roster_id_hex)` — this SendLxmf
        /// is one fan-out copy of a channel post (one per member).
        /// Goes into LXMF `fields[0xFD]["min:channel"]` = roster_id_hex.
        /// The receiver checks roster_id, validates sender == owner and
        /// emits `ChannelPostReceived` instead of `LxmfReceived` (C-S2).
        /// `None` = an ordinary direct LXMF.
        channel_id_hex: Option<String>,
        /// MSGR-GROUP G-S1: `Some(hex)` — group-policy member→owner relay
        /// (a member sends its post to the owner with rel_from=me; the owner
        /// re-fans it to the others). Paired with `channel_id_hex` (without `min:channel`
        /// rel_from is ignored on receipt). `None` for direct posts.
        rel_from_hex: Option<String>,
    },
    /// MSGR-EDITDEL B4: send an edit-meta-msg to the peer (`target_ts` ⇒ wire ts of
    /// our outbox row; the recipient applies it to its inbox via the B3
    /// dispatcher). In parallel we set edit_content+edit_at_ms on our outbox
    /// (our own copy). `send_id` correlates with SendReceipt.
    SendEdit {
        /// Id that correlates `SendReceipt` events with this send.
        send_id: String,
        /// The peer to send the edit to.
        recipient_hash: [u8; ADDRESS_LEN],
        /// LXMF wire timestamp of our message being edited, Unix seconds.
        target_ts_f64: f64,
        /// The replacement text.
        new_content: String,
    },
    /// MSGR-EDITDEL B4: send a delete-meta-msg to the peer. In parallel
    /// we set deleted_at_ms on our outbox row.
    SendDelete {
        /// Id that correlates `SendReceipt` events with this send.
        send_id: String,
        /// The peer to send the delete to.
        recipient_hash: [u8; ADDRESS_LEN],
        /// LXMF wire timestamp of our message being deleted, Unix seconds.
        target_ts_f64: f64,
    },
    /// SEC-9: APPLOCK lock → zero `Store.dek` in the live `node_loop`.
    /// The reactive path (`handle_incoming_data → inbox_insert`) afterwards
    /// gets `Err(Locked)` and warn+drop — higher-layer LXMF stamps /
    /// propagation re-pull restore it.
    DekLock,
    /// SEC-9: APPLOCK unlock → restore `Store.dek` after a successful
    /// PIN/biometrics. The caller (Kotlin `AppContainer.unlock`) passes the DEK
    /// re-unsealed from the Keystore.
    DekUnlock {
        /// The store key unsealed from the Keystore.
        dek: Dek,
    },
    /// FT-net4 bug-2/7 (sealed inbound spool): the 'Background delivery' privacy toggle.
    /// `true` ⇒ incoming traffic under a locked DEK accumulates in the sealed spool and
    /// arrives on unlock; `false` ⇒ the old hard lock (warn+drop, zero
    /// in-flight buffer on disk). The source of truth is the Android prefs
    /// (`KEY_BACKGROUND_DELIVERY`), re-pushed on every node start and on
    /// each toggle change. The node_loop default is ON; the real read-side effect
    /// only applies under a locked DEK (background), and by then Android has already passed the
    /// value. Intercepted in `node_loop` (mutates the loop-local
    /// `background_delivery`), NOT in `handle_command`. See
    /// `crate::spool` (module doc).
    SetBackgroundDelivery {
        /// `true` spools incoming traffic while the DEK is locked.
        enabled: bool,
    },
    /// MSGR-DELIVERY (SIM-FIND-8): mirror of [`Self::SetBackgroundDelivery`] for
    /// OUTGOING. `true` ⇒ the delivery tick also flushes the queue while the
    /// app is backgrounded: it re-sends the stored MLS ciphertext, the device DEK is
    /// not needed for it. `false` ⇒ retries wait for the app to return (the message
    /// stays 'in transit', the queue TTL does not tick in vain — expiry is also
    /// deferred, so as not to declare 'not delivered' without a last attempt).
    /// The source of truth is the Android prefs, re-pushed on start and on change.
    /// Intercepted in `node_loop`, NOT in `handle_command`.
    SetBackgroundResend {
        /// `true` lets the delivery tick resend while the app is backgrounded.
        enabled: bool,
    },
    /// MSGR-DELIVERY (SIM-FIND-8): a manual retry from the UI ('Retry' on a
    /// 'not delivered' bubble). It revives the EXISTING queue row by `send_id`
    /// instead of a new send — previously the button called the ordinary `send`, so the
    /// message went the opportunistic path, silently losing the secure transport.
    /// Intercepted in `node_loop` (needs the owned Store), NOT in `handle_command`.
    ResendOutbox {
        /// The `send_id` of the queue row to revive.
        send_id: String,
    },
    /// MSGR-PROFILE: update the self status in the live announce `app_data`.
    /// Intercepted in `node_loop` (mirror of [`Self::SetBackgroundDelivery`]) —
    /// mutates the loop-local `profile_status` and rebuilds `announce_app_data`
    /// (`profile::encode(name, status)`); the next announce tick carries the new
    /// status. NOT in `handle_command`. The source of truth is the Android `ProfileStore`;
    /// pushed after node start and when the status is edited.
    SetProfileStatus {
        /// The new status text.
        status: String,
    },
    /// `TRANSPORT-BATTERY-AWARE`: push a fresh Android battery + connectivity
    /// reading into the gentle-relay gate (`min_node::power::PowerState`).
    /// Source: `BatteryManager` + `ConnectivityManager`. Android re-pushes
    /// periodically (see the FFI/Kotlin call site) — a silent channel is what
    /// makes the reading go stale, per `min_node::power`'s fail-closed
    /// design; this command carries no "unknown" variant, only fresh
    /// readings. Intercepted in `node_loop` (mirror `SetBackgroundDelivery`):
    /// mutates loop-local `state.power_state`.
    SetPowerState {
        /// Whether the device is charging.
        charging: bool,
        /// 0..=100.
        battery_percent: u8,
        /// Whether the device is on Wi-Fi.
        on_wifi: bool,
    },
    /// A-S4c2: explicitly initiate a PQXDH→MLS handshake to a peer. A separate
    /// command, not the only entry point: the 1-1 body brings up the session itself
    /// (PQ-BODY-1 P1b); this is a manual/service trigger.
    /// HIT (path known) → direct-Link initiator → BUNDLE_REQUEST over the
    /// Link. Idempotent both ways: a repeat while Pending is a no-op, and while
    /// Established it is also a no-op (an early `return`, with no rekey and no event).
    /// Rotate is opened ONLY by an incoming BUNDLE_REQUEST on an Established
    /// entry; this command cannot trigger it. To force a rebuild of the
    /// session, `ResetRatchet` is needed and then a repeat call.
    /// MISS (path unknown) → PathRequest + `pending_secure_establish`,
    /// resumed by `AnnounceReceived` (not `Failed{no path}`).
    EstablishSecureSession {
        /// The peer's LXMF delivery address.
        dest_hash: [u8; ADDRESS_LEN],
    },
    /// S6-A4c: initiate a pre-Link **PQ transport handshake** to a peer
    /// (X25519 + ML-KEM-1024 hybrid Link session key, fragmented on the
    /// wire). Orthogonal to [`NodeCommand::EstablishSecureSession`] (that one is
    /// in-tunnel PQXDH→MLS; advisor P1-B: they protect DIFFERENT things). `responder_pub64`
    /// = the peer's long-term `x25519‖ed25519` (resolved from the path table/announce);
    /// needed to verify the Ed25519 LinkProof signature. Hard-cutover suite tag `0x02`.
    /// `responder_mldsa_pub` (S8c-6) = the peer's bound ML-DSA-65 pub (1952B), baked
    /// into its dest_hash via S8c; `Some(_)` ⇒ the initiator verifies the ML-DSA signature
    /// of the LP against it (anti PQ-theatre).
    ///
    /// **`LINK-PQ-UPGRADE` §10 (Q2):** the responder side of this handshake is
    /// disabled in the node (`PqDispatch::ResponderDisabled`, counted as
    /// `pq_link_responder_disabled`), so the command no longer establishes a
    /// Link; the code is kept for tests until its removal.
    ///
    /// **`PKT-F4` (decision 2026-07-31): this command has no production callers
    /// and none are planned for v1.** The only sender is `tests/
    /// pq_link_2node_e2e.rs`; there is no command in FFI or Android, and the auto path builds
    /// a classical Link. It is kept as an opt-in path for measurements and as the
    /// only producer of the `responder_mldsa_sig` field in the LinkProof wire format.
    /// Before calling it from the product, read
    /// `docs/memo-pq-link-unwired.md` §3(a): it still needs a pre-auth relay of
    /// fragments (a wire-format change), the return path by `hs_id`, the binding to
    /// `ratchet_registry`, and the degradation policy.
    InitiatePqLink {
        /// The peer to handshake with.
        dest_hash: [u8; ADDRESS_LEN],
        /// The peer's long-term X25519 ‖ Ed25519 public keys.
        responder_pub64: [u8; 64],
        /// The peer's bound ML-DSA-65 public key, when known.
        responder_mldsa_pub: Option<Box<[u8; min_identity::ML_DSA_65_PUB_LEN]>>,
    },
    /// `LINK-PQ-UPGRADE` §9: raise a classical Link to the destination
    /// `dest_hash` (`lxmf.propagation` or `lxmf.delivery`, as `leg` says) and
    /// upgrade it in place. The outcome is
    /// `LinkPqUpgraded` (with `LinkEstablished`) or `LinkPqUpgradeFailed`;
    /// what the Link then carries is the caller's (commit 3). `leg` names the
    /// destination this node acts for, and with it whether M1 carries a peer
    /// claim.
    OpenPqLink {
        /// The destination to raise the Link to.
        dest_hash: [u8; ADDRESS_LEN],
        /// Which destination this node acts for, and which of the peer's it reaches.
        leg: crate::link::pq::PqLeg,
    },
    /// `PROP-PEER-PQ-CHANNEL`: hand `body` to the peer at `dest_hash` over a
    /// post-quantum session, establishing one if there is none
    /// (design `PROP-PEER-SYNC`). Fail-closed: the bytes leave this
    /// node only over an upgraded Link, and a failed upgrade drops them.
    ///
    /// The body is opaque here — what the Link carries is the caller's. The
    /// sync driver (`PROP-PEER-SYNC-DRIVER`) will call the boundary from
    /// inside the loop; this command is the same call from outside it, and
    /// today its only sender is `tests/link_pq_upgrade.rs`.
    SendToPeer {
        /// The peer to hand `body` to.
        dest_hash: [u8; ADDRESS_LEN],
        /// Opaque bytes for the upgraded Link.
        body: Vec<u8>,
    },
    /// ANNOUNCE-A3b: fetch the peer's PQ bundle — bring up a classical Link to
    /// `dest_hash`, request the bundle and, if it matches the address, bind the
    /// PQ keys to the peer's record (`min_node::pq_bundle_session`).
    ///
    /// An explicit command, not an auto-trigger: lazy fetching 'no PQ key ⇒
    /// request it on send' is A4. Until then the only caller is the
    /// tests, and this is deliberate (A3b verifies the mechanism; wiring comes in a separate
    /// slice). A repeat call while a fetch is already running is a no-op.
    /// A peer without known core keys ⇒ `PqBundleFailed{reason}`.
    RequestPqBundle {
        /// The peer whose bundle to fetch.
        dest_hash: [u8; ADDRESS_LEN],
    },
    /// FT-1: proactive bootstrap of the identity exchange when a contact is added
    /// via QR (the QR carries only dest_hash, no public key). It does two things:
    /// (1) an immediate self-announce — so the peer (the QR owner) learns our
    /// public identity and can verify us on incoming traffic (SEC-5 verify);
    /// (2) a PathRequest to `dest_hash` — so we learn the peer's path/identity
    /// (the peer answers with a self-announce, see the own-dest PathRequest handler).
    /// Without the bootstrap, the first message to a QR contact is parked as a MISS until the
    /// next periodic announce tick (or forever, if the tick is out of phase).
    /// Idempotent; lightweight (does NOT bring up a Link).
    ResolveContact {
        /// The contact's LXMF delivery address, from the QR.
        dest_hash: [u8; ADDRESS_LEN],
    },
    /// Contact-delete S2: hard wipe of all per-peer 1:1 state.
    /// node_loop orchestrates: `store.forget_contact(peer_hash)` (inbox/
    /// outbox/known_destinations + proof_index cascade) + `path_table.
    /// remove(peer_hash)` (in-memory path metadata) + `ratchet_registry.
    /// remove(peer_hash)` (running Pending/Established session + link
    /// mapping). `mls_state` is NOT touched (separate ResetRatchet action).
    /// `nonce_journal` is NOT touched (global replay protection). Idempotent.
    /// The Android `ContactStore` (alias/QR/verified) is wiped on the UI side.
    ForgetContact {
        /// The peer whose state to wipe.
        peer_hash: [u8; ADDRESS_LEN],
    },
    /// A-S1 S4a: reset the persisted MLS state for a peer — deletes the row
    /// `mls_state` by `peer_credential_pk` (= the key from `SessionDesyncDetected`).
    /// Idempotent: no row → silent ok. **Does NOT initiate** a new handshake
    /// automatically (the advisor-sanctioned simplicity rule); the UI will call
    /// `EstablishSecureSession` separately if a fresh BUNDLE_REQUEST is needed.
    /// `locked` Store → silent log + drop (mirror of DekLock semantics).
    ResetRatchet {
        /// Key of the `mls_state` row to delete.
        peer_credential_pk: Vec<u8>,
    },
    /// A-S4c2 strict-explicit: send an LXMF over an Established secure
    /// session (MLS app message). If there is no Established session to
    /// `recipient_hash` ⇒ `SendStatus::Failed{reason="no secure session"}`
    /// (NOT a silent fallback to a clear SendLxmf — fail-closed). Auto-routing
    /// lives not here but in `SendLxmf`: PQ-BODY-1 P1b intercepts the 1-1 body
    /// in `node_loop` and brings up the session itself; this command is the path on top of an
    /// already Established session.
    /// **PQ-BODY-1 P1a:** full 1-1 body parity with `SendLxmf` (title/ttl/
    /// reply/image/files) — the secure path builds the same LXMF wire and sends
    /// `encrypt_app` over the Link. **`PKT-F12-mtu-policy`:** a body that does not fit
    /// in a single Link packet goes as a Resource over THE SAME
    /// secure Link — with the same MLS ciphertext, without downgrading the crypto class and
    /// WITHOUT a silent opportunistic fallback (fail-closed holds). The honest `Failed` is
    /// kept for bodies above the Resource ceiling (`MAX_EFFICIENT_SIZE`). `channel_id_hex`/
    /// `rel_from_hex` are NOT supported here — channels are a separate namespace and
    /// remain opportunistic (`SendLxmf`).
    SendLxmfSecure {
        /// Id that correlates `SendReceipt` events with this send.
        send_id: String,
        /// The recipient's LXMF delivery address.
        recipient_hash: [u8; ADDRESS_LEN],
        /// LXMF title bytes.
        title: Vec<u8>,
        /// LXMF content bytes.
        content: Vec<u8>,
        /// MSGR-EPHEMERAL: TTL in seconds (own-copy expiry), mirror of `SendLxmf`.
        ttl_secs: Option<u32>,
        /// MSGR-REPLY: quote snippet → LXMF `fields[0xFD]["min:reply"]`.
        reply_quote: Option<String>,
        /// MSGR-ATTACH: image `(type, bytes)`. A small one → single
        /// Link packet; a large one → `Failed` (carry).
        image: Option<(String, Vec<u8>)>,
        /// MSGR-FILE: files `[(filename, bytes), …]`.
        files: Vec<(String, Vec<u8>)>,
    },
    /// MSGR-READ: send an empty-content LXMF read receipt to the peer.
    /// `read_to_f64` = MAX(lxmf_timestamp_f64) of the incoming from `peer_hash`
    /// (UI-driven via `inbox_max_lxmf_timestamp`). HIT-only — if there is
    /// no path, the receipt is silently dropped (we do not push it into propagation:
    /// the volatile cursor goes stale faster than delivery).
    SendReadReceipt {
        /// The peer to send the receipt to.
        peer_hash: [u8; ADDRESS_LEN],
        /// The read cursor: an LXMF wire timestamp, Unix seconds.
        read_to_f64: f64,
    },
    /// MSGR-REACT: send an emoji reaction to the peer (an empty-content LXMF
    /// meta-msg with `fields[0xFD]={"min:react_t": ts, "min:react_e":
    /// emoji}`). `target_ts_f64` identifies the message by its
    /// lxmf_timestamp_f64. `emoji=""` ⇒ wire-unreact (clear). HIT-only
    /// like SendReadReceipt — reactions are volatile, so they do not go to propagation.
    /// **Local echo** (advisor #2): before the wire send, the dispatcher applies the
    /// reaction to the local store (side=Mine), so the UX updates at once without
    /// waiting for the delivery loop.
    SendReaction {
        /// The peer to send the reaction to.
        peer_hash: [u8; ADDRESS_LEN],
        /// LXMF wire timestamp of the reacted message, Unix seconds.
        target_ts_f64: f64,
        /// The reaction; an empty string clears it.
        emoji: String,
    },
    /// MSGR-TYPING (meta-LXMF): ping the peer with a typing marker. The send-side debounce
    /// (≥5s between sends) is done on the Android side; here it is fire-and-
    /// forget HIT-only — typing is volatile, we do not push it into propagation.
    /// The receiver shows an 8s indicator on receipt.
    SendTyping {
        /// The peer to notify.
        peer_hash: [u8; ADDRESS_LEN],
    },
    /// SCRSEC-2 A (screen policy): send the peer the current policy A
    /// (`min:noss=<no_screenshot>`). HIT-only opportunistic (volatile sync,
    /// not pushed into propagation; a path miss → silent drop). Sent
    /// on opening the chat and when the A toggle flips.
    SendScreenPolicy {
        /// The peer to send the policy to.
        peer_hash: [u8; ADDRESS_LEN],
        /// `true` asks the peer not to allow screenshots of this chat.
        no_screenshot: bool,
        /// FWD-POLICY (item 15): rides in the same packet as `no_screenshot`
        /// — the chat policy is one, and two packets per chat open would be
        /// a cost for nothing.
        no_forward: bool,
    },
    /// SCRSEC-2 notification: tell the peer 'I took a screenshot'
    /// (`min:ss_taken=true`). HIT-only opportunistic (mirror SendTyping).
    SendScreenshotTaken {
        /// The peer to notify.
        peer_hash: [u8; ADDRESS_LEN],
    },
    /// MSGR-PROFILE (item 16): send the peer our micro avatar
    /// (`min:avatar`). HIT-only opportunistic, like all meta: the avatar
    /// is volatile (we send it again on the next chat open), so there is no point
    /// pushing it into propagation. A value longer than `min_lxmf::MAX_AVATAR_BYTES` is not
    /// a case we handle: the sending side must stay within the limit itself.
    SendAvatar {
        /// The peer to send the avatar to.
        peer_hash: [u8; ADDRESS_LEN],
        /// The avatar image bytes.
        avatar: Vec<u8>,
    },
    /// GROUP-leave-wire: send the owner a signal 'I am leaving roster R'.
    /// The caller (Android) has already done `roster_delete(R)` locally — node.rs
    /// here ONLY builds the meta-LXMF and broadcasts it, with no self-mutation.
    /// HIT-only (mirror of SendReadReceipt) — volatile membership sync, we do not
    /// push it into propagation; a path miss → silent drop.
    SendRosterLeave {
        /// LXMF address of the roster owner.
        owner_hash: [u8; ADDRESS_LEN],
        /// Hex id of the roster we leave.
        roster_id_hex: String,
    },
    /// `ONBOARD-3` join-wire: the one who joined via a link asks the owner to add
    /// them to roster R. The caller (`NodeApi::roster_accept`) has already done
    /// `roster_join(R)` locally; here it is only the wire.
    ///
    /// The node takes the owner's address and public key from ITS OWN roster row,
    /// not from `path_table`: the owner's key arrived together with the
    /// link, and gating on the path would take away the only chance to join from
    /// whoever has just scanned the link (`broadcast` does not require a path).
    /// The same reasoning applies to the fan-out of `SendRosterRemove`.
    SendRosterJoin {
        /// Hex id of the roster to join.
        roster_id_hex: String,
        /// The owner's signature from the invite blob, [`min_lxmf::ROSTER_JOIN_SIG_LEN`]
        /// bytes. A `Vec`, not an array: the command crosses the FFI boundary.
        invite_sig: Vec<u8>,
    },
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: owner pushes the signed
    /// invite blob of roster `roster_id_hex` straight to a known contact
    /// `target_dest_hash`, bypassing the out-of-band QR/share. The caller's
    /// store is NOT mutated: membership appears only after the target accepts
    /// and its `SendRosterJoin` round-trips back (the same path as joining
    /// via a link).
    ///
    /// Owner-only, enforced by the node handler. The blob carries the roster
    /// name and policy, so it travels ONLY inside an established secure-MLS
    /// session (`PQ-BODY-1`), never over the opportunistic envelope. Outcome
    /// is reported as [`NodeEvent::SendReceipt`] under `send_id`: `Sending`
    /// once the frame is on the Link, `Failed` when the caller is not the
    /// owner, no secure session is up yet (session establishment is started
    /// then, so a retry can succeed), or the session's Link is down.
    SendRosterInvite {
        /// Id that correlates `SendReceipt` events with this send.
        send_id: String,
        /// The contact to invite.
        target_dest_hash: [u8; ADDRESS_LEN],
        /// Hex id of the roster.
        roster_id_hex: String,
    },
    /// GROUP-remove-wire: the owner sends a signal 'member M was removed from
    /// roster R'. The caller (Android) has already done `roster_remove_member`
    /// locally. There are two notifications and they are independent: to the removed
    /// member (HIT-only, via `path_table`) and a fan-out to the remaining members
    /// via `roster_list_members` (`ROSTER-REMOVE-NO-FANOUT` is closed).
    SendRosterRemove {
        /// LXMF address of the removed member.
        member_hash: [u8; ADDRESS_LEN],
        /// Hex id of the roster.
        roster_id_hex: String,
        /// Hex identity of the removed member, as the roster stores it.
        member_identity_hex: String,
    },
    /// GROUP-FS F4: create an MLS group with ourselves as owner. `name` is a
    /// UI label (NOT a wire field; for now it is stored only in the UI/roster layer
    /// via F11). `initial_members` are the LXMF dest hashes of the invitees;
    /// node_loop generates a pending invite with TTL=1h for each and sends
    /// `min:kp_req` opportunistic HIT-only. No `name` validation — the UI
    /// takes care of non-empty. CAS-persist into `mls_groups`. On success it
    /// emits `GroupCreated{group_id, members=[me]}`.
    CreateGroup {
        /// UI label; not sent on the wire.
        name: String,
        /// LXMF addresses of the invitees.
        initial_members: Vec<[u8; ADDRESS_LEN]>,
    },
    /// GROUP-FS F5: send an application message to the group. node_loop
    /// does the MLS encrypt → fan-out with one LXMF per known
    /// member except ourselves (HIT-only opportunistic, mirror of SendTyping).
    /// A path miss to a specific member = silent drop (epoch desync does not
    /// hurt; a member who sees the next Commit will trigger the
    /// pathfinder itself). `send_id` correlates with SendReceipt for the UI
    /// progress (Sending → Delivered on the first successful wire-out;
    /// per-member ack — F6).
    SendGroupMessage {
        /// Id that correlates `SendReceipt` events with this send.
        send_id: String,
        /// The group to send to.
        group_id: Vec<u8>,
        /// The message bytes before encryption.
        plaintext: Vec<u8>,
    },
    /// GROUP-FS F6 S2: add a new member to an existing MLS group.
    /// The caller (UI) has already checked the policy (owner/admin role); node_loop
    /// registers a pending invite (TTL 1h) and sends `min:kp_req` to
    /// `member_dest_hash` opportunistic HIT-only (mirror F4 CreateGroup
    /// invite path). On the incoming kp_resp — `add_member` + Welcome to the
    /// new member + Commit fan-out to the existing members (HIT-only). UI
    /// progress via `GroupMemberAdded` / `GroupMemberInviteFailed`.
    AddGroupMember {
        /// The group.
        group_id: Vec<u8>,
        /// LXMF address of the member to add.
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F8 S1: remove a member from an existing MLS group.
    /// The target is given by its `dest_hash`; MLS removes by credential ⇒ the operation
    /// depends on `GroupRegistry.dest_hash_map`, which is filled by whoever
    /// invited (plus the owner pair — on joining, from the owner binding).
    /// node_loop does `remove_member_by_identity` → Commit fan-out HIT-only
    /// to the remaining members (mirror of the F6 S2 add path) → save_cas of the new
    /// epoch. The removed member learns of the departure itself via `apply_commit`.
    /// UI progress via `GroupMemberRemoved`, refusal via
    /// [`NodeEvent::GroupMemberRemoveFailed`] (unknown credential of the target /
    /// the target is the owner / the target is ourselves).
    RemoveGroupMember {
        /// The group.
        group_id: Vec<u8>,
        /// LXMF address of the member to remove.
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F8 S2: voluntarily leave the group. node_loop does a
    /// best-effort fan-out of `min:mls_left` to each known remaining member
    /// via path_table (HIT-only opportunistic, mirror of F5), then a local
    /// drop from `GroupRegistry` + delete the row in `mls_groups`, then emits
    /// `NodeEvent::GroupLeft{group_id}`.
    ///
    /// Honest boundary: we do not send a native MLS SelfRemove —
    /// task `GROUP-SELF-REMOVE-NO-PROPOSAL` (the blocker is NOT in openmls:
    /// `leave_group`/`leave_group_via_self_remove` there are public, but
    /// `min-ratchet` has no Proposal handling at all). The fan-out is a UI
    /// hint, not a wire Commit. The remaining members see the leave via the UI hint, but
    /// the MLS epoch advances only with a later `RemoveGroupMember` from the
    /// owner.
    LeaveGroup {
        /// The group to leave.
        group_id: Vec<u8>,
    },
    /// GROUP-FS F10 S1: add `member_dest_hash` to the group's admin block list.
    /// NOT per-node-local: GROUP-ROLES S6c distributes the action as a signed
    /// `min:member_block` and reconciles copies with an LWW register. Effect:
    /// later `min:kp_req` from this dest_hash are silently dropped, and
    /// `AddGroupMember` with this dest_hash → `GroupMemberBlockedReject`.
    /// node_loop signs and sends it (`node/command.rs`, `dispatch_member_block`)
    /// → emits `GroupMemberBlocked`. For an unknown group ⇒
    /// a silent log (MVP without a BlockFailed event).
    BlockGroupMember {
        /// The group.
        group_id: Vec<u8>,
        /// The address to block.
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F10 S1: remove `member_dest_hash` from the admin block list.
    /// Mirror of [`Self::BlockGroupMember`], idempotent. node_loop emits
    /// `GroupMemberUnblocked`.
    UnblockGroupMember {
        /// The group.
        group_id: Vec<u8>,
        /// The address to unblock.
        member_dest_hash: [u8; ADDRESS_LEN],
    },
    /// GROUP-FS F10 S4: generate a 32-byte QR invite token for an existing
    /// group. node_loop calls [`crate::group::session::GroupRegistry::generate_invite_token`]
    /// → emits `InviteTokenGenerated{group_id, token}`. The UI builds the QR-URL
    /// `min://invite?gid=<gid_hex>&inviter=<self_dest_hex>&token=<token_hex>`.
    /// Unknown group ⇒ silent log.
    GenerateInviteToken {
        /// The group to invite to.
        group_id: Vec<u8>,
    },
    /// GROUP-FS F10 S4: scanner-side accept. Sends to `inviter_dest` an
    /// LXMF with `min:qr_invite=token`. The inviter handler validates the token →
    /// triggers AddGroupMember(scanner). The scanner keeps NO state — the
    /// `GroupCreated` event (welcomed path) signals success.
    ///
    /// `GROUP-FABRICATED-IN-OWNERS-NAME`: `inviter_key` and `group_id` are the same
    /// fields as in the QR. The key is checked against the `path_table` slot BEFORE
    /// the token is sent (otherwise it would go to whoever planted the card), and
    /// it is pinned, which `join_welcome` checks against the GroupInfo signer. `group_id`
    /// is never empty: the FFI rejects it.
    AcceptInviteByQr {
        /// LXMF address of the inviter, from the QR.
        inviter_dest_hash: [u8; ADDRESS_LEN],
        /// The inviter's Ed25519 public key, from the QR.
        inviter_key: [u8; ED25519_PUB_LEN],
        /// The group id from the QR.
        group_id: Vec<u8>,
        /// The invite token from the QR.
        token: [u8; 32],
    },
    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the user's answer to a
    /// `GroupInviteOffered` question. `accept = true` joins from the Welcome
    /// held for that sender and emits `GroupCreated`; `accept = false` drops
    /// it and releases the KeyPackage it would have spent, so that a refusal
    /// frees a pool slot exactly as joining does. Either way the sender is
    /// told nothing. No row for `sender` (expired, or already answered) ⇒
    /// silent no-op.
    AnswerGroupInvite {
        /// The `sender` of the `GroupInviteOffered` being answered.
        sender: [u8; ADDRESS_LEN],
        /// `true` joins, `false` declines.
        accept: bool,
    },
    /// GROUP-ROLES S4: an admin action changing a member's role (promote/demote).
    /// node_loop calls
    /// [`crate::group::session::GroupRegistry::change_role`] — GroupContextExtensions
    /// commit with the new role registry — emits `GroupRoleChanged` for each
    /// role that changed (a demoted co-owner takes the admins they granted with them) and
    /// sends the commit to the remaining members with a retry queue, like any
    /// other. A refusal is a warn with no event; a no-op (target already in the role)
    /// is not broadcast. `new_role` = `Role::to_u8` (0=Owner/1=Admin/2=Member).
    ChangeGroupRole {
        /// The group.
        group_id: Vec<u8>,
        /// The member whose role changes.
        target_dest_hash: [u8; ADDRESS_LEN],
        /// The new role as its wire byte: 0 Owner, 1 Admin, 2 Member.
        new_role: u8,
    },
    /// GROUP-ROLES S7: request a snapshot of the group members' roles for UI hydration.
    /// node_loop reads `role_of` for each `dests` element + `openness_of`
    /// and emits [`NodeEvent::GroupRolesSnapshot`]. Command→event (no oneshot:
    /// `NodeCommand` = `Clone`, and a `oneshot::Sender` is not `Clone`). `dests` —
    /// UI-known member dest_hashes; a group unknown to Rust ⇒ an empty snapshot.
    RequestGroupRoles {
        /// The group.
        group_id: Vec<u8>,
        /// Member addresses to report roles for.
        dests: Vec<[u8; ADDRESS_LEN]>,
    },
    /// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: request a snapshot of the group's admin
    /// blocklist for UI hydration. The block map in the UI is live-only and empty at
    /// process start, so after a restart the 'Unblock' item was
    /// hidden while Rust kept blocking.
    ///
    /// The reply is one [`NodeEvent::GroupMemberBlocked`] per blocked member
    /// (`inserted = false`: state unchanged, this is hydration), NOT a separate
    /// snapshot event. The reason is stated directly:
    /// a new `NodeEvent` variant would break the exhaustive `match` in `min-ffi`
    /// and `min-sim`, while the UI side already has an idempotent `GroupMemberBlocked`
    /// handler (Set semantics). A separate snapshot event is a legitimate
    /// improvement of the same pass as the FFI wiring.
    ///
    /// An unknown group ⇒ no events at all.
    RequestGroupBlocklist {
        /// The group whose blocklist to report.
        group_id: Vec<u8>,
    },
    /// `PKT-F10d` **G1**: 'fetch my mail' — a command the client never had at all.
    /// Before it, what was stored on the node left **only by push** on the
    /// recipient's announce, so delivery required the node itself to reach the
    /// recipient — exactly the coincidence whose removal the node is needed for.
    /// That is why the node is needed.
    ///
    /// No arguments: where to go is known from `propagation.node_dest_hex`, and whose
    /// mail to fetch is our own `my_lxmf_dest`. The sync progress arrives as
    /// [`NodeEvent::PropagationSyncState`], and the bodies as ordinary
    /// [`NodeEvent::LxmfReceived`].
    SyncPropagation,
    /// `CHANNEL-S1`: host a channel — announce its `min.channel`
    /// address under `key` and serve `card` (a [`crate::channel::card::sign_card`]
    /// result of the same key) over Links to it. Answered by
    /// [`NodeEvent::ChannelHosted`] or [`NodeEvent::ChannelHostRefused`];
    /// hosting lasts until the node stops.
    HostChannel {
        /// The channel's private identity; the channel is announced under it.
        key: std::sync::Arc<min_identity::PrivateIdentity>,
        /// The signed card to serve.
        card: Vec<u8>,
    },
    /// `CHANNEL-S1`: fetch and verify the card a [`NodeEvent::ChannelAnnounced`]
    /// pointed at. Answered by [`NodeEvent::ChannelCardFetched`] or
    /// [`NodeEvent::ChannelCardFailed`].
    FetchChannelCard {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// SHA-256 of the card the announce pointed to.
        card_hash: [u8; 32],
    },
    /// `CHANNEL-S2`: add a post signed by `publisher` to a channel
    /// hosted here. It is sent to nobody: readers pull it. Answered by
    /// [`NodeEvent::ChannelPostPublished`] or [`NodeEvent::ChannelPostRefused`].
    PublishChannelPost {
        /// The hosted channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// The identity that signs the post; the card must name it.
        publisher: std::sync::Arc<min_identity::PrivateIdentity>,
        /// The post body before sealing.
        body: Vec<u8>,
    },
    /// `CHANNEL-S2`: pull the posts of the channel of `card` (bytes of a
    /// verified card) past `cursor`. Answered by
    /// [`NodeEvent::ChannelPostsPulled`] or [`NodeEvent::ChannelPullFailed`].
    ///
    /// `from`: `CHANNEL-S3` — the `lxmf.propagation` address of a node that
    /// archives the channel; `None` pulls from the host.
    PullChannelPosts {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Bytes of the channel's verified card.
        card: Vec<u8>,
        /// Where to resume; posts past it are pulled.
        cursor: crate::channel::post::Cursor,
        /// Archive node to pull from; `None` pulls from the host.
        from: Option<[u8; ADDRESS_LEN]>,
    },
    /// `CHANNEL-S3`: upload `post` of a channel hosted here to the
    /// archive of the propagation node `node` (its `lxmf.propagation`
    /// address), paying the stamp price the node announced. Answered by
    /// [`NodeEvent::ChannelPostArchived`] or
    /// [`NodeEvent::ChannelArchiveFailed`].
    ArchiveChannelPost {
        /// The hosted channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Address of the archive node.
        node: [u8; ADDRESS_LEN],
        /// The post envelope to upload.
        post: Vec<u8>,
    },
    /// `CHANNEL-S4`: ask the propagation node `node` (its
    /// `lxmf.propagation` address) for the cards of the channels it archives.
    /// Answered by [`NodeEvent::ChannelCatalogFetched`] or
    /// [`NodeEvent::ChannelCatalogFailed`].
    FetchChannelCatalog {
        /// Address of the archive node.
        node: [u8; ADDRESS_LEN],
    },
    /// `CHANNEL-S5`: ask the host of `card`'s private channel for
    /// its content keys as `me`, redeeming `invite` (none: a member asks
    /// again after a rotation). Answered by [`NodeEvent::ChannelJoined`] or
    /// [`NodeEvent::ChannelJoinFailed`].
    JoinChannel {
        /// The channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Bytes of the channel's verified card.
        card: Vec<u8>,
        /// The invite to redeem; `None` when a member asks again.
        invite: Option<Vec<u8>>,
    },
    /// `CHANNEL-S5`: remove the member whose `lxmf.delivery` address is
    /// `member` from a private channel hosted here, and rotate its key.
    /// Answered by [`NodeEvent::ChannelKeyRotated`] or
    /// [`NodeEvent::ChannelMemberRemoveFailed`].
    RemoveChannelMember {
        /// The hosted channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// The member's `lxmf.delivery` address.
        member: [u8; ADDRESS_LEN],
    },
    /// `CHANNEL-S8`: count the readers of a hosted channel this
    /// week. `from`: first fetch the sketch of that archive node (its
    /// `lxmf.propagation` address) and keep it in place of the last one.
    /// Answered by [`NodeEvent::ChannelReadersCounted`] or
    /// [`NodeEvent::ChannelReadersFailed`].
    CountChannelReaders {
        /// The hosted channel's address.
        destination_hash: [u8; ADDRESS_LEN],
        /// Archive node whose sketch to fetch first; `None` counts what is held.
        from: Option<[u8; ADDRESS_LEN]>,
    },
}

/// Result of processing an incoming PROOF packet. `None` means the PROOF was
/// ignored (unknown packet_hash, verify failure, etc.).
#[derive(Debug, Clone)]
pub struct ProofOutcome {
    /// `send_id` of the outgoing outbox row that the PROOF refers to.
    /// `None` for legacy rows added before schema v2.
    pub send_id: Option<String>,
    /// Which PROOF it was: Packet or Lxmf.
    pub kind: ProofKind,
}

/// Result of `handle_incoming_announce`. `Some` — the announce passed verify and
/// was recorded in the `PathTable`/store; `None` — the announce was rejected.
#[derive(Debug, Clone)]
pub struct AnnounceOutcome {
    /// The announcing destination's address; the peer identifier.
    pub destination_hash: [u8; ADDRESS_LEN],
    /// ANNOUNCE-A5: hash of the **verified** identity of the peer — `Some` only if its
    /// PQ bundle is already fetched (A3b/A4). The slim ML-DSA key card does not carry it, and
    /// without it the address is not recomputed: for a core-only identity `hash()` gives a
    /// hash of the core keys of the same width — a non-address the compiler cannot tell apart
    /// (class A1). The peer identifier here is single and always present —
    /// `destination_hash`.
    pub identity_hash: Option<[u8; ADDRESS_LEN]>,
    /// The announce `app_data` as received.
    pub app_data: Vec<u8>,
}

/// Result of `handle_incoming_data`. Contains the PROOF bytes to send back
/// + an optional LXMF outcome (if the payload turned out to be an LXMF message).
#[derive(Debug, Default)]
pub struct DataOutcome {
    /// PROOF packets to send back, as wire bytes.
    pub proofs: Vec<Vec<u8>>,
    /// The LXMF message the payload carried, if any.
    pub lxmf: Option<LxmfOutcome>,
    /// FT-net4 bug-2/7 (M4): the incoming went into the sealed spool (locked DEK, background) —
    /// `Some(source_hash)`. `lxmf` is then suppressed (it arrives on drain), but
    /// node.rs emits a content-less `BackgroundMessageSpooled` ⇒ the FGS notification
    /// 'new message' while the app is in the background. `None` ⇒ it was not spooled.
    pub spooled_sender: Option<[u8; ADDRESS_LEN]>,
    /// ANNOUNCE-A5: the sender is known only as core-only ⇒ its signature cannot be
    /// verified, and the message is NOT accepted (neither a proof nor an inbox row).
    /// `Some((source_hash, lxmf_wire))` — whose PQ bundle to fetch, and the decrypted
    /// LXMF itself, so it can be parsed AGAIN after the bundle is attached.
    ///
    /// The wire is held on purpose: most opportunistic streams (group meta, group app
    /// messages, receipts, reactions) are never repeated — they are sent once. Relying
    /// on a repeat would mean
    /// losing exactly the first message from every new contact, which is
    /// precisely a group invitation.
    pub needs_bundle: Option<([u8; ADDRESS_LEN], Vec<u8>)>,
    /// `IFAC-NO-SEGMENT-DROPS-ARE-UNCOUNTED`: the packet was dropped by the address gate —
    /// addressed to neither our delivery nor our propagation destination.
    ///
    /// A flag rather than a count inside the handler itself: `handle_incoming_data` does not see
    /// the `EventSink` by its signature, and threading it through would mean changing the
    /// `pub` signature and all of its test calls. The gate stays exactly where it is;
    /// only the fact that it fired is surfaced.
    ///
    /// It does NOT cover the early exit for a packet addressed to a link — that is not a gate but
    /// the split of receivers (`handle_incoming_link_data`).
    pub not_our_destination: bool,
    /// `PROP-PEER-SYNC-INSTRUMENT`: a single packet carried an envelope, and the node
    /// parsed it — the ingest outcome. A flag outward for the same reason as
    /// [`Self::not_our_destination`]: the `EventSink` is not visible to the handler.
    pub propagation_ingest: Option<crate::propagation::IngestOutcome>,
    /// TASK-170 §3.3: the packet carried a pair ack (`CONTEXT_PAIR_ACK`).
    /// The node loop matches it against the outbound pairs; no proof went.
    pub pair_ack: Option<Vec<u8>>,
    /// TASK-170 §5: what became of a packet under an inbound pair — opened,
    /// its pair unknown, or its source not the pair's sender.
    pub(crate) pair_envelope: Option<crate::pair::intake::PairCounter>,
}

/// An incoming LXMF message as the node loop handles it: body plus every Min extension field, built
/// by [`Self::from_parsed`].
#[derive(Debug, Clone)]
pub struct LxmfOutcome {
    /// LXMF source address of the sender.
    pub source_hash: [u8; ADDRESS_LEN],
    /// TASK-170 §5 step 1: the dest the sender signed the message for. Kept
    /// in both branches of `from_parsed`: a catch-up is taken only when it
    /// names this node, so a member cannot hand one on to another.
    pub destination_hash: [u8; ADDRESS_LEN],
    /// The sender-set LXMF timestamp, Unix seconds.
    pub timestamp: f64,
    /// LXMF title bytes; empty when unverified.
    pub title: Vec<u8>,
    /// LXMF content bytes; empty when unverified.
    pub content: Vec<u8>,
    /// Whether the sender's signature checked out; `false` strips the body.
    pub verified: bool,
    /// `A5-OPPORTUNISTIC-HOLD-LIMITS`: the sender cannot be verified (unknown, or known
    /// only by core keys) ⇒ the message is NOT accepted; it must be held until the
    /// bundle is attached and then parsed again.
    ///
    /// Pair to [`DataOutcome::needs_bundle`], but without the bytes: on the Resource arm the
    /// original wire stays with the caller, so a second copy of the body is not needed here.
    /// `true` ⇒ this outcome must NOT be passed up: its body is stripped by SEC-5, and the
    /// user would see an empty bubble instead of the message.
    pub needs_bundle: bool,
    /// TASK-282: a verified DM the store refused and the spool did not take
    /// (an error other than `Locked`, or `Locked` with background delivery
    /// off). Nothing kept it, so the caller must neither prove nor
    /// acknowledge it, nor show it: the sender's retry is the copy that
    /// lands.
    pub not_stored: bool,
    /// MSGR-REPLY R2: the decoded quote (`lxmf.reply_quote`).
    pub reply_quote: Option<String>,
    /// MSGR-ATTACH R4b: `lxmf.image` (`fields[0x06]`).
    pub image: Option<(String, Vec<u8>)>,
    /// MSGR-FILE R4b: `lxmf.files` (`fields[0x05]`).
    pub files: Vec<(String, Vec<u8>)>,
    /// MSGR-READ: the read-receipt cursor (`lxmf.read_to`). `Some(ts)` +
    /// empty content+title ⇒ a meta message: node.rs applies
    /// `outbox_mark_read_to`, does NOT emit `LxmfReceived`. Unverified
    /// read receipts are rejected (`from_parsed` zeroes them).
    pub read_to: Option<f64>,
    /// MSGR-DELIVERY: delivery confirmation (`lxmf.delivery_ack`).
    /// `Some(msg_hash)` + empty content+title ⇒ a meta message: node.rs
    /// marks the queue row as delivered, does NOT emit `LxmfReceived`, and does NOT
    /// answer with its own ACK (otherwise a loop). Unverified ACKs are rejected
    /// (`from_parsed` zeroes them — otherwise a forged signature could stop retries,
    /// i.e. silence the delivery).
    /// `msg_hash` of the confirmed message — not an address, 16 bytes.
    pub delivery_ack: Option<[u8; min_lxmf::DELIVERY_ACK_LEN]>,
    /// MSGR-REACT: the reaction reference (`lxmf.reaction`). `Some(ReactionRef)` +
    /// empty content+title ⇒ a meta message: node.rs applies it to the
    /// outbox/inbox via `*_set_reaction(Theirs)`, does NOT emit
    /// `LxmfReceived`. Unverified reactions are rejected (`from_parsed`
    /// zeroes them — protection against spoofing, SEC-5 ripple).
    pub reaction: Option<ReactionRef>,
    /// MSGR-CHANNEL C-S2: `Some(roster_id_hex)` ⇒ this is a fan-out copy of a
    /// channel post. node.rs resolves the roster in the store, validates
    /// `source_hash == hash(roster.owner_identity)` and emits
    /// `ChannelPostReceived` instead of `LxmfReceived`. An unverified
    /// channel marker is rejected (`from_parsed` zeroes it — SEC-5
    /// ripple: forge-protection).
    pub channel_id: Option<String>,
    /// MSGR-EDITDEL B3: edit-meta-msg pair (target_ts, new_content).
    /// `Some(EditRef)` + empty content+title ⇒ the author edits their own
    /// target. node.rs applies it via `inbox_set_edit` and emits
    /// `EditApplied`. Unverified edits are rejected (`from_parsed` zeroes them —
    /// SEC-5: an attacker cannot replace the peer's text in our inbox).
    pub edit_ref: Option<EditRef>,
    /// MSGR-EDITDEL B3: delete-meta-msg (target_ts). `Some(ts)` + empty
    /// content+title ⇒ the author deletes their own target. node.rs applies
    /// `inbox_set_deleted` and emits `DeleteApplied`. Unverified is rejected.
    pub delete_target_ts: Option<f64>,
    /// MSGR-GROUP G-S1: the original author of a group post (if it was an
    /// owner-relay). SEC-5: zeroed when !verified.
    pub relayed_from: Option<String>,
    /// MSGR-TYPING (meta-LXMF): `true` ⇒ this is a typing marker (the sender is typing).
    /// node.rs emits a `TypingReceived` event, NOT inbox_insert. SEC-5:
    /// zeroed when !verified (an attacker cannot forge a typing indication
    /// from a contact).
    pub typing: bool,
    /// GROUP-leave-wire: roster_id_hex (`min:rost_leave`), a member leaves
    /// roster R. node.rs resolves R locally, checks that we are the owner, checks
    /// that sender_hash matches one of the member identities, mutates
    /// `roster_remove_member`, emits `RosterMemberLeft`. SEC-5: zeroed
    /// when !verified (an attacker cannot kick a member out of someone else's group).
    pub roster_leave: Option<String>,
    /// GROUP-remove-wire: the pair `(roster_id_hex, member_identity_hex)`
    /// (`min:rost_rem_r/_m`), owner R excludes member M. node.rs resolves
    /// R, checks sender_hash == hash(owner_identity), and either
    /// `roster_delete(R)` (if M == me, emits RosterRemovedSelf), or
    /// `roster_remove_member` (emits RosterMemberRemoved). SEC-5 strip.
    pub roster_remove: Option<RosterRemoveRef>,
    /// `ONBOARD-3` join-wire: `Some(sig)` (`min:rost_join`) ⇒ the sender
    /// joined via a link and asks the owner to enrol them in the roster named
    /// by the paired `channel_id`. Applies `crate::roster_join`. SEC-5 strip.
    pub roster_join_sig: Option<[u8; min_lxmf::ROSTER_JOIN_SIG_LEN]>,
    /// GROUP-FS F3/F4: `true` ⇒ the peer requested a KeyPackage from us
    /// (`min:kp_req`). node.rs resolves it through the singleton Identity in
    /// GroupRegistry → `Identity::keypackage()` → `build_kp_response`
    /// and replies. SEC-5 strip: unverified ⇒ false (an attacker cannot
    /// make us issue a KP).
    pub kp_request: bool,
    /// GROUP-FS F3/F4: `Some(kp_bytes)` ⇒ the peer answered us with its own
    /// KeyPackage (`min:kp_resp`). node.rs lookup pending-invite state
    /// by source_hash → `Session::add_member(kp_bytes)` → Welcome+merge
    /// commit → sending `build_mls_welcome`. SEC-5 strip: unverified ⇒
    /// None (a forgery from a non-Bob leads to group compromise).
    pub kp_response: Option<Vec<u8>>,
    /// GROUP-FS F4: `Some(welcome_bytes)` ⇒ the owner sends us an MLS Welcome
    /// (`min:mls_welcome`). node.rs `Session::join_from_welcome` →
    /// `mls_group_save` → `NodeEvent::GroupCreated`. SEC-5 strip.
    pub mls_welcome: Option<Vec<u8>>,
    /// GROUP-FS F6: `Some(commit_bytes)` ⇒ the owner/admin sends us an MLS Commit
    /// (`min:mls_commit`). node.rs `Session::apply_commit` → advance the
    /// epoch of the local group. SEC-5 strip: unverified ⇒ `None` (an attacker
    /// cannot force apply_commit with a foreign signature; OpenMLS
    /// internally validates epoch+sender, but the wire layer must NOT
    /// let an unverified payload reach OpenMLS).
    pub mls_commit: Option<Vec<u8>>,
    /// GROUP-FS F5: `Some(GroupMessageRef{group_id, ciphertext})` ⇒
    /// group application message (`min:mls_app_msg`). node.rs looks up the
    /// session in `GroupRegistry` → `Session::decrypt` → emits
    /// `GroupMessageReceived`. SEC-5 strip: unverified ⇒ `None`.
    /// MLS-internal sender authentication (PrivateMessage) gives an
    /// independent verify; LXMF transport-verify here only protects
    /// against swapping the session pointer (group_id): an attacker cannot
    /// drop the group and attach a foreign ciphertext under a missing
    /// signature.
    pub group_msg: Option<min_lxmf::GroupMessageRef>,
    /// GROUP-FS F6 S4: `Some(WelcomeRelayRef{target, welcome})` ⇒
    /// the owner asks us (a current member) to forward `welcome` to
    /// `target`. SEC-5 strip: unverified ⇒ `None` (forgery protection, level 1 —
    /// an attacker must not be able to make us unpack
    /// our address book via the relay). Level 2 — the relay receiver
    /// checks own group membership via peek_group_id inside
    /// welcome_bytes (`apply_commit_for_group` does not fail only if
    /// we know the same group_id).
    pub welcome_relay: Option<min_lxmf::WelcomeRelayRef>,
    /// GROUP-FS F8 S2: `Some(group_id_bytes)` ⇒ the peer sent us a hint
    /// 'X (sender_hash) left the group' (`min:mls_left`). UI hint only —
    /// the receiver does NOT auto-Commit (Proposals in `min-ratchet`
    /// are not handled, see `GROUP-SELF-REMOVE-NO-PROPOSAL`).
    /// node.rs looks up `group_id` → if current member → emit
    /// `GroupMemberLeft`. SEC-5 strip: unverified ⇒ `None` (a forgery from a
    /// non-member is not allowed to act as an auto-trigger for UI hints).
    pub mls_left: Option<Vec<u8>>,
    /// GROUP-FS F9 S3: `Some(group_id_bytes)` ⇒ someone sent
    /// `min:mls_kicked` (the owner sends it to a removed participant). Receiver
    /// (kicked side) marks `previous_membership=true` and drops the
    /// local entry. SEC-5 strip: unverified ⇒ `None` (protection against a forged
    /// 'you were removed' from a non-member).
    pub mls_kicked: Option<Vec<u8>>,
    /// GROUP-FS F10 S4: `Some(32-byte token)` ⇒ the scanner sent
    /// `min:qr_invite` after accepting a QR invite. The inviter handler validates the
    /// token against `GroupRegistry::pending_qr_tokens`; on a match, consume it
    /// (one-shot) + trigger AddGroupMember(source_hash). SEC-5 strip:
    /// unverified ⇒ `None` (protection against a forged 'I accepted your invite').
    pub qr_invite_token: Option<Vec<u8>>,
    /// SCRSEC-2 A: `Some(true/false)` ⇒ the peer sent a screen policy (`min:noss`).
    /// node.rs emits `ScreenPolicyReceived`, NOT inbox_insert. SEC-5 strip:
    /// unverified ⇒ `None` (a forgery must not impose FLAG_SECURE on a foreign client).
    pub noss: Option<bool>,
    /// FWD-POLICY (item 15): `Some(true/false)` ⇒ the peer sent a policy
    /// 'do not take my messages out of the chat' (`min:nofwd`, the same packet as
    /// `noss`). SEC-5 strip: unverified ⇒ `None`.
    pub nofwd: Option<bool>,
    /// MSGR-PROFILE: `Some(bytes)` ⇒ the peer sent a micro-avatar (`min:avatar`).
    /// node.rs emits `AvatarReceived`, NOT inbox_insert. SEC-5 strip:
    /// unverified ⇒ `None` (a forgery must not replace a contact's photo).
    pub avatar: Option<Vec<u8>>,
    /// SCRSEC-2 notification: `true` ⇒ the peer took a screenshot (`min:ss_taken`).
    /// node.rs emits `ScreenshotTaken`, NOT inbox_insert. SEC-5 strip:
    /// unverified ⇒ `false` (a forgery must not attribute a screenshot to the peer).
    pub ss_taken: bool,
    /// GROUP-ROLES S6c: `Some(MemberBlockRef)` ⇒ verified signed
    /// `min:member_block` (admin block/unblock, synced between nodes).
    /// node.rs checks `can(actor, Kick, target)` + hierarchy against the roles
    /// given by `F`, LWW by the signed ts; on success applies, persists and emits
    /// `GroupMemberBlocked`/`GroupMemberUnblocked`, otherwise fail-closed drop.
    /// SEC-5 strip: unverified ⇒ `None`.
    pub member_block: Option<min_lxmf::MemberBlockRef>,
    /// `GROUP-META-EXCEEDS-MTU-ON-SINGLE-PACKET`: `Some(GroupMetaFragRef)` ⇒
    /// verified `min:group_meta_frag` — one fragment of an opaque split of a
    /// larger group-meta message (Welcome/Commit/burst). node.rs
    /// (`handle_incoming_group_meta`) buffers by `(source, blob_id)` and,
    /// once all `total` pieces are collected, restores the original signed wire and
    /// re-runs it through `parse`/`verify`/dispatcher. SEC-5 strip:
    /// unverified ⇒ `None` (otherwise an attacker could feed arbitrary
    /// chunks into the assembly under a foreign source).
    pub group_meta_frag: Option<min_lxmf::GroupMetaFragRef>,
    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: `Some(invite_blob)` ⇒ a roster
    /// owner pushed us an invite (`min:rost_inv`) instead of a QR code or
    /// share link. The blob is self-verifying (owner identity and signature
    /// inside it, `min_store::roster_invite::parse_invite`), and the receive
    /// handler additionally requires the LXMF sender to be that owner. Receipt
    /// never mutates the store: the node emits `RosterInviteReceived` and waits
    /// for an explicit accept from the UI (`NodeApi::roster_accept`), so nobody
    /// can silently plant a roster on us. SEC-5 strip: unverified ⇒ `None`
    /// (mirror `min:qr_invite`).
    pub roster_invite_blob: Option<Vec<u8>>,
    /// `GROUP-CONTROL-NO-APPLY-ACK`: `Some` ⇒ a member confirms it applied
    /// a Welcome/Commit at some epoch (`min:group_ack`), unicast to
    /// whoever delivered it. The receive handler resolves the acker's MLS
    /// credential via `credential_of` and clears only that target's
    /// outstanding retry entry. SEC-5 strip: unverified ⇒ `None` (a forged
    /// ack could otherwise silence a real retry).
    pub group_ack: Option<min_lxmf::GroupAckRef>,
    /// TASK-170 §5: deferred group messages (`lxmf.group_catchup`), sent
    /// in the sender's PQ pair. Unverified is dropped (`from_parsed`).
    pub group_catchup: Option<min_lxmf::GroupCatchup>,
    /// TASK-220: a member names group messages we carried to it that it can
    /// never open (`lxmf.group_nack`). Unverified is dropped (`from_parsed`):
    /// a forged NACK could otherwise pull a resend.
    pub group_nack: Option<min_lxmf::GroupNack>,
    /// MSGR-ATTACH-progress receiver-bar: `Some(rhash_hex)` ⇒ this message
    /// arrived via Resource-over-Link (a large attachment). The UI matches rhash
    /// against `NodeEvent::ResourceReceiveProgress.rhash_hex` to draw the
    /// progress bar on the ChatMsg. `None` ⇒ the opportunistic single-packet path
    /// (a small attachment or text; no progress bar needed).
    pub resource_rhash_hex: Option<String>,
    /// UX-D-3: the packet went through relays (`DataPacket.hops > 0`). The UI
    /// draws a '↔↔' icon on the bubble. Source — the receive-side opportunistic
    /// path; Resource-over-Link is currently always `false`
    /// (task `UX-D-3-resource-via-relay`).
    pub via_relay: bool,
    /// FT-net4 bug-2/7 (Resource-over-Link follow-up): an incoming signed LXMF,
    /// assembled over Resource-over-Link (`ingest_link_lxmf`), went into the sealed
    /// spool because of a locked DEK (background) — `Some(source_hash)`. node.rs then does NOT
    /// emit `LxmfReceived` (it arrives on drain), but sends a content-less
    /// `BackgroundMessageSpooled`. `None` ⇒ it was not spooled (mirror of
    /// `DataOutcome::spooled_sender` for the opportunistic path).
    pub spooled_sender: Option<[u8; ADDRESS_LEN]>,
    /// `PROP-NO-OFFLINE-FOR-ESTABLISHED-PEER`: this message is ALREADY in the
    /// inbox — a second copy arrived (a delivery-tick resend after a lost
    /// ACK, or an offline envelope via a propagation node on top of an already delivered
    /// direct one). No row was added (`inbox_insert_full` → `Ok(None)` on the
    /// UNIQUE index on `msg_hash`), and node.rs does not emit `LxmfReceived` —
    /// otherwise the user would see the message twice.
    ///
    /// **The delivery acknowledgement must still be sent:** a sender cannot tell
    /// silence from loss and will keep retrying until the queue TTL.
    pub duplicate: bool,
}

impl LxmfOutcome {
    /// SEC-5: the only place that builds an `LxmfOutcome` from a parsed
    /// `LxmfMessage`. With `verified=false` the plaintext fields (content/title/
    /// reply_quote/image/files) are NOT passed up to the caller — protection
    /// against content injection purportedly from a contact (an active MITM before the
    /// announce is encrypted). Only metadata (source_hash/timestamp/
    /// verified) is kept — the caller sees 'arrived unverified from X' but not its body.
    pub fn from_parsed(lxmf: min_lxmf::LxmfMessage, verified: bool) -> Self {
        if verified {
            Self {
                source_hash: lxmf.source_hash,
                destination_hash: lxmf.destination_hash,
                timestamp: lxmf.timestamp,
                title: lxmf.title,
                content: lxmf.content,
                verified: true,
                needs_bundle: false,
                not_stored: false,
                reply_quote: lxmf.reply_quote,
                image: lxmf.image,
                files: lxmf.files,
                read_to: lxmf.read_to,
                delivery_ack: lxmf.delivery_ack,
                reaction: lxmf.reaction,
                channel_id: lxmf.channel_id,
                edit_ref: lxmf.edit_ref,
                delete_target_ts: lxmf.delete_target_ts,
                relayed_from: lxmf.relayed_from,
                typing: lxmf.typing,
                roster_leave: lxmf.roster_leave,
                roster_remove: lxmf.roster_remove,
                roster_join_sig: lxmf.roster_join_sig,
                kp_request: lxmf.kp_request,
                kp_response: lxmf.kp_response,
                mls_welcome: lxmf.mls_welcome,
                mls_commit: lxmf.mls_commit,
                group_msg: lxmf.group_msg,
                welcome_relay: lxmf.welcome_relay,
                mls_left: lxmf.mls_left,
                mls_kicked: lxmf.mls_kicked,
                qr_invite_token: lxmf.qr_invite_token,
                noss: lxmf.noss,
                nofwd: lxmf.nofwd,
                avatar: lxmf.avatar,
                ss_taken: lxmf.ss_taken,
                member_block: lxmf.member_block,
                group_meta_frag: lxmf.group_meta_frag,
                roster_invite_blob: lxmf.roster_invite_blob,
                group_ack: lxmf.group_ack,
                group_catchup: lxmf.group_catchup,
                group_nack: lxmf.group_nack,
                resource_rhash_hex: None,
                via_relay: false,
                spooled_sender: None,
                duplicate: false,
            }
        } else {
            Self {
                source_hash: lxmf.source_hash,
                destination_hash: lxmf.destination_hash,
                timestamp: lxmf.timestamp,
                title: Vec::new(),
                content: Vec::new(),
                verified: false,
                needs_bundle: false,
                not_stored: false,
                reply_quote: None,
                image: None,
                files: Vec::new(),
                read_to: None,
                delivery_ack: None,
                reaction: None,
                channel_id: None,
                edit_ref: None,
                delete_target_ts: None,
                relayed_from: None,
                typing: false,
                roster_leave: None,
                roster_remove: None,
                roster_join_sig: None,
                kp_request: false,
                kp_response: None,
                mls_welcome: None,
                mls_commit: None,
                group_msg: None,
                welcome_relay: None,
                mls_left: None,
                mls_kicked: None,
                qr_invite_token: None,
                noss: None,
                nofwd: None,
                avatar: None,
                ss_taken: false,
                member_block: None,
                group_meta_frag: None,
                roster_invite_blob: None,
                group_ack: None,
                group_catchup: None,
                group_nack: None,
                resource_rhash_hex: None,
                via_relay: false,
                spooled_sender: None,
                duplicate: false,
            }
        }
    }
}

/// Result of `handle_incoming_link_request`. `Some` — the link is registered
/// in the LinkRegistry; `None` — the LR is not for our destination, skipped.
#[derive(Debug, Clone)]
pub struct LinkOutcome {
    /// Id of the registered Link.
    pub link_id: [u8; 16],
    /// Our side of the Link.
    pub role: LinkRole,
    /// `LINK-COUNT-UNCAPPED`: a session evicted by the cap on unsolicited Links
    /// to make room for this one. `None` — there was room.
    ///
    /// Returned outward because a dead Link's companions (`resource_links`,
    /// `bundle_served`, `sync_links`, the ratchet binding) can only be cleared by
    /// `node_loop` — it owns them. A cap on the registry without this cleanup
    /// would be useless: the maps would keep growing.
    pub evicted_link_id: Option<[u8; 16]>,
}
