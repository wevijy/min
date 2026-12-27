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
mod outcome;
pub use outcome::*;
mod command;
pub use command::*;
mod send_fail;
pub use send_fail::SendFailReason;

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
        /// TASK-406: relays this copy passed through, as it arrived; `0` =
        /// heard from the announcer itself. Every relay and every path answer
        /// from a table adds one (`relay::prepare_relayed_announce`). Not
        /// signed, so it says how the copy came, not who may be trusted.
        hops: u8,
        /// TASK-406: the neighbour the copy came from. With `hops == 0` it
        /// is the announcer's own link, so its `PeerDisconnected` ends the
        /// peer's presence on Nearby.
        from: PeerAddr,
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
        /// TASK-433: the message this one replies to, keyed as this device
        /// keys it. When set, `reply_quote` is this device's copy of the
        /// target, and `None` there means the target is gone (erased or
        /// never received), not that this is no reply.
        reply_to: Option<min_store::reply::ReplyTo>,
        /// MSGR-ATTACH R4b: image from `fields[0x06]`
        /// `(type, bytes)` (LXMF reserved FIELD_IMAGE). `None` if absent.
        image: Option<(String, Vec<u8>)>,
        /// MSGR-FILE R4b: attachments `fields[0x05]`
        /// `[(filename, bytes), …]` (LXMF FIELD_FILE_ATTACHMENTS).
        files: Vec<(String, Vec<u8>)>,
        /// TASK-332: the file this message refers to, recorded in `files`;
        /// its content is pulled separately. `None` when there is none.
        file_id: Option<[u8; min_lxmf::FILE_REF_ID_LEN]>,
        /// TASK-468: the name of the file `file_id` refers to, as the files
        /// store records it; `None` when there is no reference.
        file_name: Option<String>,
        /// TASK-332: the one entry of `files` is a voice note, as the
        /// sender marked it.
        voice: bool,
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
        /// TASK-511: Unix ms the inbox row is stored under (`received_at_ms`),
        /// so a UI handed the event late still shows when it came.
        received_at_ms: i64,
        /// TASK-700: how many attachments the sender attached and the parse
        /// did not return (`LxmfMessage::attachments_dropped`: past the
        /// receive cap, or malformed). The bubble of a message with no text
        /// says the attachment did not come, not "needs a newer version".
        /// Live only: the inbox row does not keep it, and a message that
        /// waited in the spool comes with `0`.
        attachments_dropped: u32,
        /// TASK-812: how the packet that delivered it reached the node, as
        /// the inbox row records it; `None` when not known (a message that
        /// waited in the spool, or a hold released later).
        arrival: Option<min_store::inbox::Arrival>,
        /// TASK-892: the sender set a time to live, so this copy is erased.
        disappears: bool,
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
        /// TASK-511: Unix ms the `roster_posts` row is stored under.
        received_at_ms: i64,
    },
    /// MSGR-EDITDEL B3: an incoming edit was applied to an inbox row (the peer
    /// edited its previously sent message). The UI updates the text
    /// in the Bubble and draws an '(edited)' label. `count` = the number of updated
    /// rows, never 0: an edit that changed no row (older than the applied one,
    /// deleted message, or held until its message comes) is not told (TASK-541).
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
    /// TASK-417: the peer asked to delete a message of its chat and it is
    /// erased here; the UI drops the bubble, leaving no trace. `count` 0 =
    /// the store is locked and erases it at the unlock. A request for a
    /// message that is not here (its tombstone keeps it out if it comes) is
    /// not told (TASK-551).
    DeleteApplied {
        /// The peer that sent the request.
        peer_hash: [u8; ADDRESS_LEN],
        /// LXMF wire timestamp of the deleted message, Unix seconds.
        target_ts_f64: f64,
        /// Local time the delete was applied, Unix milliseconds.
        deleted_at_ms: i64,
        /// Number of rows erased.
        count: u64,
        /// The message was ours (sent to the peer), not the peer's.
        mine: bool,
    },
    /// TASK-520: a received disappearing message ran out its timer and the
    /// ephemeral sweep erased it; the UI takes its text out of the
    /// notification. Ours expire silently: they were never a missed one.
    MessageExpired {
        /// The sender of the expired message.
        peer_hash: [u8; ADDRESS_LEN],
        /// LXMF wire timestamp of the expired message, Unix seconds.
        target_ts_f64: f64,
    },
    /// A peer connected to the transport.
    PeerConnected {
        /// Transport address of the peer.
        addr: PeerAddr,
    },
    /// TASK-593: the direct neighbour at `addr` is the contact `peer`, as
    /// their exchange of tags showed (`node::nearby`). Once per connection
    /// and contact; the connection's `PeerDisconnected` ends it.
    ContactNearby {
        /// The contact's address.
        peer: [u8; ADDRESS_LEN],
        /// Transport address of the neighbour.
        addr: PeerAddr,
    },
    /// TASK-854: the direct neighbour at `addr`, marked as the contact
    /// `peer` on this connection, no longer shows it: the exchange ran again
    /// after the pairs changed (a delete or block on either side) and found
    /// no tag of the pair. The connection stays.
    ContactNotNearby {
        /// The contact's address.
        peer: [u8; ADDRESS_LEN],
        /// Transport address of the neighbour.
        addr: PeerAddr,
    },
    /// TASK-871: the clock of the contact `peer` is `off_secs` seconds ahead
    /// of this node's (behind, when negative). Told each time the contact
    /// shows its clock and the two differ by
    /// [`crate::rendezvous::CLOCK_OFF_TOLD_SECS`] or more, and once when they
    /// no longer do. Which of the two is wrong is not known here.
    ContactClock {
        /// The contact's address.
        peer: [u8; ADDRESS_LEN],
        /// The contact's clock minus this node's, seconds.
        off_secs: i64,
    },
    /// TASK-657: this node's visible window is open: its temporary address
    /// and the code the screen shows, until `until_unix_ms`.
    VisibleWindow {
        /// The temporary address.
        dest: [u8; ADDRESS_LEN],
        /// The code its neighbours see.
        code: String,
        /// When the window ends, wall clock.
        until_unix_ms: u64,
    },
    /// TASK-657: the visible window ended — its time was over, or it was
    /// turned off; the temporary identity is gone.
    VisibleWindowEnded,
    /// TASK-657: the direct neighbour at `addr` is visible: someone next to
    /// this node can be met, under a temporary address and a code, for
    /// `minutes_left` more. Its `PeerDisconnected` ends it.
    VisibleNearby {
        /// Transport address of the neighbour.
        addr: PeerAddr,
        /// Its temporary address.
        dest: [u8; ADDRESS_LEN],
        /// The code its screen shows.
        code: String,
        /// Minutes its window has left, as it said.
        minutes_left: u8,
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
    /// TASK-595: the contact card this node took `peer` from was used by
    /// somebody else first. The card's owner said so itself, on a Link whose
    /// upgrade proved it; the pair's secret finds nobody, and only a new
    /// card of `peer` mends it. Raised once per pair and secret.
    ContactCardTaken {
        /// The contact, by its identity address.
        peer: [u8; ADDRESS_LEN],
    },
    /// TASK-581: `peer`, no contact of this node, took one of its cards and
    /// proved itself: a request for a conversation. Until
    /// `NodeCommand::AcceptContactRequest` the node downloads none of its
    /// files without a tap; the app keeps its messages out of the chat list
    /// and sends no read receipt. Raised once, when the pair is born.
    ContactRequest {
        /// Who asks, by its identity address.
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
    /// TASK-574: the Link an established session rode died; the session
    /// waits for the next one. With [`Self::SecureSessionEstablished`] it
    /// tells the app whether the peer is on a live Link now.
    SecureSessionDetached {
        /// The peer's LXMF delivery address.
        dest_hash: [u8; ADDRESS_LEN],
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
        /// The peer's address, so the prompt names the contact (TASK-556).
        peer_hash: [u8; ADDRESS_LEN],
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
    /// TASK-333: where a file this node pulls stands. Keyed by the file id
    /// the message's `LxmfReceived.file_id` named.
    FileTransfer {
        /// The file pulled.
        file_id: [u8; min_crypto::file_seal::FILE_ID_LEN],
        /// Where its pull stands.
        status: FileTransferStatus,
    },
    /// TASK-334: the recipient of a file this node sent asked for its next
    /// segment, so it holds `received` of `size` bytes. Derived from the
    /// request, nothing extra on the wire. TASK-669: told also as the
    /// segment crosses, from the requests for its windows, at the
    /// recipient's own cadence (`file_pull::PROGRESS_EVERY`) and always at
    /// the segment's last window.
    FilePeerProgress {
        /// The file this node sent.
        file_id: [u8; min_crypto::file_seal::FILE_ID_LEN],
        /// Who pulls it: the address the Link proved.
        peer: [u8; ADDRESS_LEN],
        /// Plaintext bytes the recipient holds, verified on its side.
        received: u64,
        /// Plaintext size of the file.
        size: u64,
    },
    /// TASK-338: the recipient of a file this node sent said it has it
    /// whole (`min:file_got`, signed, from the address the file went to).
    /// The copy here is no longer held for that peer.
    FileDownloadedByPeer {
        /// The file this node sent.
        file_id: [u8; min_crypto::file_seal::FILE_ID_LEN],
        /// The recipient.
        peer: [u8; ADDRESS_LEN],
    },
    /// TASK-666: the answer to each power push (`NodeCommand::SetPowerState`):
    /// what this node relayed onto TCP peers over a metered network on the
    /// device's local day, against the user's daily budget. The device keeps
    /// it across node restarts and hands it back with the next push.
    RelayMeteredToday {
        /// The device's local date, days since 1970-01-01.
        local_day: u32,
        /// Bytes of other people's traffic relayed over a metered network.
        bytes: u64,
    },
    /// TASK-492 (3): the keep-files period dropped the content of `files`
    /// files on the GC tick. The rows stay as "dropped"; a "downloaded"
    /// the UI holds from a live event no longer stands.
    FilesDropped {
        /// Files whose content went.
        files: u64,
        /// Their plaintext bytes.
        bytes: u64,
    },
    /// TASK-336: where the upload of a file this node sent to the
    /// propagation node stands.
    FileUpload {
        /// The file this node sent.
        file_id: [u8; min_crypto::file_seal::FILE_ID_LEN],
        /// Where the upload stands.
        status: FileUploadStatus,
    },
    /// MSGR-READ: an incoming read receipt was applied — the UI should mark the
    /// outbox messages to `peer_hash` with `lxmf_timestamp_f64 <= read_to_f64`
    /// as read (✓✓ blue). `count` = the number of marked rows, never 0: a
    /// receipt that marked none (re-mark or no match) is not told (TASK-541).
    ReadReceiptApplied {
        /// The peer that read our messages.
        peer_hash: [u8; ADDRESS_LEN],
        /// The read cursor: an LXMF wire timestamp, Unix seconds.
        read_to_f64: f64,
        /// Number of outbox rows marked read.
        count: u64,
    },
    /// TASK-426: an incoming "heard" receipt was applied — the UI clears the
    /// dot on our voice notes to `peer_hash` whose LXMF stamp is in `heard`.
    /// `count` = the rows newly marked, never 0: a receipt that marked none
    /// (all marked before, or none is a voice of ours) is not told (TASK-551).
    HeardReceiptApplied {
        /// The peer that started our voice notes.
        peer_hash: [u8; ADDRESS_LEN],
        /// The LXMF stamps of the voice notes it started, Unix seconds.
        heard: Vec<f64>,
        /// Number of outbox rows marked heard.
        count: u64,
    },
    /// MSGR-REACT (fresh-outbox-ts fix): emitted right after
    /// The `outbox_set_lxmf_timestamp` setter — tells the UI the Rust-exact wire
    /// timestamp of a freshly sent outbox row (the UI itself does not know it; its
    /// System.currentTimeMillis() ≠ Rust SystemTime::now() by milliseconds). The UI patches
    /// `ChatMsg.lxmfTimestampF64` by send_id — after this React (my own self-react and
    /// peer→mine) works live without a restart. Emitted where the outbox row
    /// is laid down: a channel post (HIT and MISS) and every secure 1:1 send
    /// (TASK-419), queued or immediate; send_id is always in scope.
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
        /// Number of rows updated; 0 means the target was not found. Only
        /// our own reaction is told with 0: the peer's is not (TASK-532).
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
    /// TASK-402: a contact's full profile photo arrived over the pair, the
    /// version it told (`min:photo`); empty when the contact removed it.
    /// The app keeps it in its sealed files and shows it over the
    /// micro-avatar.
    ContactPhoto {
        /// The contact the photo belongs to.
        peer_hash: [u8; ADDRESS_LEN],
        /// The photo's bytes (JPEG or WebP, at most
        /// `min_lxmf::MAX_PHOTO_BYTES`); empty: removed.
        photo: Vec<u8>,
    },
    /// TASK-830: a contact's large profile photo, asked for by
    /// `NodeCommand::WantContactPhotoLarge`, of the full photo's `version`
    /// the app holds. The app keeps it beside that photo and opens it full
    /// screen in its place.
    ContactPhotoLarge {
        /// The contact the photo belongs to.
        peer_hash: [u8; ADDRESS_LEN],
        /// The version of the full photo it was cut with.
        version: [u8; min_lxmf::PHOTO_HASH_LEN],
        /// The photo's bytes (JPEG or WebP, at most
        /// `min_lxmf::MAX_LARGE_PHOTO_BYTES`).
        photo: Vec<u8>,
    },
    /// TASK-619: the peer sent its profile over the pair (`min:profile`) —
    /// the name and status it calls itself by, in place of the announce
    /// that carried them before (TASK-592). Verified-only (SEC-5 strip).
    /// The UI keeps the latest by `sent_at`: a profile can arrive late.
    ProfileReceived {
        /// The peer the profile belongs to.
        peer_hash: [u8; ADDRESS_LEN],
        /// Its name; may be empty.
        name: String,
        /// Its status; empty when it set none.
        status: String,
        /// The signed LXMF timestamp of the profile message, seconds.
        sent_at: f64,
    },
    /// TASK-361 (pair report): the peer asks for a bug report of our chat
    /// (`min:diag_pair`), keyed by `code` so its report and ours name each
    /// node alike. The UI asks the user. Verified-only (SEC-5 strip).
    DiagPairRequested {
        /// The peer asking.
        peer_hash: [u8; ADDRESS_LEN],
        /// The pair code.
        code: [u8; min_lxmf::DIAG_PAIR_CODE_LEN],
    },
    /// TASK-835: this node's pair bug-report request to `peer_hash` found no
    /// path and waits for one, as a message does.
    DiagPairWaiting {
        /// The peer asked.
        peer_hash: [u8; ADDRESS_LEN],
    },
    /// TASK-835: a request that waited ([`Self::DiagPairWaiting`]) went to
    /// `peer_hash` once a path was there.
    DiagPairSent {
        /// The peer asked.
        peer_hash: [u8; ADDRESS_LEN],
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
        /// The publisher's post number in this channel: rises with every
        /// post, never below the wall clock in ms (TASK-405).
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

/// TASK-336: where the upload of a sent file to the propagation node
/// stands (`NodeEvent::FileUpload`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// The node would not take it; the recipient pulls from this device.
    Refused,
    /// Stopped: by the user, or because the recipient pulls directly.
    Cancelled,
}

/// TASK-333: the states of a pull the UI shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileTransferStatus {
    /// The pull runs: `received` of `size` plaintext bytes are here;
    /// `eta_secs` from the rate measured on this Link. Told after each
    /// segment written (bytes on disk, verified) and, TASK-420, at most once
    /// a second while a segment crosses (bytes of the segment in flight
    /// counted, not yet verified).
    Progress {
        /// Plaintext bytes held and arriving.
        received: u64,
        /// Plaintext size of the file.
        size: u64,
        /// Seconds to the end at the measured rate; `None` before a rate.
        eta_secs: Option<u64>,
    },
    /// TASK-420: a try starts: a Link to the source is raised, or the chat
    /// Link is taken, and nothing of it has crossed yet. Told at every try —
    /// the tap's, the automatic download's and each retry after
    /// [`Self::Waiting`] — so neither the tap nor the retry is silent; and
    /// at a tap on a pull still running, until its next [`Self::Progress`].
    Connecting {
        /// Plaintext bytes already on disk, verified.
        received: u64,
        /// Plaintext size of the file.
        size: u64,
    },
    /// TASK-420: the pull may run but waits for a free slot: the most pulls
    /// that run at once already do (`MAX_PULLS`). It starts by itself, with
    /// [`Self::Connecting`], when one ends.
    Queued {
        /// Plaintext bytes already on disk, verified.
        received: u64,
        /// Plaintext size of the file.
        size: u64,
    },
    /// Over the auto-download threshold: waits for a tap
    /// (`NodeCommand::FileDownload`).
    AskToDownload,
    /// The measured rate makes it slow: waits for "continue"
    /// (`NodeCommand::FileDownload { accept_slow: true }`).
    AskSlow {
        /// Seconds to the end at the measured rate.
        eta_secs: u64,
    },
    /// TASK-420: this try did not reach the source, or its Link broke or
    /// went silent; the pull tries again by itself. Still downloading: no
    /// tap is needed, and the bytes held stay.
    Waiting {
        /// Seconds until the next try.
        retry_in_secs: u64,
    },
    /// The pull will not go on.
    Refused {
        /// Why.
        reason: FileRefusal,
    },
    /// Every segment verified: the file reads.
    Done,
}

/// TASK-333: why a pull will not go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileRefusal {
    /// Over this device's download limit.
    OverLimit,
    /// The sender does not serve it to this node.
    NotServed,
    /// What the sender served did not open under the message's key.
    Corrupt,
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
        /// Why the send failed (TASK-728: named, never free text).
        reason: SendFailReason,
    },
}
