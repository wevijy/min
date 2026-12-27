// SPDX-License-Identifier: Apache-2.0
//! What the node decodes from one incoming packet: the outcomes of a
//! PROOF, an ANNOUNCE, a DATA packet, an LXMF message and a Link request.
//! Moved out of `events.rs` verbatim (TASK-322), which re-exports them.

use super::*;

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
    /// TASK-343: a verified copy of an announce already accepted (the same
    /// card heard over a second interface). Nothing was recorded for it; the
    /// receiver acts on it only where a copy carries news of its own.
    pub repeat: bool,
    /// TASK-385: how long the path to this destination had gone without an
    /// announce before this one; `None` when there was no path to it.
    pub silent_for: Option<std::time::Duration>,
    /// TASK-625: the path table took this copy — the neighbour it came from
    /// is now our next hop to the address.
    pub path_written: bool,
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
    /// TASK-695: the packet named one of the node's addresses on a context
    /// the single-packet path does not read (a newer build's packet); it was
    /// refused before the open. The byte is given.
    pub unknown_context: Option<u8>,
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
    /// TASK-433: the message this one replies to (`lxmf.reply_to`).
    pub reply_to: Option<min_lxmf::ReplyTarget>,
    /// MSGR-ATTACH R4b: `lxmf.image` (`fields[0x06]`).
    pub image: Option<(String, Vec<u8>)>,
    /// MSGR-FILE R4b: `lxmf.files` (`fields[0x05]`).
    pub files: Vec<(String, Vec<u8>)>,
    /// TASK-332: the file this message refers to (`min:file`), as the
    /// receive path recorded it in `files`; set by the caller after the
    /// write. `None` when there is none, or the store refused it.
    pub file_id: Option<[u8; min_lxmf::FILE_REF_ID_LEN]>,
    /// TASK-332: the one entry of `files` is a voice note (`min:voice`).
    pub voice: bool,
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
    /// TASK-338: "downloaded" (`lxmf.file_got`), a meta message: the sender
    /// of the file stops holding it for this peer. Unverified ones are
    /// rejected (`from_parsed` zeroes them): an unsigned claim would let
    /// anyone make the sender drop a file its recipient still needs.
    pub file_got: Option<[u8; min_lxmf::FILE_REF_ID_LEN]>,
    /// TASK-426: "heard" (`lxmf.heard`), a meta message: our voice notes
    /// with these LXMF stamps were started by the peer. Unverified ones are
    /// rejected (`from_parsed` zeroes them): an unsigned claim would clear
    /// the mark on the sender's bubble on anyone's word.
    pub heard: Vec<f64>,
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
    /// content+title ⇒ the author deletes their own target. node.rs erases
    /// our copy (TASK-417) and emits `DeleteApplied`. Unverified is rejected.
    pub delete_target_ts: Option<f64>,
    /// TASK-417: the source asks us to delete OUR message with that stamp,
    /// one we sent to it. Erased only in the chat with the source. SEC-5:
    /// zeroed when !verified.
    pub delete_received_ts: Option<f64>,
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
    /// TASK-361: `Some(code)` ⇒ the peer asks for a pair bug report
    /// (`min:diag_pair`). node.rs emits `DiagPairRequested`, NOT inbox_insert.
    /// SEC-5 strip: unverified ⇒ `None` (a stranger must not prompt our user).
    pub diag_pair: Option<[u8; min_lxmf::DIAG_PAIR_CODE_LEN]>,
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
    /// TASK-619: `Some(bytes)` ⇒ the peer sent its profile (`min:profile`).
    /// node.rs emits `ProfileReceived`, NOT inbox_insert. SEC-5 strip:
    /// unverified ⇒ `None` (a forgery must not rename a contact).
    pub profile: Option<Vec<u8>>,
    /// TASK-402: `Some(version)` ⇒ the peer told the version of its full
    /// photo (`min:photo`), taken by the secure receive (`node::photo`), NOT
    /// inbox_insert. SEC-5 strip: unverified ⇒ `None`.
    pub photo: Option<min_lxmf::PhotoVersion>,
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
    /// TASK-498: a meta message whose apply needs the DEK arrived while the
    /// store was locked and went to the spool; the unlock applies it. The
    /// live dispatcher neither applies nor announces it now.
    pub deferred: bool,
    /// TASK-511: Unix ms the inbox row of this message is stored under;
    /// `None` when no row was written. `LxmfReceived` carries it.
    pub received_at_ms: Option<i64>,
    /// TASK-700: `lxmf.attachments_dropped`; `0` when unverified.
    pub attachments_dropped: u32,
    /// TASK-700: `lxmf.not_understood_meta`, a marked message with no body:
    /// a meta message with no row and no event. `false` when unverified,
    /// as every field the body decides.
    pub not_understood_meta: bool,
    /// TASK-812: the inbox row this message went in as; `None` when none did.
    pub inbox_id: Option<i64>,
    /// TASK-812: how the packet that delivered it reached the node, set by
    /// the live receive paths; the row is stamped with it at the emit.
    pub arrival: Option<min_store::inbox::Arrival>,
    /// TASK-892: the sender set a time to live; `false` when unverified.
    pub disappears: bool,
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
                reply_to: lxmf.reply_to,
                image: lxmf.image,
                files: lxmf.files,
                file_id: None,
                voice: lxmf.voice,
                read_to: lxmf.read_to,
                delivery_ack: lxmf.delivery_ack,
                file_got: lxmf.file_got,
                heard: lxmf.heard,
                reaction: lxmf.reaction,
                channel_id: lxmf.channel_id,
                edit_ref: lxmf.edit_ref,
                delete_target_ts: lxmf.delete_target_ts,
                delete_received_ts: lxmf.delete_received_ts,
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
                diag_pair: lxmf.diag_pair,
                noss: lxmf.noss,
                nofwd: lxmf.nofwd,
                avatar: lxmf.avatar,
                profile: lxmf.profile,
                photo: lxmf.photo,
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
                deferred: false,
                received_at_ms: None,
                attachments_dropped: lxmf.attachments_dropped,
                not_understood_meta: lxmf.not_understood_meta,
                inbox_id: None,
                arrival: None,
                disappears: lxmf.ttl_secs.is_some(),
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
                reply_to: None,
                image: None,
                files: Vec::new(),
                file_id: None,
                voice: false,
                read_to: None,
                delivery_ack: None,
                file_got: None,
                heard: Vec::new(),
                reaction: None,
                channel_id: None,
                edit_ref: None,
                delete_target_ts: None,
                delete_received_ts: None,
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
                diag_pair: None,
                noss: None,
                nofwd: None,
                avatar: None,
                profile: None,
                photo: None,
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
                deferred: false,
                received_at_ms: None,
                attachments_dropped: 0,
                not_understood_meta: false,
                inbox_id: None,
                arrival: None,
                disappears: false,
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
