// SPDX-License-Identifier: Apache-2.0
//! Group exports of `NodeApi`: leaving and removing roster members, MLS groups (create, members, roles, messages, blocklist, leave), propagation sync, invite tokens and their answers.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J).

use super::*;

#[uniffi::export(async_runtime = "tokio")]
impl NodeApi {
    /// GROUP-leave-wire S2: send the owner of roster R a signal "I am leaving".
    /// Caller (Android) has already run `roster_delete(R)` locally; here only
    /// the wire notification. HIT-only opportunistic; path miss → silent.
    ///
    /// `owner_hash_hex` — the owner's **LXMF delivery-dest**
    /// ([`RosterInfo::owner_dest_hash_hex`]), not the identity hash: it is used for
    /// the lookup in `path_table`, and the receiving side verifies against
    /// `lxmf.source_hash`.
    pub async fn send_roster_leave(
        &self,
        owner_hash_hex: String,
        roster_id_hex: String,
    ) -> Result<(), FfiError> {
        let owner_hash = parse_dest_hash(&owner_hash_hex)?;
        self.dispatch_command(CoreCommand::SendRosterLeave {
            owner_hash,
            roster_id_hex,
        })
        .await
    }

    /// GROUP-remove-wire S2: the owner sends the excluded member a signal
    /// "you are removed from roster R". Caller (Android) has already run locally
    /// `roster_remove_member`. HIT-only; path-miss → silent.
    ///
    /// `member_hash_hex` — the excluded member's **LXMF delivery-dest**
    /// ([`RosterMemberInfo::member_dest_hash_hex`]), not the identity hash.
    /// `member_identity_hex` is accepted in both the hybrid and the core form and
    /// is reduced to core-64 (`wire_member_identity_hex`) — onto the wire goes
    /// only it.
    pub async fn send_roster_remove(
        &self,
        member_hash_hex: String,
        roster_id_hex: String,
        member_identity_hex: String,
    ) -> Result<(), FfiError> {
        let member_hash = parse_dest_hash(&member_hash_hex)?;
        let member_identity_hex = wire_member_identity_hex(&member_identity_hex)?;
        self.dispatch_command(CoreCommand::SendRosterRemove {
            member_hash,
            roster_id_hex,
            member_identity_hex,
        })
        .await
    }

    /// `ROSTER-ADD-MEMBER-NO-PRODUCTION-PATH`: owner invites the known
    /// contact `target_dest_hash_hex` into roster `roster_id_hex` directly,
    /// bypassing the out-of-band QR/share. Does not mutate the local store:
    /// membership appears after the target accepts and its join round-trips
    /// (`SendRosterJoin` → `apply_incoming_roster_join`).
    ///
    /// Returns the `send_id` under which the node reports the outcome as
    /// `NodeEvent::SendReceipt`: `Sending` once the invite is on the secure
    /// Link, `Failed { reason }` when the caller is not the owner, no secure
    /// session to the target is up yet (establishment is started then, so a
    /// retry can succeed) or the session's Link is down. `send_id_hint` works
    /// as in `send_lxmf`: a caller-made id lets the UI match a receipt that
    /// arrives before this call returns.
    pub async fn roster_invite_member(
        &self,
        send_id_hint: Option<String>,
        target_dest_hash_hex: String,
        roster_id_hex: String,
    ) -> Result<String, FfiError> {
        let target_dest_hash = parse_dest_hash(&target_dest_hash_hex)?;
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);
        self.dispatch_command(CoreCommand::SendRosterInvite {
            send_id: send_id.clone(),
            target_dest_hash,
            roster_id_hex,
        })
        .await?;
        Ok(send_id)
    }

    /// GROUP-FS F11-S1: create an MLS group with oneself as the owner. `name`
    /// — a UI label (stored only on the Kotlin GroupStore side, not in the
    /// wire/MLS). `initial_members_hex` — LXMF dest hashes (`ADDRESS_LEN`
    /// = 24 bytes ⇒ 48 hex characters)
    /// of future members; node_loop generates a pending invite with TTL=1h and sends
    /// `min:kp_req` opportunistic HIT-only. The group exists right after
    /// `CreateGroup` (epoch=1, `members=[me]`); adding members proceeds
    /// asynchronously via kp_resp + Welcome. Returns `()` — the `group_id`
    /// arrives in the next `NodeEvent::GroupCreated`. See
    /// `NodeCommand::CreateGroup` for the full semantics.
    pub async fn create_group(
        &self,
        name: String,
        initial_members_hex: Vec<String>,
    ) -> Result<(), FfiError> {
        let mut initial_members = Vec::with_capacity(initial_members_hex.len());
        for h in &initial_members_hex {
            initial_members.push(parse_dest_hash(h)?);
        }
        self.dispatch_command(CoreCommand::CreateGroup {
            name,
            initial_members,
        })
        .await
    }

    /// GROUP-FS F11-S1: add a new member to an existing MLS group.
    /// `group_id_hex` — `Session::group_id_bytes` (hex; arrived in
    /// `GroupCreated`/`GroupMemberAdded`). `member_dest_hash_hex` — LXMF
    /// dest-hash of the invitee. The caller (UI) has already checked the role policy
    /// (owner/admin). node_loop registers a pending invite with TTL=1h and sends
    /// `min:kp_req`. UI progress via `GroupMemberAdded` /
    /// `GroupMemberInviteFailed`. See `NodeCommand::AddGroupMember`.
    pub async fn add_group_member(
        &self,
        group_id_hex: String,
        member_dest_hash_hex: String,
    ) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let member_dest_hash = parse_dest_hash(&member_dest_hash_hex)?;
        self.dispatch_command(CoreCommand::AddGroupMember {
            group_id,
            member_dest_hash,
        })
        .await
    }

    /// GROUP-FS F11-S1: send an application message to an MLS group.
    /// MLS encrypt → fan-out with one LXMF per each known member
    /// (HIT-only opportunistic). A path miss to a specific member = silent
    /// drop (the epoch is not harmed; the member will trigger the pathfinder itself on seeing
    /// the next Commit). Returns the `send_id` for correlation with the future
    /// `SendReceipt`. See `NodeCommand::SendGroupMessage`.
    pub async fn send_group_message(
        &self,
        send_id_hint: Option<String>,
        group_id_hex: String,
        plaintext: String,
    ) -> Result<String, FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);
        self.dispatch_command(CoreCommand::SendGroupMessage {
            send_id: send_id.clone(),
            group_id,
            plaintext: plaintext.into_bytes(),
        })
        .await?;
        Ok(send_id)
    }

    /// GROUP-FS F8 S3: remove a member from an existing MLS group.
    /// `group_id_hex` — `Session::group_id_bytes` (hex);
    /// `member_dest_hash_hex` — the LXMF dest-hash of the one to remove. node_loop does
    /// `Session::remove_member_by_identity` + Commit fan-out HIT-only to
    /// the remaining ones.
    ///
    /// One can remove only someone whose MLS credential is known to us: one invited
    /// by us personally (`kp_resp`) or the group owner (the pair is recorded at
    /// joining, from the owner binding of the Welcome, but removing the owner itself is
    /// forbidden). Other participants — cannot, and this is NOT a call error:
    /// `Ok(())` here means only "command accepted".
    ///
    /// The outcome arrives as an event: success — [`NodeEvent::GroupMemberRemoved`],
    /// refusal — [`NodeEvent::GroupMemberRemoveFailed`]. One must wait for both;
    /// there must be no silence in response to this command.
    /// See `NodeCommand::RemoveGroupMember`.
    pub async fn remove_group_member(
        &self,
        group_id_hex: String,
        member_dest_hash_hex: String,
    ) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let member_dest_hash = parse_dest_hash(&member_dest_hash_hex)?;
        self.dispatch_command(CoreCommand::RemoveGroupMember {
            group_id,
            member_dest_hash,
        })
        .await
    }

    /// GROUP-ROLES S4: admin action changing a member's role (promote/demote).
    /// `group_id_hex` — `Session::group_id_bytes` (hex); `target_dest_hash_hex`
    /// — LXMF dest-hash of the member; `new_role` = `Role::to_u8`
    /// (0=Owner/1=Admin/2=Member). node_loop builds a commit of the new
    /// role registry (`GroupRegistry::change_role`); on success it emits
    /// `GroupRoleChanged` and fans out the commit to the remaining members. On reject
    /// (not authorized / `V` refused / reserved byte / unknown group) — log
    /// without an event. See `NodeCommand::ChangeGroupRole`.
    pub async fn change_group_role(
        &self,
        group_id_hex: String,
        target_dest_hash_hex: String,
        new_role: u8,
    ) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let target_dest_hash = parse_dest_hash(&target_dest_hash_hex)?;
        self.dispatch_command(CoreCommand::ChangeGroupRole {
            group_id,
            target_dest_hash,
            new_role,
        })
        .await
    }

    /// GROUP-ROLES S7: request a snapshot of the group members' roles for UI hydration.
    /// `member_dest_hashes_hex` — UI-known dest_hashes (lowercase hex). node_loop
    /// reads the authoritative `role_of` of each + the openness and emits
    /// [`NodeEvent::GroupRolesSnapshot`]. Async fire-and-forget — the reply
    /// arrives as an event, not via return (command→event, NodeCommand=Clone).
    /// A group unknown to Rust ⇒ an empty snapshot. See
    /// `NodeCommand::RequestGroupRoles`.
    pub async fn request_group_roles(
        &self,
        group_id_hex: String,
        member_dest_hashes_hex: Vec<String>,
    ) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let mut dests = Vec::with_capacity(member_dest_hashes_hex.len());
        for h in &member_dest_hashes_hex {
            dests.push(parse_dest_hash(h)?);
        }
        self.dispatch_command(CoreCommand::RequestGroupRoles { group_id, dests })
            .await
    }

    /// `GROUP-BLOCKLIST-NO-SNAPSHOT-FFI`: ask the node for the members blocked
    /// in a group right now, to hydrate the UI blocklist after a restart.
    ///
    /// Fire-and-forget: the answer is one [`NodeEvent::GroupMemberBlocked`]
    /// with `inserted = false` per blocked member, on the same reliable band as
    /// the live acks. The node emits it in command order, so a
    /// `GroupMemberUnblocked` of a later command always arrives after the
    /// snapshot and wins in a Set-reducer. Unknown group ⇒ no events. See
    /// `NodeCommand::RequestGroupBlocklist`.
    pub async fn request_group_blocklist(&self, group_id_hex: String) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        self.dispatch_command(CoreCommand::RequestGroupBlocklist { group_id })
            .await
    }

    /// `PKT-F10d` **G1**: "fetch my mail" from a propagation node.
    ///
    /// Before this, what was stored on the node left **only by push**: the node waited
    /// for the announce
    /// of the recipient and itself reached out to it over a Link. So delivery required
    /// the node to reach out in the reverse direction — and the recipient had no way to
    /// retry, nor to learn whether anything was waiting for it.
    ///
    /// There are no arguments: where to go is known from `propagation.node_dest_hex` in the config
    /// of the node; whose mail to fetch — the own delivery address. Fire-and-forget:
    /// the sync progress arrives as [`NodeEvent::PropagationSyncState`], the messages themselves as
    /// ordinary [`NodeEvent::LxmfReceived`].
    ///
    /// The node's reply travels in one packet, so one page holds no more than
    /// `min_node::propagation::sync::MAX_SYNC_IDS` envelopes — but the call
    /// takes the queue IN FULL: on receiving a full page, the client itself requests
    /// the next one (`PKT-F10d-G1-SYNC-CAP`), until the queue runs out or does not
    /// hit `MAX_SYNC_ROUNDS` pages per session. A repeated call is needed
    /// only after a refusal (`state = "failed"`, the reason in `reason`).
    pub async fn sync_propagation(&self) -> Result<(), FfiError> {
        self.dispatch_command(CoreCommand::SyncPropagation).await
    }

    /// GROUP-FS F8 S3: voluntarily leave an MLS group. Local drop +
    /// best-effort `min:mls_left` hint to the remaining ones via path_table.
    /// Honest boundary: we do not send a native SelfRemove (the blocker is NOT in
    /// openmls — `leave_group`/`leave_group_via_self_remove` there are public, and
    /// `min-ratchet` has no Proposal handling, see
    /// `GROUP-SELF-REMOVE-NO-PROPOSAL`), therefore the epoch of the others is NOT
    /// advanced automatically; the owner must manually do
    /// `remove_group_member` to remove the departed leaf. The UI on the self side gets
    /// `GroupLeft`, on the peer side — `GroupMemberLeft`. See
    /// `NodeCommand::LeaveGroup`.
    pub async fn leave_group(&self, group_id_hex: String) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        self.dispatch_command(CoreCommand::LeaveGroup { group_id })
            .await
    }

    /// GROUP-FS F10 S1: add `member_dest_hash_hex` to the group's admin block list.
    /// Not per-node-local: GROUP-ROLES S6c distributes the action signed as a
    /// `min:member_block` and merges the copies by an LWW register. Idempotent.
    /// Effect: subsequent `min:kp_req` from this dest_hash are silently dropped;
    /// `add_group_member` with this dest_hash → `GroupMemberBlockedReject`.
    /// UI ack via `NodeEvent::GroupMemberBlocked`.
    pub async fn block_group_member(
        &self,
        group_id_hex: String,
        member_dest_hash_hex: String,
    ) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let member_dest_hash = parse_dest_hash(&member_dest_hash_hex)?;
        self.dispatch_command(CoreCommand::BlockGroupMember {
            group_id,
            member_dest_hash,
        })
        .await
    }

    /// GROUP-FS F10 S1: remove `member_dest_hash_hex` from the admin block list.
    /// Mirror of [`Self::block_group_member`], idempotent.
    pub async fn unblock_group_member(
        &self,
        group_id_hex: String,
        member_dest_hash_hex: String,
    ) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        let member_dest_hash = parse_dest_hash(&member_dest_hash_hex)?;
        self.dispatch_command(CoreCommand::UnblockGroupMember {
            group_id,
            member_dest_hash,
        })
        .await
    }

    /// GROUP-FS F10 S4: request a new 32-byte QR invite token. Owner side.
    /// Ack: `NodeEvent::InviteTokenGenerated{group_id_hex, token_hex}`. UI
    /// assembles the QR-URL `min://invite?gid=...&inviter=<self_hex>&token=<token_hex>`.
    pub async fn generate_invite_token(&self, group_id_hex: String) -> Result<(), FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        self.dispatch_command(CoreCommand::GenerateInviteToken { group_id })
            .await
    }

    /// GROUP-FS F10 S4: scanner-side accept. The scanner passes the token from the QR code
    /// to the inviter. The inviter validates the token + triggers AddGroupMember(self).
    /// The UI waits for `GroupCreated` (welcomed path) or silence (token unknown/expired).
    ///
    /// `GROUP-FABRICATED-IN-OWNERS-NAME`: `inviter_key_hex` (64 hex) and
    /// `group_id_hex` — the `key` and `gid` fields of the same QR. **Both are required and
    /// both are rejected when empty.** This is exactly the place where "gid not named"
    /// becomes a refusal rather than a quietly skipped check: skip it here —
    /// and the pin would stop holding "where to", while still looking set.
    pub async fn accept_invite_by_qr(
        &self,
        inviter_dest_hash_hex: String,
        inviter_key_hex: String,
        group_id_hex: String,
        token_hex: String,
    ) -> Result<(), FfiError> {
        let inviter_dest_hash = parse_dest_hash(&inviter_dest_hash_hex)?;
        let key_bytes = hex::decode(inviter_key_hex.trim()).map_err(|e| {
            FfiError::InvalidArgument(format!("inviter_key_hex not valid hex: {e}"))
        })?;
        if key_bytes.len() != min_identity::ED25519_PUB_LEN {
            return Err(FfiError::InvalidArgument(format!(
                "inviter_key must be {} bytes (got {})",
                min_identity::ED25519_PUB_LEN,
                key_bytes.len()
            )));
        }
        let mut inviter_key = [0u8; min_identity::ED25519_PUB_LEN];
        inviter_key.copy_from_slice(&key_bytes);
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        if group_id.is_empty() {
            return Err(FfiError::InvalidArgument(
                "group_id_hex is empty: a QR without `gid` names no group to pin".into(),
            ));
        }
        let token_bytes = hex::decode(token_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("token_hex not valid hex: {e}")))?;
        if token_bytes.len() != 32 {
            return Err(FfiError::InvalidArgument(format!(
                "token must be 32 bytes (got {})",
                token_bytes.len()
            )));
        }
        let mut token = [0u8; 32];
        token.copy_from_slice(&token_bytes);
        self.dispatch_command(CoreCommand::AcceptInviteByQr {
            inviter_dest_hash,
            inviter_key,
            group_id,
            token,
        })
        .await
    }

    /// `GROUP-UNPINNED-WELCOME-JOINS-SILENTLY`: the person's answer to the question line
    /// (`NodeEvent::GroupInviteOffered`). `accept = true` joins by the
    /// very Welcome bytes that the node held back; `false` forgets
    /// them and returns to the pool the KeyPackage that this invitation held.
    /// Nothing is sent to the sender in either case. If the row for
    /// `sender_hex` is already gone (expired or answered) ⇒ a silent no-op.
    pub async fn answer_group_invite(
        &self,
        sender_hex: String,
        accept: bool,
    ) -> Result<(), FfiError> {
        let sender = parse_dest_hash(&sender_hex)?;
        self.dispatch_command(CoreCommand::AnswerGroupInvite { sender, accept })
            .await
    }
}
