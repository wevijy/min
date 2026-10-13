// SPDX-License-Identifier: Apache-2.0
//! Roster exports of `NodeApi`: creating, accepting, listing and editing a roster, its posts and blocked authors, and sharing it; with them the channel reads and introductions.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J).

use super::*;

#[uniffi::export(async_runtime = "tokio")]
impl NodeApi {
    /// Create a new roster (owner = the current identity). Returns the hex id
    /// and the invite blob (caller → QR / share button). `name` is recorded
    /// sealed under the Tier-2 DEK (if set).
    pub fn roster_create(
        &self,
        identity: String,
        name: String,
        policy: FfiRosterPolicy,
    ) -> Result<RosterCreatedInfo, FfiError> {
        let priv_id = self.read_identity(&self.identity_path(&identity)?)?;
        let owner_id = priv_id.public_hybrid_bytes(); // S8c: 2016B hybrid
        let now_ms = current_time_ms();
        let store = self.open_store(&identity)?;
        let rust_policy = ffi_policy_to_rust(policy);
        let roster_id = store
            .roster_create(&owner_id, &name, rust_policy, now_ms)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        let invite = roster_invite::sign_invite(&priv_id, &name, rust_policy, now_ms)
            .map_err(|e| FfiError::InvalidArgument(format!("invite encode: {e}")))?;
        Ok(RosterCreatedInfo {
            roster_id_hex: hex::encode(roster_id),
            invite_bytes: invite,
        })
    }

    /// Accept an invite (subscribe side): validates the owner's sig, stores
    /// the roster locally as `my_role=member` and `ONBOARD-3` — asks the owner
    /// to make it a member, returning that signature from the same invite to them.
    ///
    /// Without the second half the join is one-sided: the owner builds the post fan-out
    /// from `roster_list_members` of ITS OWN database, where the member who joined by link
    /// is absent — the channel is visible, there are no posts.
    ///
    /// The request is best-effort: the node may not be up, while we have already recorded
    /// the roster ourselves, and losing the record because of this is not allowed. A refusal goes
    /// to the log,
    /// the join stays `Ok`.
    ///
    /// PROD-ASYNC-BLOCKING-IO (C4): SQLite open/migrate + two queries —
    /// synchronous FS right on a tokio worker; we move it to the blocking pool with the same
    /// pattern as `roster_post`.
    pub async fn roster_accept(
        &self,
        identity: String,
        invite_bytes: Vec<u8>,
    ) -> Result<RosterInfo, FfiError> {
        let invite = roster_invite::parse_invite(&invite_bytes)
            .map_err(|e| FfiError::InvalidArgument(format!("invite parse: {e}")))?;
        let store_path = self.store_path(&identity)?;
        let dek = self.dek_unlocked()?;
        let now_ms = current_time_ms();
        let invite_sig = invite.invite_sig;
        let row = tokio::task::spawn_blocking(move || {
            let store = min_store::Store::open(&store_path, dek)
                .map_err(|e| FfiError::Store(e.to_string()))?;
            store
                .roster_join(
                    invite.roster_id,
                    &invite.owner_identity,
                    &invite.name,
                    invite.policy,
                    invite.created_at_ms,
                    now_ms,
                )
                .map_err(|e| FfiError::Store(e.to_string()))?;
            store
                .roster_get(&invite.roster_id)
                .map_err(|e| FfiError::Store(e.to_string()))?
                .ok_or_else(|| FfiError::Store("roster vanished after insert".into()))
        })
        .await
        .map_err(|e| FfiError::Io(format!("roster_accept join: {e}")))??;
        let info = row_to_info(&row)?;
        if let Err(e) = self
            .dispatch_command(CoreCommand::SendRosterJoin {
                roster_id_hex: info.roster_id_hex.clone(),
                invite_sig: invite_sig.to_vec(),
            })
            .await
        {
            tracing::warn!(
                error = ?e,
                roster = %info.roster_id_hex,
                "ONBOARD-3: join-request was not queued to the owner (roster written locally; the owner learns on the next join)",
            );
        }
        Ok(info)
    }

    /// All rosters of the current identity (owned + joined), DESC by `joined_at_ms`.
    pub fn roster_list(&self, identity: String) -> Result<Vec<RosterInfo>, FfiError> {
        let store = self.open_store(&identity)?;
        let rows = store
            .roster_list()
            .map_err(|e| FfiError::Store(e.to_string()))?;
        rows.iter().map(row_to_info).collect()
    }

    /// Members of the roster; the owner needs it for fan-out (C-S1), the member — for the UI.
    pub fn roster_members(
        &self,
        identity: String,
        roster_id_hex: String,
    ) -> Result<Vec<RosterMemberInfo>, FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let store = self.open_store(&identity)?;
        let members = store
            .roster_list_members(&rid)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        members
            .into_iter()
            .map(|m| {
                Ok(RosterMemberInfo {
                    member_dest_hash_hex: lxmf_dest_hash_hex(&m.member_identity)?,
                    member_identity_hex: hex::encode(m.member_identity),
                    role: role_to_ffi(m.role),
                    added_at_ms: m.added_at_ms,
                })
            })
            .collect()
    }

    /// Add a member (owner/admin only — the UI checks permission;
    /// Rust itself does not know who the current user is). A duplicate `(roster, member)`
    /// silently ignored (idempotent via INSERT OR IGNORE).
    pub fn roster_add_member(
        &self,
        identity: String,
        roster_id_hex: String,
        member_identity_hex: String,
        role: FfiRosterRole,
    ) -> Result<(), FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let mid = parse_member_identity_hex(&member_identity_hex)?;
        let store = self.open_store(&identity)?;
        store
            .roster_add_member(&rid, &mid, ffi_role_to_rust(role), current_time_ms())
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(())
    }

    /// Remove a member.
    pub fn roster_remove_member(
        &self,
        identity: String,
        roster_id_hex: String,
        member_identity_hex: String,
    ) -> Result<(), FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let mid = parse_member_identity_hex(&member_identity_hex)?;
        let store = self.open_store(&identity)?;
        store
            .roster_remove_member(&rid, &mid)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(())
    }

    /// Delete a roster (cascades to remove members). Owner-driven: for a channel =
    /// "close"; for a group the UI must first notify the members.
    pub fn roster_delete(&self, identity: String, roster_id_hex: String) -> Result<(), FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let store = self.open_store(&identity)?;
        store
            .roster_delete(&rid)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(())
    }

    /// MSGR-CHANNEL C-S1: post to the roster on behalf of the owner. Fan-out:
    /// one LXMF per each member ≠ owner; each copy carries
    /// `fields[0xFD]["min:channel"]=roster_id_hex` (C-S2 on the receiver
    /// validates sender == owner and emits `ChannelPostReceived`).
    ///
    /// Any member can post (group); the owner-only channel restriction is removed.
    ///
    /// Returns [`RosterPostOutcome`]: `send_ids` (one per send,
    /// corr. with `SendReceipt`) + `skipped_members` (HUNT-C5: `member_identity_hex`
    /// of those for whom fan-out was not queued because of a Full buffer — the UI shows "to whom
    /// not delivered"). Empty roster ⇒ both empty. Total Full ⇒ `Err`.
    pub async fn roster_post(
        &self,
        identity: String,
        roster_id_hex: String,
        content: String,
    ) -> Result<RosterPostOutcome, FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        // PROD-ASYNC-BLOCKING-IO (C4): identity-decrypt (argon2/AES class) +
        // SQLite open/migrate + roster_get — synchronous FS/SQLite right on
        // a tokio worker would starve the second worker (node_loop) on a cold
        // call. We move it to the blocking pool with the same pattern as `prepare_node`:
        // owned id_path/store_path/dek → a 'static closure, returning the ready
        // (PrivateIdentity, Store, RosterRow), then `.await`.
        let id_path = self.identity_path(&identity)?;
        let store_path = self.store_path(&identity)?;
        let dek = self.dek_unlocked()?;
        let roster_id_hex_err = roster_id_hex.clone();
        let (priv_id, store, row) = tokio::task::spawn_blocking(move || {
            let priv_id = Self::read_identity_with_dek(&id_path, dek)?;
            let store = min_store::Store::open(&store_path, dek)
                .map_err(|e| FfiError::Store(e.to_string()))?;
            let row = store
                .roster_get(&rid)
                .map_err(|e| FfiError::Store(e.to_string()))?
                .ok_or_else(|| FfiError::NotFound(format!("roster {roster_id_hex_err}")))?;
            Ok::<_, FfiError>((priv_id, store, row))
        })
        .await
        .map_err(|e| FfiError::Io(format!("roster_post join: {e}")))??;
        let copies =
            build_roster_post_commands(&store, &priv_id, &row, &rid, &roster_id_hex, &content)?;
        if copies.is_empty() {
            // Nobody to hand out to (a roster of just the owner) — the branch does not reach
            // the node,
            // and this is not a refusal.
            return Ok(RosterPostOutcome {
                send_ids: Vec::new(),
                skipped_members: Vec::new(),
            });
        }
        let mut send_ids = Vec::new();
        // HUNT-C5: `member_identity_hex` of members for whom fan-out was not queued
        // (Full buffer). Filled only on the owner path; handed to the UI.
        let mut skipped_members: Vec<String> = Vec::new();
        let guard = self.state.lock().await;
        let state = guard.as_ref().ok_or(FfiError::NotRunning)?;
        let total = copies.len();
        for (idx, copy) in copies.into_iter().enumerate() {
            // C5: we do NOT break the fan-out on the first `Full`. An early `?` would throw
            // the first `Full` outward, losing the already-accumulated send_ids →
            // the caller sees "post not sent" → retry → a repeated fan-out
            // to ALL → duplicates for members for whom it was already queued. Full →
            // warn + skip (without losing the delivered ones); Closed → NotRunning
            // (the node went down — a hard exit, a further fan-out is pointless).
            match state.commands_tx.try_send(copy.cmd) {
                Ok(()) => send_ids.push(copy.send_id),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(FfiError::NotRunning);
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // dest_hash (not the identity pubkey): the UI resolves the name via
                    // the contact store by dest_hash.
                    skipped_members.push(hex::encode(copy.dest_hash));
                    tracing::warn!(
                        member_idx = idx,
                        delivered = send_ids.len(),
                        total,
                        "roster_post fan-out: command buffer full, skipping member"
                    );
                }
            }
        }
        // C5: total failure (NOT ONE member was queued) →
        // a `Transport` error, so the caller knows (the node is overloaded, retry
        // later). Partial success → `Ok(outcome)`: the UI sees the delivered AND
        // `skipped_members` (HUNT-C5-residual: "to whom not delivered"), NOT
        // provoking a full retry fan-out (duplicates for the delivered ones).
        if send_ids.is_empty() && !skipped_members.is_empty() {
            return Err(FfiError::Transport(
                "command buffer full: no roster members enqueued".into(),
            ));
        }
        Ok(RosterPostOutcome {
            send_ids,
            skipped_members,
        })
    }

    /// R-S4: history load of the roster's posts. Sender-verified rows from
    /// `roster_posts` (sealed `content`); the UI calls it on mount of the screen
    /// RosterViewScreen to survive a restart.
    pub fn roster_posts(
        &self,
        identity: String,
        roster_id_hex: String,
        limit: u32,
    ) -> Result<Vec<ChannelPostInfo>, FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let store = self.open_store(&identity)?;
        let rows = store
            .roster_posts_list(&rid, limit as usize)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(rows
            .into_iter()
            .map(|r| ChannelPostInfo {
                roster_id_hex: hex::encode(r.roster_id),
                source_hash_hex: hex::encode(r.source_hash),
                content: String::from_utf8_lossy(&r.content).into_owned(),
                lxmf_timestamp_f64: r.lxmf_timestamp_f64,
                received_at_ms: r.received_at_ms,
                pending: r.pending_send_id.is_some(),
            })
            .collect())
    }

    /// `CHANNEL-S4`: the channels this node found, the most
    /// recently heard first. Whether one is a stranger is the app's call,
    /// against its contacts.
    pub fn channels_discovered(
        &self,
        identity: String,
    ) -> Result<Vec<DiscoveredChannelInfo>, FfiError> {
        let store = self.open_store(&identity)?;
        let rows = store
            .channel_discovered_list()
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(rows
            .into_iter()
            .map(|r| DiscoveredChannelInfo {
                channel_hex: hex::encode(r.channel),
                is_private: min_node::channel::card::ChannelKind::from_byte(r.kind)
                    == Some(min_node::channel::card::ChannelKind::Private),
                card_hash_hex: hex::encode(r.card_hash),
                name: r.name,
                introduced: r.introduced,
                heard_at_ms: r.heard_at_ms,
                has_card: r.card.is_some(),
                owner_lxmf_hex: r.owner_lxmf.map(hex::encode),
            })
            .collect())
    }

    /// `CHANNEL-S4`: a channel handed over by a link or QR
    /// (`min://channel?a=&c=`). It is recorded as introduced — never a
    /// stranger — and its card is fetched once an announce gave a path.
    pub async fn channel_introduce(
        &self,
        identity: String,
        channel_hex: String,
        card_hash_hex: String,
    ) -> Result<(), FfiError> {
        let channel = parse_dest_hash(&channel_hex)?;
        let card_hash = parse_card_hash(&card_hash_hex)?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        // TASK-305: the open and the write run off the async worker.
        let store_path = self.store_path(&identity)?;
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || {
            min_store::Store::open(&store_path, dek)
                .and_then(|store| {
                    store.channel_discovered_introduce(
                        &channel,
                        min_node::channel::card::ChannelKind::Public.to_byte(),
                        &card_hash,
                        now_ms,
                    )
                })
                .map_err(|e| FfiError::Store(e.to_string()))
        })
        .await
        .map_err(|e| FfiError::Io(format!("channel_introduce join: {e}")))??;
        self.channel_fetch_card(channel_hex, card_hash_hex).await
    }

    /// `CHANNEL-S4`: fetch and verify the card a found channel points at.
    /// Answered by `ChannelDiscoveryChanged` or `ChannelDiscoveryFailed`.
    pub async fn channel_fetch_card(
        &self,
        channel_hex: String,
        card_hash_hex: String,
    ) -> Result<(), FfiError> {
        let destination_hash = parse_dest_hash(&channel_hex)?;
        let card_hash = parse_card_hash(&card_hash_hex)?;
        self.dispatch_command(CoreCommand::FetchChannelCard {
            destination_hash,
            card_hash,
        })
        .await
    }

    /// `CHANNEL-S4`: ask a propagation node (its `lxmf.propagation` hex) for
    /// the channels it archives. Answered by `ChannelDiscoveryChanged` or
    /// `ChannelDiscoveryFailed`.
    pub async fn channel_fetch_catalog(&self, node_hex: String) -> Result<(), FfiError> {
        let node = parse_dest_hash(&node_hex)?;
        self.dispatch_command(CoreCommand::FetchChannelCatalog { node })
            .await
    }

    /// A-S4-group-wire S3 (D4): the owner blocks an author in the channel (per-roster
    /// moderation). `author_ed25519_hex` = 64-hex Ed25519 verifying key
    /// (rel_from in roster-view). The node applies the block check on re-fan-out —
    /// a blocked author is no longer relayed to members. Idempotent.
    pub fn roster_block_author(
        &self,
        identity: String,
        roster_id_hex: String,
        author_ed25519_hex: String,
    ) -> Result<(), FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let blocked = parse_ed25519_hex(&author_ed25519_hex)?;
        let store = self.open_store(&identity)?;
        store
            .roster_block_author(&rid, &blocked, current_time_ms())
            .map_err(|e| FfiError::Store(e.to_string()))
    }

    /// A-S4-group-wire S3: lift the author block (idempotent — lifting
    /// a non-existent block is not an error).
    pub fn roster_unblock_author(
        &self,
        identity: String,
        roster_id_hex: String,
        author_ed25519_hex: String,
    ) -> Result<(), FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let blocked = parse_ed25519_hex(&author_ed25519_hex)?;
        let store = self.open_store(&identity)?;
        store
            .roster_unblock_author(&rid, &blocked)
            .map(|_| ())
            .map_err(|e| FfiError::Store(e.to_string()))
    }

    /// A-S4-group-wire S3: list of blocked authors (64-hex Ed25519),
    /// newest first — for the channel's UI moderation.
    pub fn roster_blocked_authors(
        &self,
        identity: String,
        roster_id_hex: String,
    ) -> Result<Vec<String>, FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let store = self.open_store(&identity)?;
        let rows = store
            .roster_blocked_list(&rid)
            .map_err(|e| FfiError::Store(e.to_string()))?;
        Ok(rows.into_iter().map(hex::encode).collect())
    }

    /// Generate a fresh invite blob for an already-owned roster (for repeated
    /// distribution). Requires the current identity to be the owner — otherwise
    /// `InvalidArgument`.
    pub fn roster_share(
        &self,
        identity: String,
        roster_id_hex: String,
    ) -> Result<Vec<u8>, FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        let priv_id = self.read_identity(&self.identity_path(&identity)?)?;
        let owner_id = priv_id.public_hybrid_bytes(); // S8c: 2016B hybrid
        let store = self.open_store(&identity)?;
        let row = store
            .roster_get(&rid)
            .map_err(|e| FfiError::Store(e.to_string()))?
            .ok_or_else(|| FfiError::NotFound(format!("roster {roster_id_hex}")))?;
        if row.owner_identity != owner_id {
            return Err(FfiError::InvalidArgument(
                "only roster owner can issue invites".into(),
            ));
        }
        roster_invite::sign_invite(&priv_id, &row.name, row.policy, row.created_at_ms)
            .map_err(|e| FfiError::InvalidArgument(format!("invite encode: {e}")))
    }
}
