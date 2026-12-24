// SPDX-License-Identifier: Apache-2.0
//! Messaging exports of `NodeApi`: sending direct messages now or queued offline, edits, deletes, reactions, typing, screen and avatar signals, read marks, and the secure-session controls (establish, reset, rollback anchors, contacts).
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J).

use super::api_files::parse_file_id;
use super::*;

#[uniffi::export(async_runtime = "tokio")]
impl NodeApi {
    /// Enqueue an LXMF message for sending. Returns `send_id`
    /// (or `send_id_hint`, if given; otherwise a generated one).
    ///
    /// The method does **not block** — all delivery (path lookup, build, transport)
    /// is performed by `node_loop`. The caller follows progress via `recv_event` —
    /// `NodeEvent::SendReceipt { send_id, status }` arrives in the order
    /// `Queued → Sending → Delivered{Packet} → Delivered{Lxmf}` or `Failed`.
    ///
    /// An unknown `recipient_hash` does not fail at once: the node sends a path
    /// request and waits. A channel post ends `Failed { reason: NoPath }` when
    /// the pathfinder's retries run out; a 1-1 body waits for its secure
    /// session, and a path that does not resolve within the node's
    /// `RATCHET_ESTABLISH_PATH_TTL` arrives as `SecureSessionFailed`.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_lxmf(
        &self,
        send_id_hint: Option<String>,
        recipient_hash_hex: String,
        title: String,
        content: String,
        ttl_secs: Option<u32>,
        reply_quote: Option<String>,
        reply_to: Option<ReplyRef>,
        // MSGR-ATTACH R4b: image (`name`=type png/jpg/webp); files
        // (`name`=name). Small → opportunistic; large → an honest
        // Failed (Resource-over-Link = R4b-integ carry).
        image: Option<Attachment>,
        files: Vec<Attachment>,
    ) -> Result<String, FfiError> {
        let recipient_hash = parse_dest_hash(&recipient_hash_hex)?;
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);

        let cmd = CoreCommand::SendLxmf {
            send_id: send_id.clone(),
            recipient_hash,
            title: title.into_bytes(),
            content: content.into_bytes(),
            ttl_secs,
            reply_quote,
            reply_to: ReplyRef::outgoing(reply_to),
            image: image.map(|a| (a.name, a.bytes)),
            files: files.into_iter().map(|a| (a.name, a.bytes)).collect(),
            channel_id_hex: None,
            rel_from_hex: None,
        };
        self.dispatch_command(cmd).await?;
        Ok(send_id)
    }

    /// TASK-332: send a file imported with [`Self::file_import_fd`] by
    /// reference (`min:file`); the recipient pulls the sealed content. An id
    /// this device never imported ends `Failed`, before any queue row.
    /// Returns the `send_id`, as [`Self::send_lxmf`] does.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_file(
        &self,
        send_id_hint: Option<String>,
        recipient_hash_hex: String,
        content: String,
        ttl_secs: Option<u32>,
        reply_quote: Option<String>,
        reply_to: Option<ReplyRef>,
        file_id_hex: String,
    ) -> Result<String, FfiError> {
        let recipient_hash = parse_dest_hash(&recipient_hash_hex)?;
        let file_id = parse_file_id(&file_id_hex)?;
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);
        self.dispatch_command(CoreCommand::SendFile {
            send_id: send_id.clone(),
            recipient_hash,
            content: content.into_bytes(),
            ttl_secs,
            reply_to: ReplyRef::outgoing(reply_to),
            reply_quote,
            file_id,
        })
        .await?;
        Ok(send_id)
    }

    /// TASK-332: send a recorded voice note inline, marked `min:voice`, so
    /// the recipient shows a player whatever the name ends with. Over the
    /// inline cap it ends `Failed`. Returns the `send_id`.
    pub async fn send_voice(
        &self,
        send_id_hint: Option<String>,
        recipient_hash_hex: String,
        ttl_secs: Option<u32>,
        reply_quote: Option<String>,
        reply_to: Option<ReplyRef>,
        note: Attachment,
    ) -> Result<String, FfiError> {
        let recipient_hash = parse_dest_hash(&recipient_hash_hex)?;
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);
        self.dispatch_command(CoreCommand::SendVoice {
            send_id: send_id.clone(),
            recipient_hash,
            ttl_secs,
            reply_to: ReplyRef::outgoing(reply_to),
            reply_quote,
            name: note.name,
            bytes: note.bytes,
        })
        .await?;
        Ok(send_id)
    }

    /// `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`: put the message into the
    /// "waiting for transport" queue — when [`Self::send_lxmf`] refused with `NotRunning`.
    ///
    /// While no transport is enabled, `node_loop` is not started at all
    /// (Android: `MinService.applyTransport`, the "else off" branch), and the command
    /// path returns `NotRunning` BEFORE any write to the DB. Previously what the user had written
    /// ended here: nothing appeared in `messages.db`, and restarting the app wiped the message
    /// clean, even though the interface promised "it will go later".
    ///
    /// Store-direct path, like [`Self::saved_add`] and [`Self::history`]: the node
    /// is not needed and cannot be needed — it does not exist. The row gets status
    /// `awaiting_transport`, no queue engine sees it, and at the nearest node start the
    /// startup drain pushes it through the usual send path under the SAME `send_id`
    /// (the bubble in the UI does not split in two).
    ///
    /// The LXMF frame cannot be assembled here, and this is not economy: the frame needs
    /// the recipient's public key and a live path, and the path lives in the node, which
    /// is absent. Therefore `payload` is empty, and everything needed for assembly (text, header,
    /// TTL, quote, attachment) lies in its own columns.
    ///
    /// Returns the `send_id` — the same one `send_lxmf` would return.
    #[allow(clippy::too_many_arguments)]
    pub fn queue_lxmf_offline(
        &self,
        identity: String,
        send_id_hint: Option<String>,
        recipient_hash_hex: String,
        title: String,
        content: String,
        ttl_secs: Option<u32>,
        reply_quote: Option<String>,
        reply_to: Option<ReplyRef>,
        image: Option<Attachment>,
        files: Vec<Attachment>,
    ) -> Result<String, FfiError> {
        if content.is_empty() && image.is_none() && files.is_empty() {
            return Err(FfiError::InvalidArgument("empty message".into()));
        }
        // As on the node's send path: the FIRST file is persisted (UX — one attachment
        // at a time), the picture in a separate pair of columns.
        self.queue_offline(
            &identity,
            send_id_hint,
            &recipient_hash_hex,
            title,
            content,
            ttl_secs,
            reply_quote,
            reply_to,
            OfflineAttach {
                image: image.as_ref(),
                file: files.first(),
                file_id: None,
                voice: false,
            },
        )
    }

    /// TASK-332: [`Self::send_file`] for when it refused with `NotRunning`,
    /// as [`Self::queue_lxmf_offline`] is for [`Self::send_lxmf`]. The row
    /// names the file; the node rebuilds the reference when it drains the
    /// queue. An id this device never imported is refused here.
    #[allow(clippy::too_many_arguments)]
    pub fn queue_file_offline(
        &self,
        identity: String,
        send_id_hint: Option<String>,
        recipient_hash_hex: String,
        content: String,
        ttl_secs: Option<u32>,
        reply_quote: Option<String>,
        reply_to: Option<ReplyRef>,
        file_id_hex: String,
    ) -> Result<String, FfiError> {
        let file_id = parse_file_id(&file_id_hex)?;
        self.queue_offline(
            &identity,
            send_id_hint,
            &recipient_hash_hex,
            String::new(),
            content,
            ttl_secs,
            reply_quote,
            reply_to,
            OfflineAttach {
                image: None,
                file: None,
                file_id: Some(file_id),
                voice: false,
            },
        )
    }

    /// TASK-332: [`Self::send_voice`] for when it refused with `NotRunning`.
    /// The row keeps the voice mark, so the drain sends it marked.
    #[allow(clippy::too_many_arguments)]
    pub fn queue_voice_offline(
        &self,
        identity: String,
        send_id_hint: Option<String>,
        recipient_hash_hex: String,
        ttl_secs: Option<u32>,
        reply_quote: Option<String>,
        reply_to: Option<ReplyRef>,
        note: Attachment,
    ) -> Result<String, FfiError> {
        self.queue_offline(
            &identity,
            send_id_hint,
            &recipient_hash_hex,
            String::new(),
            String::new(),
            ttl_secs,
            reply_quote,
            reply_to,
            OfflineAttach {
                image: None,
                file: Some(&note),
                file_id: None,
                voice: true,
            },
        )
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: put the message of an
    /// MLS group into the "waiting for transport" queue — when
    /// [`Self::send_group_message`] refused with `NotRunning`.
    ///
    /// The same scene as [`Self::queue_lxmf_offline`], and the same store-direct
    /// path: no node, the command path refuses BEFORE any write to the DB.
    /// It differs only in the home of the waiting row. For 1-1 it is `outbox`, for a group —
    /// `group_inbox`, that is, the history of that same group: a group post has no
    /// single recipient, and `outbox.dest_hash` is declared `NOT NULL`, and substituting
    /// someone's address there would mean showing the post in the 1-1 feed with that
    /// person. Decision 2026-09-03.
    ///
    /// The message is immediately visible in the group history with a `pending` mark — the bubble
    /// stands where it was written and does not lie about delivery.
    ///
    /// Returns the `send_id` — the same one `send_group_message` would return, and
    /// it is under this one that the startup drain hands the message to the node.
    pub fn queue_group_message_offline(
        &self,
        identity: String,
        send_id_hint: Option<String>,
        group_id_hex: String,
        plaintext: String,
    ) -> Result<String, FfiError> {
        let group_id = hex::decode(group_id_hex.trim())
            .map_err(|e| FfiError::InvalidArgument(format!("group_id_hex not valid hex: {e}")))?;
        if plaintext.is_empty() {
            return Err(FfiError::InvalidArgument("empty message".into()));
        }
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);
        // The same sender that the node sets after the real send
        // (`my_lxmf_dest_hash(me)`) — otherwise the row before and after parsing
        // would look like it came from different people.
        let sender = self.saved_dest_hash(&identity)?;
        let store = self.open_store(&identity)?;
        store
            .group_inbox_insert_pending(
                &group_id,
                sender,
                plaintext.as_bytes(),
                current_time_ms(),
                &send_id,
            )
            .map_err(FfiError::from)?;
        Ok(send_id)
    }

    /// `GROUP-CHANNEL-SEND-WITHOUT-TRANSPORT-LOST`: put a post into a channel or
    /// roster group into the "waiting for transport" queue — when [`Self::roster_post`]
    /// refused with `NotRunning`.
    ///
    /// The home of the waiting row is `roster_posts`, the feed of this very channel: the reason
    /// is the same as for [`Self::queue_group_message_offline`], and here it is even stricter —
    /// the owner's post has as many recipients as there are members.
    ///
    /// Returns the identifier of the WAITING ROW, not of a future send. The post will be
    /// sent as one copy per member, each with its own `send_id`, and they cannot be known
    /// in advance: the membership at the moment of the network's return may already be
    /// different.
    pub fn queue_roster_post_offline(
        &self,
        identity: String,
        roster_id_hex: String,
        content: String,
    ) -> Result<String, FfiError> {
        let rid = parse_roster_id_hex(&roster_id_hex)?;
        if content.is_empty() {
            return Err(FfiError::InvalidArgument("empty message".into()));
        }
        let source_hash = self.saved_dest_hash(&identity)?;
        let store = self.open_store(&identity)?;
        store
            .roster_get(&rid)
            .map_err(FfiError::from)?
            .ok_or_else(|| FfiError::NotFound(format!("roster {roster_id_hex}")))?;
        let now_ms = current_time_ms();
        let send_id = generate_send_id();
        store
            .roster_post_insert_pending(
                &rid,
                &source_hash,
                content.as_bytes(),
                // The same time source as `received_at_ms`: the feed
                // is sorted by wire-ts, and drifted clocks would place
                // our own post not where the user put it.
                now_ms as f64 / 1000.0,
                now_ms,
                &send_id,
            )
            .map_err(FfiError::from)?;
        Ok(send_id)
    }

    /// MSGR-EDITDEL B4: request an edit of our outbox row + send a
    /// meta-msg to the peer. `target_ts_f64` identifies the row (the same
    /// as `HistoryItem.lxmf_timestamp_f64`). The recipient applies it to
    /// its inbox via the B3 dispatcher. Returns the send_id (for
    /// correlation with SendReceipt).
    ///
    /// TASK-501: without the node `identity`'s store is written directly,
    /// as [`Self::delete_message`] does: our row takes the new text and the
    /// signed edit waits in the outbox (`Store::edit_request_enqueue`) for
    /// the node's next start, which sends it like any signed row. A locked
    /// key refuses (`DekLocked`) rather than dropping the edit.
    pub async fn send_edit(
        &self,
        identity: String,
        peer_hash_hex: String,
        target_ts_f64: f64,
        new_content: String,
    ) -> Result<String, FfiError> {
        let recipient_hash = parse_dest_hash(&peer_hash_hex)?;
        let send_id = generate_send_id();
        // Held through the store write: a start in between would load the
        // outbox the write is about to change.
        let guard = self.state.lock().await;
        if let Some(running) = guard.as_ref() {
            running.send_command(CoreCommand::SendEdit {
                send_id: send_id.clone(),
                recipient_hash,
                target_ts_f64,
                new_content,
            })?;
            return Ok(send_id);
        }
        let identity_path = self.identity_path_off_worker(&identity).await?;
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || {
            let me = Self::read_identity_with_dek(&identity_path, dek)?;
            let store = min_store::Store::open(&store_path, dek).map_err(FfiError::from)?;
            let now_ms = current_time_ms();
            store
                .outbox_set_edit(
                    recipient_hash,
                    target_ts_f64,
                    new_content.as_bytes(),
                    now_ms,
                )
                .map_err(FfiError::from)?;
            let signed = min_node::build_edit_message(
                &me,
                recipient_hash,
                now_ms as f64 / 1000.0,
                target_ts_f64,
                &new_content,
            );
            store
                .edit_request_enqueue(recipient_hash, target_ts_f64, &signed, now_ms)
                .map(drop)
                .map_err(FfiError::from)
        })
        .await
        .map_err(|e| FfiError::Io(format!("send_edit: {e}")))??;
        drop(guard);
        Ok(send_id)
    }

    /// MSGR-EDITDEL B4: delete our message for everyone: the row is erased
    /// and the peer asked to erase its copy ([`Self::delete_message`]). The
    /// returned id correlates with nothing any more (TASK-417): the request
    /// goes under an id of its own. Kept for the app until it moves to
    /// `delete_message`.
    pub async fn send_delete(
        &self,
        peer_hash_hex: String,
        target_ts_f64: f64,
    ) -> Result<String, FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::DeleteMessage {
            peer_hash,
            target: min_store::erase::ChatMessage::SentAt(target_ts_f64),
            for_everyone: true,
        })
        .await?;
        Ok(generate_send_id())
    }

    /// TASK-417: delete one message of the 1:1 chat with `peer_hash_hex`,
    /// ours or the peer's. It is erased from this device: text, attachments
    /// and their files, reactions, and the quotes of it in the chat; a copy
    /// that arrives later is not stored again. `for_everyone` also asks the
    /// peer to erase its copy. Only a request: the peer's app may ignore
    /// it, and its backup keeps what it held.
    ///
    /// With the node running, the node does it (and drops the send if it is
    /// still queued); a store the app lock has locked keeps a tombstone and
    /// erases at the unlock. Without the node the store is written directly
    /// (`DekLocked` while locked), and the request goes at the node's next
    /// start.
    pub async fn delete_message(
        &self,
        identity: String,
        peer_hash_hex: String,
        message: ChatMessageRef,
        for_everyone: bool,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let target: min_store::erase::ChatMessage = message.into();
        // Held through the store write: a start between the check and the
        // write would load the outbox the write is about to change.
        let guard = self.state.lock().await;
        if let Some(running) = guard.as_ref() {
            return running.send_command(CoreCommand::DeleteMessage {
                peer_hash,
                target,
                for_everyone,
            });
        }
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || {
            min_store::Store::open(&store_path, dek)
                .and_then(|store| {
                    store.erase_direct(peer_hash, &target, for_everyone, min_store::now_ms())
                })
                .map(drop)
                .map_err(FfiError::from)
        })
        .await
        .map_err(|e| FfiError::Io(format!("delete_message: {e}")))??;
        drop(guard);
        Ok(())
    }

    /// A-S4d: initiate a PQXDH→MLS secure session with the peer (HIT-only).
    /// Kotlin calls it on a tap on the Shield indicator of the chat header.
    /// Idempotent: already Established / Pending = no-op in core. Completion
    /// arrives via `NodeEvent::SecureSessionEstablished/Failed`.
    pub async fn establish_secure_session(&self, dest_hash_hex: String) -> Result<(), FfiError> {
        let dest_hash = parse_dest_hash(&dest_hash_hex)?;
        self.dispatch_command(CoreCommand::EstablishSecureSession { dest_hash })
            .await
    }

    /// FT-1: bootstrap of identity exchange when adding a contact via QR.
    /// The QR carries only dest_hash (without the pub key), so core does an
    /// immediate self-announce (the peer learns our pub key → can
    /// verify our incoming messages) + PathRequest for `dest_hash` (we
    /// learn the path/identity of the peer — it answers with a self-announce). Without
    /// this, the first message to a QR contact parks in MISS until the next
    /// periodic announce tick. Kotlin calls it in `onConfirm` of
    /// NewChatDialog after the QR scan. Idempotent; light-weight (NOT a Link).
    pub async fn resolve_contact(&self, dest_hash_hex: String) -> Result<(), FfiError> {
        let dest_hash = parse_dest_hash(&dest_hash_hex)?;
        self.dispatch_command(CoreCommand::ResolveContact { dest_hash })
            .await
    }

    /// TASK-581: the requests for a conversation not accepted yet, oldest
    /// first, as LXMF addresses in hex (`NodeEvent::ContactRequest`).
    /// Read-only: a store read, not a command to the node.
    pub fn contact_requests(&self, identity: String) -> Result<Vec<String>, FfiError> {
        let store = self.open_store(&identity)?;
        store
            .contact_requests()
            .map(|peers| peers.iter().map(hex::encode).collect())
            .map_err(FfiError::from)
    }

    /// TASK-581: accept the request of `peer_hash_hex`: it is an ordinary
    /// contact from now on, and its files follow the download policy.
    /// Declining is `forget_contact`, blocking `block_contact`.
    pub async fn accept_contact_request(
        &self,
        identity: String,
        peer_hash_hex: String,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let guard = self.state.lock().await;
        if let Some(running) = guard.as_ref() {
            return running.send_command(CoreCommand::AcceptContactRequest { peer_hash });
        }
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || {
            min_store::Store::open(&store_path, dek)
                .and_then(|store| store.contact_request_accept(&peer_hash))
                .map(drop)
                .map_err(FfiError::from)
        })
        .await
        .map_err(|e| FfiError::Io(format!("accept_contact_request: {e}")))??;
        drop(guard);
        Ok(())
    }

    /// TASK-871: this phone's clock was set, `by_secs` ahead (back, when
    /// negative). The contacts whose clocks now differ from it, or no longer
    /// do, come as `NodeEventMore::ContactClock`. Needs the running node.
    pub async fn own_clock_set(&self, by_secs: i64) -> Result<(), FfiError> {
        let guard = self.state.lock().await;
        let running = guard.as_ref().ok_or(FfiError::NotRunning)?;
        running.send_command(CoreCommand::OwnClockSet { by_secs })
    }

    /// TASK-657: «Быть видимым»: open a window of `minutes` (1 to 60) in
    /// which the direct neighbours see a short code; the core answers with
    /// `NodeEvent::VisibleWindow`. Needs the running node.
    pub async fn be_visible(&self, minutes: u32) -> Result<(), FfiError> {
        let guard = self.state.lock().await;
        let running = guard.as_ref().ok_or(FfiError::NotRunning)?;
        running.send_command(CoreCommand::BeVisible { minutes })
    }

    /// TASK-657: close the visible window now; `NodeEvent::VisibleWindowEnded`
    /// follows. Nothing to do without a running node.
    pub async fn stop_visible(&self) -> Result<(), FfiError> {
        let guard = self.state.lock().await;
        match guard.as_ref() {
            Some(running) => running.send_command(CoreCommand::StopVisible),
            None => Ok(()),
        }
    }

    /// TASK-593: block the contact `peer_hash_hex`: its meeting secret is
    /// erased, so it no longer finds this device on the pair's addresses, in
    /// the pair's mailbox or next to it. Hiding its messages stays with the
    /// app. Unblocking brings no secret back; the contact is added again by
    /// a card.
    pub async fn block_contact(
        &self,
        identity: String,
        peer_hash_hex: String,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let guard = self.state.lock().await;
        if let Some(running) = guard.as_ref() {
            return running.send_command(CoreCommand::BlockContact { peer_hash });
        }
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || {
            min_store::Store::open(&store_path, dek)
                .and_then(|store| store.rendezvous_forget(&peer_hash))
                .map(drop)
                .map_err(FfiError::from)
        })
        .await
        .map_err(|e| FfiError::Io(format!("block_contact: {e}")))??;
        drop(guard);
        Ok(())
    }

    /// Contact-delete S3: hard-wipe of all per-peer 1:1 states by
    /// `peer_hash_hex` (16B dest_hash in hex). Clears inbox/outbox/
    /// known_destinations (Store) + in-memory `path_table` + running
    /// `ratchet_registry`. **Does NOT touch** `mls_state` (a separate
    /// `reset_ratchet`) nor `nonce_journal` (global replay protection).
    /// Idempotent. The Android `ContactStore` (alias/QR/verified) is cleared by the
    /// caller (Kotlin) — here only the Rust state.
    ///
    /// TASK-492 (1): with no node running, `identity`'s store is wiped
    /// directly, as [`Self::delete_message`] does (there is no in-memory
    /// path or ratchet state to clear then). A locked key refuses here
    /// rather than leaving the rows to come back.
    pub async fn forget_contact(
        &self,
        identity: String,
        peer_hash_hex: String,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        // Held through the store write: a start in between would load the
        // rows the write is about to erase.
        let guard = self.state.lock().await;
        if let Some(running) = guard.as_ref() {
            return running.send_command(CoreCommand::ForgetContact { peer_hash });
        }
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        tokio::task::spawn_blocking(move || {
            min_store::Store::open(&store_path, dek)
                .and_then(|mut store| store.forget_contact(&peer_hash))
                .map(drop)
                .map_err(FfiError::from)
        })
        .await
        .map_err(|e| FfiError::Io(format!("forget_contact: {e}")))??;
        drop(guard);
        Ok(())
    }

    /// A-S1 S4a: reset the persisted MLS state for a peer — deletes the row
    /// `mls_state` by `peer_credential_pk_hex` (= the same hex that came in
    /// `NodeEvent::SessionDesyncDetected`). Idempotent: silently ok if the
    /// row is already gone. **Does NOT initiate** a new handshake automatically;
    /// the UI must separately call `establish_secure_session(dest_hash)`
    /// if a fresh BUNDLE_REQUEST is needed.
    pub async fn reset_ratchet(&self, peer_credential_pk_hex: String) -> Result<(), FfiError> {
        let peer_credential_pk = hex::decode(&peer_credential_pk_hex)
            .map_err(|_| FfiError::InvalidArgument("peer_credential_pk_hex: not hex".into()))?;
        self.dispatch_command(CoreCommand::ResetRatchet { peer_credential_pk })
            .await
    }

    /// TASK-177: the rollback-anchor generation `identity`'s `messages.db`
    /// was last seen at; 0 if never anchored. The platform holds the other
    /// half of the anchor and compares the two before the node starts.
    pub fn rollback_anchor(&self, identity: String) -> Result<u64, FfiError> {
        self.open_store(&identity)?
            .rollback_anchor()
            .map_err(FfiError::from)
    }

    /// TASK-177: record the anchor generation the platform has just moved to.
    pub fn set_rollback_anchor(&self, identity: String, generation: u64) -> Result<(), FfiError> {
        self.open_store(&identity)?
            .set_rollback_anchor(generation)
            .map_err(FfiError::from)
    }

    /// TASK-177: drop the 1:1 MLS states of a `messages.db` the platform
    /// found rolled back; their peers rotate onto new handshakes. Refused
    /// while the node runs: its live sessions would save over the gap.
    pub async fn forget_rolled_back_states(
        &self,
        identity: String,
    ) -> Result<RolledBackStates, FfiError> {
        let guard = self.state.lock().await;
        if guard.is_some() {
            return Err(FfiError::AlreadyRunning);
        }
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        let found = tokio::task::spawn_blocking(move || {
            min_store::Store::open(&store_path, dek)
                .and_then(|mut store| store.forget_rolled_back_states())
                .map_err(FfiError::from)
        })
        .await
        .map_err(|e| FfiError::Io(format!("forget_rolled_back_states: {e}")))??;
        drop(guard);
        Ok(RolledBackStates {
            pair_sessions: found.pair_sessions as u32,
            groups: found.groups as u32,
        })
    }

    /// MSGR-READ: high-level helper for the UI "the user has the chat with
    /// the peer on screen". TASK-427: first marks every incoming row of the
    /// peer read in the store, so the mark survives a restart whatever the
    /// "Read receipts" setting; then, with `send_receipt`, sends the receipt
    /// up to the cursor (MAX lxmf_timestamp_f64 from the inbox for the peer).
    /// Empty inbox ⇒ no receipt (nothing to acknowledge). One export rather
    /// than two: one store open serves the mark and the cursor, and Kotlin
    /// says one fact, not two calls whose order matters.
    pub async fn mark_chat_read(
        &self,
        identity: String,
        peer_hash_hex: String,
        send_receipt: bool,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        // TASK-305: the open, the write and the read run off the async worker.
        let cursor = tokio::task::spawn_blocking(move || {
            min_store::Store::open(&store_path, dek)
                .and_then(|store| {
                    store.inbox_mark_peer_read(peer_hash)?;
                    store.inbox_max_lxmf_timestamp(peer_hash)
                })
                .map_err(FfiError::from)
        })
        .await
        .map_err(|e| FfiError::Io(format!("mark_chat_read join: {e}")))??;
        // TASK-834: the reader's step of the read tick, in the bug report's
        // journal: whether there was anything to acknowledge, and whether the
        // setting let the receipt go.
        tracing::info!(
            peer = %hex::encode(peer_hash),
            cursor = cursor.is_some(),
            send_receipt,
            "MSGR-READ: chat read on screen"
        );
        let Some(read_to_f64) = cursor.filter(|_| send_receipt) else {
            return Ok(()); // receipts off, or nothing from the peer to acknowledge
        };
        self.dispatch_command(CoreCommand::SendReadReceipt {
            peer_hash,
            read_to_f64,
        })
        .await
    }

    /// MSGR-REACT: send an emoji reaction to a message from the peer or to
    /// one's own message (self-react). `target_ts_f64` = `HistoryItem.
    /// lxmf_timestamp_f64` of the target row (the UI takes it straight from ChatMsg).
    /// `emoji=""` ⇒ unreact (clear slot). node_loop does local echo
    /// synchronously (the UI is updated via the `ReactionApplied` event at once,
    /// without waiting for delivery), then a HIT-only wire send (no path ⇒ silent
    /// drop). The command is async, returns no status (volatile meta).
    pub async fn send_reaction(
        &self,
        peer_hash_hex: String,
        target_ts_f64: f64,
        emoji: String,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::SendReaction {
            peer_hash,
            target_ts_f64,
            emoji,
        })
        .await
    }

    /// TASK-426: the user started the peer's voice note with LXMF stamp
    /// `voice_ts_f64` (`HistoryItem.lxmf_timestamp_f64`). The store marks
    /// the incoming row heard the first time only
    /// (`Store::inbox_mark_heard`), and the peer is told (`min:heard`) only
    /// on that step and with `send_receipt` (the "Read receipts" setting):
    /// it learns of a voice heard once in its life, never of a replay, and
    /// never of one first heard with the setting off — turning it on later
    /// sends nothing for it. Owed until the peer's announce if it is away.
    pub async fn mark_voice_heard(
        &self,
        identity: String,
        peer_hash_hex: String,
        voice_ts_f64: f64,
        send_receipt: bool,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let store_path = self.store_path_off_worker(&identity).await?;
        let dek = self.dek_unlocked()?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        // TASK-305: the open and the write run off the async worker.
        let first = tokio::task::spawn_blocking(move || {
            min_store::Store::open(&store_path, dek)
                .and_then(|store| {
                    store.inbox_mark_heard(peer_hash, voice_ts_f64, now_ms, send_receipt)
                })
                .map_err(FfiError::from)
        })
        .await
        .map_err(|e| FfiError::Io(format!("mark_voice_heard join: {e}")))??;
        if !first {
            return Ok(()); // reported before, no such voice, or receipts off
        }
        self.dispatch_command(CoreCommand::SendHeardReceipt {
            peer_hash,
            voice_ts_f64,
        })
        .await
    }

    /// MSGR-TYPING (meta-LXMF): ping the peer with a typing marker. Send-side
    /// debounce ≥5s between sends is controlled by the UI (Android side);
    /// here it is fire-and-forget HIT-only. The receiver sees it → 8s indicator.
    pub async fn send_typing(&self, peer_hash_hex: String) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::SendTyping { peer_hash })
            .await
    }

    /// SCRSEC-2 A (screen-policy): tell the peer the current state of toggle A
    /// (`no_screenshot`). Sent on opening the chat + when the toggle flips.
    /// HIT-only opportunistic; path-miss → silent drop.
    pub async fn send_screen_policy(
        &self,
        peer_hash_hex: String,
        no_screenshot: bool,
        no_forward: bool,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::SendScreenPolicy {
            peer_hash,
            no_screenshot,
            no_forward,
        })
        .await
    }

    /// MSGR-PROFILE (unit 16): send the peer our micro-avatar. The ceiling
    /// (`avatar_max_bytes`) is the geometry of ONE packet, not a matter of taste: the Resource path
    /// is not built in v1, so the photo must arrive in one opportunistic-
    /// packet. An empty avatar or one above the ceiling is refused here, before
    /// the node, which would drop it with only a log line (TASK-274).
    pub async fn send_avatar(
        &self,
        peer_hash_hex: String,
        avatar: Vec<u8>,
    ) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        if avatar.is_empty() || avatar.len() > min_node::MAX_AVATAR_BYTES {
            return Err(FfiError::InvalidArgument(format!(
                "avatar of {} bytes, the ceiling is 1..={}",
                avatar.len(),
                min_node::MAX_AVATAR_BYTES
            )));
        }
        self.dispatch_command(CoreCommand::SendAvatar { peer_hash, avatar })
            .await
    }

    /// TASK-361: ask the peer for a pair bug report. Draws the pair code,
    /// sends it to the peer and returns it: the asker's own report is
    /// `diag_export_paired(dir, code)`. Opportunistic, like all 1-1 meta: no
    /// path means no request, and the user can ask again.
    pub async fn send_diag_pair(&self, peer_hash_hex: String) -> Result<Vec<u8>, FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let code = rand::random::<[u8; min_node::DIAG_PAIR_CODE_LEN]>();
        self.dispatch_command(CoreCommand::SendDiagPair { peer_hash, code })
            .await?;
        Ok(code.to_vec())
    }

    /// MSGR-PROFILE: the avatar ceiling on the wire in bytes — so that Kotlin squeezes
    /// the picture to THE SAME boundary, not to its own copy of the number.
    pub fn avatar_max_bytes(&self) -> u32 {
        min_node::MAX_AVATAR_BYTES as u32
    }

    /// SCRSEC-2 notification: tell the peer "I took a screenshot of our chat".
    /// HIT-only opportunistic (mirror send_typing).
    pub async fn send_screenshot_taken(&self, peer_hash_hex: String) -> Result<(), FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        self.dispatch_command(CoreCommand::SendScreenshotTaken { peer_hash })
            .await
    }

    /// A-S4d: send an LXMF over an Established secure session.
    /// Strict-explicit: no session ⇒ the caller gets SendStatus::Failed
    /// via `NodeEvent::SendReceipt` (NOT a silent fallback).
    /// PQ-BODY-1 P1a: full 1-1 body parity with `send_lxmf`
    /// (ttl/reply/image/files). `PKT-F12-mtu-policy`: a large attachment travels
    /// as a Resource over the secure Link (with the same MLS ciphertext), NOT
    /// an opportunistic fallback; `Failed` stayed above the Resource ceiling.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_lxmf_secure(
        &self,
        send_id_hint: Option<String>,
        recipient_hash_hex: String,
        title: String,
        content: String,
        ttl_secs: Option<u32>,
        reply_quote: Option<String>,
        reply_to: Option<ReplyRef>,
        image: Option<Attachment>,
        files: Vec<Attachment>,
    ) -> Result<String, FfiError> {
        let recipient_hash = parse_dest_hash(&recipient_hash_hex)?;
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);
        self.dispatch_command(CoreCommand::SendLxmfSecure {
            send_id: send_id.clone(),
            recipient_hash,
            title: title.into_bytes(),
            content: content.into_bytes(),
            ttl_secs,
            reply_to: ReplyRef::outgoing(reply_to),
            reply_quote,
            image: image.map(|a| (a.name, a.bytes)),
            files: files.into_iter().map(|a| (a.name, a.bytes)).collect(),
        })
        .await?;
        Ok(send_id)
    }
}

/// What a row of the "waiting for transport" queue carries besides its text
/// (TASK-332): an inline image and file, a file by reference, or a voice note.
struct OfflineAttach<'a> {
    image: Option<&'a Attachment>,
    file: Option<&'a Attachment>,
    file_id: Option<[u8; min_crypto::file_seal::FILE_ID_LEN]>,
    voice: bool,
}

impl NodeApi {
    /// The one write of the "waiting for transport" queue behind the three
    /// `queue_*_offline` exports, so they share one direct store opening.
    #[allow(clippy::too_many_arguments)]
    fn queue_offline(
        &self,
        identity: &str,
        send_id_hint: Option<String>,
        recipient_hash_hex: &str,
        title: String,
        content: String,
        ttl_secs: Option<u32>,
        reply_quote: Option<String>,
        reply_to: Option<ReplyRef>,
        attach: OfflineAttach<'_>,
    ) -> Result<String, FfiError> {
        let recipient_hash = parse_dest_hash(recipient_hash_hex)?;
        let send_id = send_id_hint.unwrap_or_else(generate_send_id);
        let store = self.open_store(identity)?;
        if let Some(file_id) = attach.file_id {
            store
                .file_info(&file_id)
                .map_err(FfiError::from)?
                .ok_or_else(|| FfiError::NotFound("file".into()))?;
        }
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let title_bytes = title.into_bytes();
        let content_bytes = content.into_bytes();
        let quote_bytes = reply_quote.map(|q| q.into_bytes());
        store
            .outbox_insert_awaiting_transport(min_store::outbox::OutboxInsertFull {
                send_id: &send_id,
                dest_hash: recipient_hash,
                payload: &[],
                payload_kind: min_store::outbox::PayloadKind::Empty,
                title: if title_bytes.is_empty() {
                    None
                } else {
                    Some(&title_bytes[..])
                },
                content: &content_bytes,
                now_ms,
                // The same calculation as `min_node::ttl_deadline`: the TTL is counted
                // from the moment of writing, not from the moment of sending — otherwise a
                // message that lay in the queue for a week would get a fresh lifetime at
                // the recipient.
                expires_at_ms: ttl_secs.map(|s| now_ms + (s as i64) * 1000),
                reply_to: reply_to
                    .filter(|r| r.lxmf_timestamp_f64.is_finite())
                    .map(Into::into),
                reply_quote: quote_bytes.as_deref(),
                // The wire timestamp will appear once the frame is really assembled.
                lxmf_timestamp_f64: None,
                image_bytes: attach.image.map(|a| a.bytes.as_slice()),
                image_type: attach.image.map(|a| a.name.as_str()),
                file_name: attach.file.map(|f| f.name.as_bytes()),
                file_bytes: attach.file.map(|f| f.bytes.as_slice()),
                file_id: attach.file_id.as_ref(),
                voice: attach.voice,
            })
            .map_err(FfiError::from)?;
        Ok(send_id)
    }
}
