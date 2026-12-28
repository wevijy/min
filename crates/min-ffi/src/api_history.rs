// SPDX-License-Identifier: Apache-2.0
//! History exports of `NodeApi`: saved messages, PQ bindings, chat history and search, attachments and group history.
//!
//! Moved out of `lib.rs` verbatim (TASK-167 row J).

use super::*;
use std::collections::HashMap;

#[uniffi::export]
impl NodeApi {
    /// Unit 12 ("Favourites"): save a note to yourself. The row goes into
    /// `outbox` with status `local` and the address of ITS OWN LXMF delivery, so
    /// "Favourites" is an ordinary 1:1 chat for `history`/`search_messages`, not
    /// a fourth feed entity and not a new table.
    ///
    /// The store-direct path, like `history`: **the node loop is not needed**. This is not
    /// a convenience but a requirement — the note must be saved on a disabled
    /// transport, otherwise it would inherit `SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`
    /// (without a single enabled transport the node does not start, and the write via
    /// `dispatch_command` does not reach the DB at all).
    ///
    /// Returns the note's `send_id` — by it the note is later deleted
    /// [`Self::saved_delete`].
    pub fn saved_add(&self, identity: String, text: String) -> Result<String, FfiError> {
        if text.trim().is_empty() {
            return Err(FfiError::InvalidArgument("empty note".into()));
        }
        let me = self.saved_dest_hash(&identity)?;
        let store_path = self.store_path(&identity)?;
        let store =
            min_store::Store::open(&store_path, self.dek_unlocked()?).map_err(FfiError::from)?;
        let send_id = format!("note-{}", generate_send_id());
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        store
            .outbox_insert_local_note(&send_id, me, text.as_bytes(), now_ms)
            .map_err(FfiError::from)?;
        Ok(send_id)
    }

    /// TASK-457: a note with a picture, a voice note or a small file inline,
    /// kept in the note's own sealed columns as a sent message keeps them:
    /// `image.name` is the picture's type tag and `file.name` the file's
    /// name, as for [`Self::send_lxmf`]; `voice` marks `file` a voice note.
    /// Store-direct, like [`Self::saved_add`]: no node, no wire.
    pub fn saved_add_inline(
        &self,
        identity: String,
        text: String,
        image: Option<Attachment>,
        file: Option<Attachment>,
        voice: bool,
    ) -> Result<String, FfiError> {
        if text.trim().is_empty() && image.is_none() && file.is_none() {
            return Err(FfiError::InvalidArgument("empty note".into()));
        }
        if voice && file.is_none() {
            return Err(FfiError::InvalidArgument(
                "voice note without a file".into(),
            ));
        }
        let (store, me, send_id, now_ms) = self.note_scene(&identity)?;
        store
            .outbox_insert_note(min_store::outbox::NoteInsert {
                send_id: &send_id,
                dest_hash: me,
                content: text.as_bytes(),
                now_ms,
                image_bytes: image.as_ref().map(|a| a.bytes.as_slice()),
                image_type: image.as_ref().map(|a| a.name.as_str()),
                file_name: file.as_ref().map(|a| a.name.as_bytes()),
                file_bytes: file.as_ref().map(|a| a.bytes.as_slice()),
                file_id: None,
                voice,
            })
            .map_err(FfiError::from)?;
        Ok(send_id)
    }

    /// TASK-457: a note naming a file of the files store: one imported with
    /// [`Self::file_import_fd`], or one a chat holds, forwarded to Saved.
    /// Nothing is copied: the note is one more reference to the same sealed
    /// file, which then lives while any message or note names it. Refused
    /// unless the file's content is on this device: a note cannot pull it.
    pub fn saved_add_file(
        &self,
        identity: String,
        text: String,
        file_id_hex: String,
    ) -> Result<String, FfiError> {
        let file_id = super::api_files::parse_file_id(&file_id_hex)?;
        let (store, me, send_id, now_ms) = self.note_scene(&identity)?;
        if !store.file_held(&file_id).map_err(FfiError::from)? {
            return Err(FfiError::NotFound(format!(
                "file {file_id_hex} is not on this device"
            )));
        }
        store
            .outbox_insert_note(min_store::outbox::NoteInsert {
                send_id: &send_id,
                dest_hash: me,
                content: text.as_bytes(),
                now_ms,
                file_id: Some(&file_id),
                ..Default::default()
            })
            .map_err(FfiError::from)?;
        Ok(send_id)
    }

    /// TASK-457: the inline attachment of the note `send_id`, for the
    /// bubble's lazy read; a note has no wire timestamp for
    /// [`Self::attachment_for`]. `Ok(None)` when there is no such note.
    pub fn saved_attachment(
        &self,
        identity: String,
        send_id: String,
    ) -> Result<Option<AttachmentBlob>, FfiError> {
        let store = self.open_store(&identity)?;
        let row = store
            .outbox_note_attachment(&send_id)
            .map_err(FfiError::from)?;
        Ok(row.map(|a| AttachmentBlob {
            image_bytes: a.image_bytes,
            image_type: a.image_type,
            file_name: a
                .file_name
                .map(|n| String::from_utf8_lossy(&n).into_owned()),
            file_bytes: a.file_bytes,
        }))
    }

    /// Unit 12: delete a note by `send_id`. `false` = there is no such note
    /// (including when `send_id` points to a real message — the gate
    /// `status = 'local'` sits in the DELETE itself, not here).
    pub fn saved_delete(&self, identity: String, send_id: String) -> Result<bool, FfiError> {
        let store_path = self.store_path(&identity)?;
        let store =
            min_store::Store::open(&store_path, self.dek_unlocked()?).map_err(FfiError::from)?;
        store.outbox_delete_local(&send_id).map_err(FfiError::from)
    }

    /// Unit 12: the "Favourites" chat address = the own LXMF delivery address.
    /// The same one that `identity_load().destination_hash_hex` returns — and
    /// this is frozen by a test: if they diverged, the notes would go to a chat that is
    /// not on the screen.
    pub fn saved_chat_hash(&self, identity: String) -> Result<String, FfiError> {
        Ok(hex::encode(self.saved_dest_hash(&identity)?))
    }

    /// `ONBOARD-PQ-BOUND-NOT-IN-UI`: PQ binding of a single peer.
    ///
    /// Read-only path: the live node is NOT needed, the answer lies entirely in
    /// `known_destinations` (`KnownDest::is_pq_bound` distinguishes
    /// `HYBRID_PUBLIC_LEN` from `CORE_PUBLIC_LEN`), and a third state is given by
    /// the absence of a row. Synchronous — this is a store read, not a command to the node.
    pub fn pq_binding(
        &self,
        identity: String,
        peer_hash_hex: String,
    ) -> Result<PqBinding, FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let store = self.open_store(&identity)?;
        binding_of(&store, peer_hash).map_err(FfiError::from)
    }

    /// TASK-909: whether this device holds a pair secret with the peer. It is
    /// erased when the person blocks the peer; without it nothing sent reaches
    /// a phone, which does not answer on its permanent address, until the two
    /// exchange contact cards. Separate from [`Self::pq_binding`]: the key may
    /// be known with no pair, and unknown with one. Read-only, like it.
    pub fn has_pair(&self, identity: String, peer_hash_hex: String) -> Result<bool, FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let store = self.open_store(&identity)?;
        let secrets = store.rendezvous_get(&peer_hash).map_err(FfiError::from)?;
        Ok(secrets.is_some())
    }

    /// TASK-691: when this device last heard [`peer_hash_hex`] — the wall-clock
    /// millis of `known_destinations.last_seen_ms`, which the node writes on a
    /// fresh announce of the peer and when the peer's keys are bound. `None`
    /// when the peer was never heard (no row, or a row seeded with no time).
    ///
    /// The chat header says "seen N ago" from it for a peer it cannot reach;
    /// the time of the last message would lie there, since one's own message
    /// is no sign of the peer. Read-only, like [`Self::pq_binding`]: the live
    /// node is not needed.
    pub fn peer_last_heard_ms(
        &self,
        identity: String,
        peer_hash_hex: String,
    ) -> Result<Option<i64>, FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let store = self.open_store(&identity)?;
        let row = store.known_dest_get(peer_hash).map_err(FfiError::from)?;
        Ok(row.map(|kd| kd.last_seen_ms).filter(|ms| *ms > 0))
    }

    /// Batch variant of [`Self::pq_binding`] for a list of contacts: one
    /// trip through FFI and ONE opening of the store for the whole list instead of
    /// opening per row.
    ///
    /// **The order of the response matches the order of the input, the length matches.**
    /// An unknown peer gives [`PqBinding::Unknown`], not a skip: a skip would
    /// shift the indices, and the UI would silently attribute the state to a neighbouring row.
    ///
    /// Malformed hex is an error of the CALLER, not an "unknown peer", so
    /// the method refuses as a whole rather than substituting `Unknown`: the substitution
    /// would hide a typo in the UI code under the guise of a legitimate state.
    pub fn pq_bindings(
        &self,
        identity: String,
        peer_hash_hexes: Vec<String>,
    ) -> Result<Vec<PqBinding>, FfiError> {
        let hashes: Vec<[u8; ADDRESS_LEN]> = peer_hash_hexes
            .iter()
            .map(|h| parse_dest_hash(h))
            .collect::<Result<_, _>>()?;
        let store = self.open_store(&identity)?;
        hashes
            .into_iter()
            .map(|h| binding_of(&store, h).map_err(FfiError::from))
            .collect()
    }

    /// Rebuild the chat history from the on-device `messages.db`. The node loop does NOT
    /// have to be running — read-only path, it opens the Store directly. `limit` —
    /// TASK-512: the last `limit` messages of each chat, both sides
    /// together, so every chat is listed and shows both sides over the same
    /// stretch of time. A message erased under a lock is not shown
    /// (TASK-508). Returns a flat list sorted by `timestamp_ms` ASC; Android
    /// groups by `peer_hash_hex`. Empty/nonexistent store → `Ok(vec![])`.
    pub fn history(&self, identity: String, limit: u32) -> Result<Vec<HistoryItem>, FfiError> {
        let store_path = self.store_path(&identity)?;
        let store =
            min_store::Store::open(&store_path, self.dek_unlocked()?).map_err(FfiError::from)?;
        let n = limit as usize;
        let mut items: Vec<HistoryItem> = Vec::new();

        let inbox = store.inbox_list_lite_per_chat(n).map_err(FfiError::from)?;
        if store.unreadable_rows_skipped() > 0 {
            tracing::warn!(
                unreadable = store.unreadable_rows_skipped(),
                "TASK-303: inbox rows that do not decrypt were left out of the history"
            );
        }
        if store.newer_rows_skipped() > 0 {
            tracing::warn!(
                newer = store.newer_rows_skipped(),
                "TASK-697: inbox rows a newer Min sealed were left out of the history"
            );
        }
        for e in inbox {
            items.push(inbox_item(&store, e));
        }
        for e in store.outbox_list_lite_per_chat(n).map_err(FfiError::from)? {
            items.push(outbox_item(&store, e));
        }
        items.sort_by_key(|i| i.timestamp_ms);
        Ok(items)
    }

    /// TASK-668: the messages of the chat with `peer_hash_hex` dated
    /// `from_ms..=to_ms`, both sides, as [`Self::history`] gives them and
    /// sorted the same way. The app reads the stretch between a search hit
    /// and the oldest message it holds, so the hit's chat can be scrolled to
    /// it; [`Self::history`] holds only the last messages of each chat.
    pub fn history_chat_between(
        &self,
        identity: String,
        peer_hash_hex: String,
        from_ms: i64,
        to_ms: i64,
    ) -> Result<Vec<HistoryItem>, FfiError> {
        let peer = parse_dest_hash(&peer_hash_hex)?;
        let store_path = self.store_path(&identity)?;
        let store =
            min_store::Store::open(&store_path, self.dek_unlocked()?).map_err(FfiError::from)?;
        let mut items: Vec<HistoryItem> = Vec::new();
        for e in store
            .inbox_list_lite_chat_between(peer, from_ms, to_ms)
            .map_err(FfiError::from)?
        {
            items.push(inbox_item(&store, e));
        }
        for e in store
            .outbox_list_lite_chat_between(peer, from_ms, to_ms)
            .map_err(FfiError::from)?
        {
            items.push(outbox_item(&store, e));
        }
        items.sort_by_key(|i| i.timestamp_ms);
        Ok(items)
    }

    /// TASK-537: the last `limit` messages of the chat with `peer_hash_hex`
    /// dated `before_ms` or earlier, both sides counted together, as
    /// [`Self::history`] gives them and sorted the same way. The app reads
    /// the next page when the reader scrolls up to the oldest message it
    /// holds; the page may hold that message again. Fewer than `limit` rows
    /// mean the chat starts there.
    pub fn history_chat_before(
        &self,
        identity: String,
        peer_hash_hex: String,
        before_ms: i64,
        limit: u32,
    ) -> Result<Vec<HistoryItem>, FfiError> {
        let peer = parse_dest_hash(&peer_hash_hex)?;
        let store_path = self.store_path(&identity)?;
        let store =
            min_store::Store::open(&store_path, self.dek_unlocked()?).map_err(FfiError::from)?;
        let n = limit as usize;
        let mut items: Vec<HistoryItem> = Vec::new();
        for e in store
            .inbox_list_lite_chat_before(peer, before_ms, n)
            .map_err(FfiError::from)?
        {
            items.push(inbox_item(&store, e));
        }
        for e in store
            .outbox_list_lite_chat_before(peer, before_ms, n)
            .map_err(FfiError::from)?
        {
            items.push(outbox_item(&store, e));
        }
        items.sort_by_key(|i| i.timestamp_ms);
        Ok(items)
    }

    /// TASK-537: for each chat, by its `peer_hash_hex`, how many unread
    /// messages lie before the last `limit` ones, which are all that
    /// [`Self::history`] with the same `limit` gives. Chats with none are
    /// left out.
    pub fn history_unread_older(
        &self,
        identity: String,
        limit: u32,
    ) -> Result<HashMap<String, u32>, FfiError> {
        let store_path = self.store_path(&identity)?;
        let store =
            min_store::Store::open(&store_path, self.dek_unlocked()?).map_err(FfiError::from)?;
        Ok(store
            .inbox_unread_older_per_chat(limit as usize)
            .map_err(FfiError::from)?
            .into_iter()
            .map(|(peer, n)| (hex::encode(peer), u32::try_from(n).unwrap_or(u32::MAX)))
            .collect())
    }

    /// MSGR-SEARCH: global substring (case-insensitive) search over the bodies
    /// of messages in all 1:1 chats. Read-only path like `history()` — it opens the
    /// Store directly, the node loop is not needed. Decode-on-query over Tier-2 sealed
    /// (decryption at the moment of the query). `limit` — the maximum number of matches; an empty
    /// query → `Ok(vec![])`. Returns the freshest first. On a locked Store
    /// (`SEC-9`) it returns `FfiError::Store` (the search is honestly refused, without plaintext).
    ///
    /// One call searches one page of the newest messages: `cursor` `None`
    /// starts at the newest, the page's `next` continues into older ones and
    /// is `None` once everything kept has been searched.
    pub fn search_messages(
        &self,
        identity: String,
        query: String,
        limit: u32,
        cursor: Option<SearchCursor>,
    ) -> Result<SearchPage, FfiError> {
        let store_path = self.store_path(&identity)?;
        let store =
            min_store::Store::open(&store_path, self.dek_unlocked()?).map_err(FfiError::from)?;
        let page = store
            .search_messages(&query, limit as usize, cursor.map(Into::into))
            .map_err(FfiError::from)?;
        Ok(page.into())
    }

    /// Unit 13: the same search, but INSIDE one chat. The narrowing is done by the Store
    /// (before the cut by `limit`) — filtering the global result on the
    /// UI side is not allowed: `limit` cuts it by time across all chats, and the match of the
    /// needed chat disappears as soon as a neighbouring chat fills `limit` with fresh entries
    /// (measurement `arm_before_narrowing_outside_loses_the_chat` in min-store).
    /// `peer_hash_hex` — the same chat key as for `history()`. Paged like
    /// `search_messages`; `scanned` counts only this chat's messages.
    pub fn search_messages_in_chat(
        &self,
        identity: String,
        peer_hash_hex: String,
        query: String,
        limit: u32,
        cursor: Option<SearchCursor>,
    ) -> Result<SearchPage, FfiError> {
        let peer = parse_dest_hash(&peer_hash_hex)?;
        let store_path = self.store_path(&identity)?;
        let store =
            min_store::Store::open(&store_path, self.dek_unlocked()?).map_err(FfiError::from)?;
        let page = store
            .search_messages_in_chat(peer, &query, limit as usize, cursor.map(Into::into))
            .map_err(FfiError::from)?;
        Ok(page.into())
    }

    /// PROD-ANDROID-ATTACH-RAM: lazily load the bytes of the attachment of ONE row of
    /// the history by `(peer_hash_hex, mine, lxmf_ts_f64)`. `mine=true` → outbox,
    /// otherwise inbox (resolver `(dest/from_hash, lxmf_timestamp_f64)` — the same
    /// as for edit/react). `Ok(None)` if the row is absent (pre-v17 / NULL lxmf_ts).
    /// The UI calls this off-Main when rendering a picture / ▶voice (PROD-ANDROID-CONC).
    pub fn attachment_for(
        &self,
        identity: String,
        peer_hash_hex: String,
        mine: bool,
        lxmf_ts_f64: f64,
    ) -> Result<Option<AttachmentBlob>, FfiError> {
        let peer_hash = parse_dest_hash(&peer_hash_hex)?;
        let store_path = self.store_path(&identity)?;
        let store =
            min_store::Store::open(&store_path, self.dek_unlocked()?).map_err(FfiError::from)?;
        let row = if mine {
            store.outbox_get_attachment(peer_hash, lxmf_ts_f64)
        } else {
            store.inbox_get_attachment(peer_hash, lxmf_ts_f64)
        }
        .map_err(FfiError::from)?;
        Ok(row.map(|a| AttachmentBlob {
            image_bytes: a.image_bytes,
            image_type: a.image_type,
            file_name: a
                .file_name
                .map(|n| String::from_utf8_lossy(&n).into_owned()),
            file_bytes: a.file_bytes,
        }))
    }

    /// F5-group-history-ffi: history of application messages of a group from the
    /// on-device `messages.db` (mirror of [`Self::history`] for 1:1 chats). The node
    /// loop does NOT have to run — read-only path. Returns the rows
    /// sorted by `ts_ms` ASC (incoming + outgoing mixed in the
    /// order they appeared). Empty/nonexistent store → `Ok(vec![])`.
    pub fn group_history(
        &self,
        identity: String,
        group_id_hex: String,
        limit: u32,
    ) -> Result<Vec<GroupHistoryItem>, FfiError> {
        let group_id = hex::decode(&group_id_hex)
            .map_err(|e| FfiError::InvalidArgument(format!("group_id hex: {e}")))?;
        let store_path = self.store_path(&identity)?;
        let store =
            min_store::Store::open(&store_path, self.dek_unlocked()?).map_err(FfiError::from)?;
        let entries = store
            .group_history(&group_id, limit as i64)
            .map_err(FfiError::from)?;
        let items: Vec<GroupHistoryItem> = entries
            .into_iter()
            .map(|e| GroupHistoryItem {
                group_id_hex: hex::encode(&e.group_id),
                sender_hex: (e.sender != min_store::GROUP_AUTHOR_UNKNOWN)
                    .then(|| hex::encode(e.sender)),
                sender_key_hex: e.sender_key.map(hex::encode),
                mine: e.mine,
                text: String::from_utf8_lossy(&e.plaintext).into_owned(),
                ts_ms: e.ts_ms,
                pending: e.pending_send_id.is_some(),
                row_id: e.id,
            })
            .collect();
        Ok(items)
    }

    /// TASK-417: delete one message of a group on this device: its row is
    /// erased, and a copy that arrives later (a catch-up) is not stored
    /// again. Any message, ours or another member's; deleting for everyone
    /// in a group needs a wire format the groups do not have yet. The node
    /// loop does not have to run. `false` = the group holds no such row.
    /// Not for a `pending` row: its send is queued in the node and still
    /// goes out.
    pub fn delete_group_message_for_me(
        &self,
        identity: String,
        group_id_hex: String,
        row_id: i64,
    ) -> Result<bool, FfiError> {
        let group_id = hex::decode(&group_id_hex)
            .map_err(|e| FfiError::InvalidArgument(format!("group_id hex: {e}")))?;
        let store = self.open_store(&identity)?;
        store
            .group_erase(&group_id, row_id, min_store::now_ms())
            .map_err(FfiError::from)
    }

    // ---- Lifecycle (async, Phase 2) ----
}

impl NodeApi {
    /// TASK-457: what every note write needs: the store, the Saved chat's
    /// address, a fresh note id and the time.
    fn note_scene(
        &self,
        identity: &str,
    ) -> Result<(min_store::Store, [u8; ADDRESS_LEN], String, i64), FfiError> {
        let me = self.saved_dest_hash(identity)?;
        let store = self.open_store(identity)?;
        let send_id = format!("note-{}", generate_send_id());
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        Ok((store, me, send_id, now_ms))
    }
}

/// TASK-468: the file name a history row shows. A row keeps the name of an
/// inline file itself; a file sent by reference is named by its row in the
/// files store, and by nothing once that row is gone.
fn file_name_of(
    store: &min_store::Store,
    inline: Option<Vec<u8>>,
    file_id: Option<[u8; min_crypto::file_seal::FILE_ID_LEN]>,
) -> Option<String> {
    if let Some(name) = inline {
        return Some(String::from_utf8_lossy(&name).into_owned());
    }
    let info = store.file_info(&file_id?).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "TASK-468: referenced file unreadable");
        None
    });
    info.map(|f| f.name)
}

/// TASK-433: the quote a history row shows. A reply that names its target
/// quotes this device's copy of it, and nothing once that copy is gone; a
/// reply in the old format keeps the snippet it was stored with.
fn reply_quote_of(
    store: &min_store::Store,
    peer: [u8; ADDRESS_LEN],
    reply_to: Option<min_store::reply::ReplyTo>,
    snippet: Option<Vec<u8>>,
) -> Option<String> {
    let Some(target) = reply_to else {
        return snippet.map(|q| String::from_utf8_lossy(&q).into_owned());
    };
    store.reply_target_text(peer, target).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "TASK-433: reply target unreadable");
        None
    })
}

/// One incoming row as the history gives it.
fn inbox_item(store: &min_store::Store, e: min_store::inbox::InboxEntry) -> HistoryItem {
    HistoryItem {
        peer_hash_hex: hex::encode(e.from_hash),
        mine: false,
        text: String::from_utf8_lossy(&e.content).into_owned(),
        title: e.title.map(|t| String::from_utf8_lossy(&t).into_owned()),
        timestamp_ms: e.received_at_ms,
        status: MsgStatus::Delivered,
        failure: None,
        send_id: None,
        verified: true,
        read: e.read,
        reply_quote: reply_quote_of(store, e.from_hash, e.reply_to, e.reply_quote),
        reply_to: e.reply_to.map(ReplyRef::from),
        read_at_ms: None,
        heard_at_ms: e.heard_at_ms,
        lxmf_timestamp_f64: e.lxmf_timestamp_f64,
        reaction_mine_emoji: e.reaction_mine_emoji,
        reaction_theirs_emoji: e.reaction_theirs_emoji,
        edit_content: e
            .edit_content
            .map(|c| String::from_utf8_lossy(&c).into_owned()),
        edit_at_ms: e.edit_at_ms,
        deleted_at_ms: e.deleted_at_ms,
        // PROD-ANDROID-ATTACH-RAM: only metadata + size; bytes
        // are loaded lazily via attachment_for (lite-list without blob).
        image_type: e.image_type,
        file_name: file_name_of(store, e.file_name, e.file_id),
        image_size: e.image_size,
        file_size: e.file_size,
        file_id_hex: e.file_id.map(hex::encode),
        voice: e.voice,
        attachments_dropped: e.attachments_dropped,
        arrival: e.arrival.map(Into::into),
        disappears: e.expires_at_ms.is_some(),
    }
}

/// One outgoing row as the history gives it.
fn outbox_item(store: &min_store::Store, e: min_store::outbox::OutboxEntry) -> HistoryItem {
    // outbox_list already filters content IS NOT NULL.
    let content = e.content.unwrap_or_default();
    HistoryItem {
        peer_hash_hex: hex::encode(e.dest_hash),
        mine: true,
        text: String::from_utf8_lossy(&content).into_owned(),
        title: e.title.map(|t| String::from_utf8_lossy(&t).into_owned()),
        timestamp_ms: e.created_at_ms,
        status: map_status(e.status, e.waiting_peer_since_ms),
        failure: map_failure(e.status, e.last_error.as_deref()),
        send_id: e.send_id,
        verified: true,
        read: true,
        reply_quote: reply_quote_of(store, e.dest_hash, e.reply_to, e.reply_quote),
        reply_to: e.reply_to.map(ReplyRef::from),
        read_at_ms: e.read_at_ms,
        heard_at_ms: e.heard_at_ms,
        lxmf_timestamp_f64: e.lxmf_timestamp_f64,
        reaction_mine_emoji: e.reaction_mine_emoji,
        reaction_theirs_emoji: e.reaction_theirs_emoji,
        edit_content: e
            .edit_content
            .map(|c| String::from_utf8_lossy(&c).into_owned()),
        edit_at_ms: e.edit_at_ms,
        deleted_at_ms: e.deleted_at_ms,
        // PROD-ANDROID-ATTACH-RAM: only metadata + size; bytes
        // are loaded lazily via attachment_for (lite-list without blob).
        image_type: e.image_type,
        file_name: file_name_of(store, e.file_name, e.file_id),
        image_size: e.image_size,
        file_size: e.file_size,
        file_id_hex: e.file_id.map(hex::encode),
        voice: e.voice,
        attachments_dropped: 0,
        arrival: None,
        disappears: e.expires_at_ms.is_some(),
    }
}
