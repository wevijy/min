// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.coroutine.launchFfi
import org.min.android.di.AppContainer
import org.min.android.media.imagePreview
import org.min.android.media.videoPreview
import org.min.android.store.ContactStore
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.chat.MsgStatus
import org.min.android.ui.chat.PendingReply
import org.min.android.ui.chat.PreviewLabels
import org.min.android.ui.chat.ReplyTarget
import org.min.android.ui.chat.chatPreviewText
import org.min.android.ui.chat.carriesInline
import org.min.android.ui.chat.deleteRef
import org.min.android.ui.chat.forwardText
import org.min.android.ui.chat.heldHere
import org.min.android.ui.chat.previewText
import org.min.android.ui.components.PagedHits
import timber.log.Timber
import uniffi.min_ffi.Attachment
import uniffi.min_ffi.AttachmentBlob
import uniffi.min_ffi.FfiException
import uniffi.min_ffi.ReplyRef
import uniffi.min_ffi.SearchCursor
import uniffi.min_ffi.SearchPage

/**
 * 1:1 message actions of [NodeViewModel] (TASK-323, the row-K pattern):
 * sends (opportunistic, secure, offline queue, retry), edits and deletes,
 * "Favorites" notes, read marks, search and lazy attachment reads. The
 * chat maps are the view model's; [publish] republishes them into its
 * [NodeUiState].
 */
class MessageActions internal constructor(
    private val app: MinApp,
    private val scope: CoroutineScope,
    private val state: MutableStateFlow<NodeUiState>,
    private val contactStore: ContactStore,
    private val msgMap: MutableMap<String, MutableList<ChatMsg>>,
    private val chatMap: MutableMap<String, ChatPreview>,
    private val publish: () -> Unit,
    private val nameFor: (String) -> String,
    private val selfDest: () -> String?,
) {
    /**
     * PROD-ANDROID-ATTACH-RAM: lazily load the attachment bytes of one history row
     * by `(peerHashHex, mine, lxmfTs)`. The bubble calls this when an image is rendered /
     * the ▶voice button is pressed. A blocking FFI (decrypt of the sealed blob) +
     * off-Main (Dispatchers.IO, PROD-ANDROID-CONC). `null` if the row is absent
     * (pre-v17 / NULL lxmf_ts) or on an FFI error.
     */
    suspend fun loadAttachment(
        peerHashHex: String,
        mine: Boolean,
        lxmfTs: Double,
    ): AttachmentBlob? {
        val identity = app.activeIdentity ?: return null
        return withContext(Dispatchers.IO) {
            runCatching {
                app.nodeRepository.attachmentFor(identity, peerHashHex, mine, lxmfTs)
            }.onFailure { Timber.w(it, "attachment load failed") }.getOrNull()
        }
    }

    /**
     * MSGR-SEARCH: global substring search over the message bodies of ALL
     * 1:1 chats (decode-on-query over Tier-2 sealed data in the Rust layer). Returns
     * matches with the resolved chat name, freshest first; an empty/blank
     * query → an empty list. Off-Main (Dispatchers.IO): the FFI opens the Store
     * and decrypts the bodies. Before onboarding (`activeIdentity == null`) → empty.
     *
     * One call is one page of the newest messages: [cursor] `null` starts there,
     * the result's `next` continues into older ones.
     */
    suspend fun searchMessages(
        query: String,
        cursor: SearchCursor?,
    ): PagedHits<MsgSearchResult, SearchCursor> {
        if (query.isBlank()) return PagedHits()
        val identity = app.activeIdentity ?: return PagedHits()
        val page = withContext(Dispatchers.IO) {
            runCatching {
                app.nodeRepository.searchMessages(identity, query, SEARCH_LIMIT, cursor)
            }.onFailure { Timber.w(it, "search failed") }.getOrNull()
        } ?: return PagedHits(failed = true) // TASK-518 (5): not "nothing found"
        return toPagedHits(page)
    }

    /**
     * Unit 13: search WITHIN one chat. The narrowing is done by the Rust layer, not by a
     * filter over the results of [searchMessages]: `SEARCH_LIMIT` cuts the global
     * results by time across all chats, so filtering from outside loses the match of the
     * target chat when a neighbour fills the limit with fresh hits (measured by
     * `arm_before_narrowing_outside_loses_the_chat` in min-store). The rest is
     * the same as global search: off-Main, read-only, freshest first, paged.
     */
    suspend fun searchInChat(
        peerHashHex: String,
        query: String,
        cursor: SearchCursor?,
    ): PagedHits<MsgSearchResult, SearchCursor> {
        if (query.isBlank()) return PagedHits()
        val identity = app.activeIdentity ?: return PagedHits()
        val page = withContext(Dispatchers.IO) {
            runCatching {
                app.nodeRepository
                    .searchMessagesInChat(identity, peerHashHex, query, SEARCH_LIMIT, cursor)
            }.onFailure { Timber.w(it, "in-chat search failed") }.getOrNull()
        } ?: return PagedHits(failed = true) // TASK-518 (5): not "nothing found"
        return toPagedHits(page)
    }

    /**
     * TASK-668: the chat [peerHashHex] read back from the store to [fromMs],
     * for a search hit older than the part of it the chat holds ([NodeViewModel]
     * reads only the last messages of each chat). The rows between [fromMs] and
     * the oldest message held go in front of it. Call on Main: the chat maps
     * live there (PROD-ANDROID-CONC); the read itself goes off it.
     */
    suspend fun loadChatBack(peerHashHex: String, fromMs: Long) {
        val identity = app.activeIdentity ?: return
        val oldest = msgMap[peerHashHex]?.firstOrNull { !it.system }?.timeMs ?: return
        if (fromMs >= oldest) return
        val items = withContext(Dispatchers.IO) {
            runCatching {
                app.nodeRepository.historyChatBetween(identity, peerHashHex, fromMs, oldest)
            }.onFailure { Timber.w(it, "older history read failed") }.getOrNull()
        } ?: return
        prependHistory(items, msgMap, peerHashHex)
        publish()
    }

    /**
     * TASK-537: the next older messages of the chat [peerHashHex], in front of
     * what it holds; [NodeViewModel] reads only the last ones of each chat. A
     * page may hold nothing to show (messages deleted), so it reads on until
     * one does or the chat starts. Call on Main, as [loadChatBack].
     *
     * @return whether the chat got any message.
     */
    suspend fun loadOlder(peerHashHex: String): Boolean {
        val identity = app.activeIdentity ?: return false
        var before = msgMap[peerHashHex]?.firstOrNull { !it.system }?.timeMs ?: return false
        while (true) {
            val items = withContext(Dispatchers.IO) {
                runCatching {
                    app.nodeRepository.historyChatBefore(identity, peerHashHex, before, OLDER_PAGE)
                }.onFailure { Timber.w(it, "older history read failed") }.getOrNull()
            } ?: return false
            if (prependHistory(items, msgMap, peerHashHex)) {
                publish()
                return true
            }
            val oldest = items.firstOrNull()?.timestampMs ?: return false
            if (items.size < OLDER_PAGE.toInt() || oldest >= before) return false
            before = oldest
        }
    }

    private fun toPagedHits(page: SearchPage): PagedHits<MsgSearchResult, SearchCursor> =
        PagedHits(
            hits = page.hits.map {
                MsgSearchResult(
                    peerHashHex = it.peerHashHex,
                    peerName = nameFor(it.peerHashHex),
                    mine = it.mine,
                    text = it.text,
                    timeMs = it.timestampMs,
                    lxmfTimestampF64 = it.lxmfTimestampF64,
                )
            },
            scanned = page.scanned.toInt(),
            next = page.next,
        )

    /**
     * MSGR-EDITDEL B5: request an edit of our outgoing message.
     * Local echo applies editContent/editAtMs to msgMap IMMEDIATELY (like Telegram —
     * an instant visual response); Rust self-applies the outbox in the background
     * + fans out a meta message to the peer. `lxmfTimestampF64` — the identifier from
     * ChatMsg; null ⇒ a legacy/pre-v8 row, nothing is done.
     *
     * TASK-501: with no node the core keeps the edit store-direct and sends
     * it at the next start; a refusal (a locked key) takes the echo back
     * and says so, instead of a "(edited)" the store never kept.
     */
    fun sendEdit(peerHashHex: String, lxmfTimestampF64: Double?, newContent: String) {
        if (lxmfTimestampF64 == null || newContent.isBlank()) return
        val identity = app.activeIdentity ?: return
        val list = msgMap[peerHashHex] ?: return
        val now = System.currentTimeMillis()
        val i = list.indexOfFirst { m ->
            m.lxmfTimestampF64 != null
                && kotlin.math.abs(m.lxmfTimestampF64 - lxmfTimestampF64) < 1e-9
        }
        val before = list.getOrNull(i)
        if (before != null) {
            list[i] = before.copy(editContent = newContent, editAtMs = now)
            previewEdit(peerHashHex, before.id)
            publish()
        }
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    app.nodeRepository.sendEdit(identity, peerHashHex, lxmfTimestampF64, newContent)
                }
            }.onFailure { e ->
                Timber.w(e, "sendEdit failed")
                if (before != null) undoEditEcho(peerHashHex, before, now)
                state.update { it.copy(error = newerAppNotice(e, R.string.err_edit_failed)) }
            }
        }
    }

    /** TASK-501: the echo of an edit stamped [echoAt] goes back to [before]. */
    private fun undoEditEcho(peerHashHex: String, before: ChatMsg, echoAt: Long) {
        val list = msgMap[peerHashHex] ?: return
        val i = list.indexOfFirst { it.id == before.id && it.editAtMs == echoAt }
        if (i < 0) return
        list[i] = list[i].copy(editContent = before.editContent, editAtMs = before.editAtMs)
        previewEdit(peerHashHex, before.id)
        publish()
    }

    /**
     * TASK-515 (2): the message [editedId] of the chat with [peerHashHex]
     * changed its text; the chat list shows the new one when it is the last.
     * The caller publishes.
     */
    internal fun previewEdit(peerHashHex: String, editedId: String) {
        val preview = chatMap[peerHashHex] ?: return
        val list = msgMap[peerHashHex] ?: return
        chatMap[peerHashHex] = NodeStateReducer.previewAfterEdit(preview, list, editedId, app.previewLabels())
    }

    /**
     * TASK-417: delete [msg] of the 1:1 chat with [peerHashHex], ours or the
     * peer's; [forEveryone] also asks the peer's app to erase its copy. The
     * core erases it from this device; the bubble goes once the core took the
     * command, so a failure leaves it in place and says so.
     */
    fun deleteMessage(peerHashHex: String, msg: ChatMsg, forEveryone: Boolean) {
        val identity = app.activeIdentity ?: return
        val ref = msg.deleteRef() ?: return
        scope.launch {
            runCatching {
                app.nodeRepository.deleteMessage(identity, peerHashHex, ref, forEveryone)
            }
                .onSuccess {
                    val list = msgMap[peerHashHex] ?: return@onSuccess
                    val i = list.indexOfFirst { it.id == msg.id }
                    dropFromChat(peerHashHex, NodeStateReducer.withoutMessage(list, i))
                }
                .onFailure { e ->
                    Timber.w(e, "deleteMessage failed")
                    state.update { it.copy(error = newerAppNotice(e, R.string.err_delete_failed)) }
                }
        }
    }

    /**
     * TASK-417: [updated] is the chat with [peerHashHex] after a message left
     * it; the chat list previews what is now the last one.
     */
    internal fun dropFromChat(peerHashHex: String, updated: List<ChatMsg>) {
        val list = msgMap[peerHashHex] ?: return
        if (updated === list) return
        msgMap[peerHashHex] = updated.toMutableList()
        val preview = chatMap[peerHashHex]
        if (preview != null) {
            val last = updated.lastOrNull { !it.system }
            chatMap[peerHashHex] = preview.copy(
                lastText = last?.previewText(app.previewLabels()).orEmpty(),
                lastMs = last?.timeMs ?: preview.lastMs,
                // TASK-515 (2): an unread message that went is no longer waiting.
                unread = NodeStateReducer.unreadAfterDrop(preview.unread, list, updated),
            )
        }
        publish()
    }

    fun send(
        peerHashHex: String,
        content: String,
        reply: PendingReply? = null,
        // MSGR-ATTACH R4c (P1): image `(type, bytes)`. A small one
        // goes opportunistically (R4b); a large one → an honest FAILED
        // (Resource-over-Link = R4b-integ carry). Sending with an empty
        // text is allowed if there is an attachment.
        image: Pair<String, ByteArray>? = null,
        // MSGR-FILE R4d (P2): file `(name, bytes)` → FIELD_0x05.
        file: Pair<String, ByteArray>? = null,
        // TASK-332: `file` is a recorded voice note; it goes marked
        // `min:voice` (sendVoice), so the recipient plays it whatever its name.
        voice: Boolean = false,
    ) {
        if (content.isBlank() && image == null && file == null) return
        // The single truncation point for the quote (R3): the local bubble == wire
        // == the recipient's decode. Truncation by code points (NOT UTF-16
        // Char) — otherwise a mid-surrogate split → UniFFI replaces the unpaired
        // surrogate with U+FFFD → a sender↔wire mismatch of 1 character.
        val quote = reply?.quote?.takeCodePoints(MAX_REPLY_CHARS)?.takeIf { it.isNotBlank() }
        // TASK-433: the target travels with the quote; a receiver that reads it
        // quotes its own copy instead.
        val target = reply?.target
        val replyRef = target?.let { ReplyRef(it.lxmfTimestampF64, it.mine) }
        val now = System.currentTimeMillis()
        // The local send_id is passed to the FFI as sendIdHint: Rust takes it
        // canonically (lib.rs: send_id = send_id_hint.unwrap_or_else(...)),
        // so SendReceipt(Queued/Sending) correlates even if it arrives
        // before the suspend sendLxmf call returns. id == sendId → a stable Compose
        // key (no re-mount of the bubble on reconcile).
        val sendId = "snd-$now-${(0 until 0xFFFFFF).random().toString(16)}"
        // E1b-UI: per-chat TTL from sealed prefs (contact.<hash>.ttl_s).
        // null = off → the message does not expire (as before). >0 → min-node
        // sets outbox.expires_at_ms = created_at + ttl (E1b-node-2),
        // the node_loop sweep deletes it (E1b-node-1). Scope E1: our own copy
        // (from-send); the recipient's copy — E2 (LXMF-wire fields[0xFD]).
        val ttlSecs = contactStore.ttlSeconds(peerHashHex)?.toUInt()
        val list = msgMap.getOrPut(peerHashHex) { mutableListOf() }
        list.add(
            ChatMsg(
                id = sendId,
                mine = true,
                text = content,
                timeMs = now,
                sendId = sendId,
                status = MsgStatus.SENDING,
                replyQuote = quote,
                replyTo = target,
                imageBytes = image?.second,
                imageType = image?.first,
                fileName = file?.first,
                fileBytes = file?.second,
                voice = voice && file != null,
                disappears = ttlSecs != null,
            ),
        )
        val previewText = chatPreviewText(
            content,
            image = image != null,
            fileName = file?.first,
            voice = voice && file != null,
            labels = app.previewLabels(),
        )
        chatMap[peerHashHex] = ChatPreview(
            peerHashHex, nameFor(peerHashHex), previewText, now,
            chatMap[peerHashHex]?.unread ?: 0,
        )
        publish()

        val binder = AppContainer.binder.value
        if (binder == null) {
            markFailed(peerHashHex, sendId)
            state.update { it.copy(error = R.string.err_service_connecting) }
            return
        }
        scope.launch {
            // R3: the quote (if any) goes into the wire fields[0xFD]["min:reply"]
            // via the R2 wiring; already truncated to MAX_REPLY_CHARS.
            val img = image?.let { (type, bytes) -> Attachment(type, bytes) }
            val fls = file?.let { (name, bytes) -> listOf(Attachment(name, bytes)) }
                ?: emptyList()
            // PROD-ANDROID-CONC: a blocking UniFFI call — on IO; onFailure
            // (markFailed mutates msgMap) stays on Main (launch without a dispatcher).
            runCatching {
                withContext(Dispatchers.IO) {
                    val note = fls.singleOrNull()
                    if (voice && note != null) {
                        binder.nodeRepository.sendVoice(sendId, peerHashHex, ttlSecs, quote, replyRef, note)
                    } else {
                        binder.nodeRepository.sendLxmf(
                            sendId, peerHashHex, "", content, ttlSecs, quote, replyRef, img, fls,
                        )
                    }
                }
            }
                .onFailure { e ->
                    // SEND-WITHOUT-TRANSPORT-NOT-PERSISTED: `NotRunning` = no
                    // transport is enabled, there is no node, and the command path
                    // refuses BEFORE the write to the DB. Previously what was written
                    // was lost for good, although the bubble promised "will go later".
                    // We put it into the wait queue for store-direct with the same `sendId`
                    // and say so honestly — the bubble is not "in transit".
                    if (e is FfiException.NotRunning) {
                        queueOffline(peerHashHex, sendId, content, ttlSecs, quote, replyRef, img, fls, voice)
                    } else {
                        Timber.w(e, "sendLxmf failed")
                        markFailed(peerHashHex, sendId)
                        state.update { it.copy(error = newerAppNotice(e, R.string.err_send_failed)) }
                    }
                }
        }
    }

    /**
     * TASK-334: send the file behind [uri] by reference. The file is never
     * read into the heap: its descriptor goes to the core
     * (`fileImportFd`, which seals it chunk by chunk off the main thread and
     * closes the descriptor), and the message carries the file's id. The
     * recipient pulls the content. Over this device's send limit the file
     * is refused before it is sealed.
     *
     * TASK-442: the bubble shows "preparing" as soon as the file is opened,
     * before the seal, which takes long for a big video; a second pick of
     * the same file while it is sealed is refused with a toast.
     *
     * TASK-713: [stripped] — the picked photo's bytes with its location cut
     * out. They are sealed in place of the file's content through a copy in
     * the cache, deleted once the send is over; [uri] still names the file
     * and its type. Without them the file goes as it is.
     *
     * TASK-715: [removeLocation] — the per-send flag of the paperclip's
     * "File" (TASK-810; it was a Privacy setting; since 2026-12-14 it removes
     * all metadata, not only the place): a
     * JPEG, PNG, WebP or HEIC photo picked there is cleaned in the open step
     * ([openCleaned]).
     */
    fun sendFile(
        peerHashHex: String,
        uri: android.net.Uri,
        content: String,
        reply: PendingReply? = null,
        stripped: ByteArray? = null,
        removeLocation: Boolean = false,
    ) {
        val copy = stripped?.let { OutgoingCopy(java.io.File(app.cacheDir, OutgoingCopy.DIR), it) }
        val identity = app.activeIdentity
        if (identity == null) {
            copy?.deleteWhenDone(null)
            return
        }
        val cleaned = java.util.concurrent.atomic.AtomicReference<OutgoingCopy?>()
        val quote = reply?.quote?.takeCodePoints(MAX_REPLY_CHARS)?.takeIf { it.isNotBlank() }
        val target = reply?.target
        val ttlSecs = contactStore.ttlSeconds(peerHashHex)?.toUInt()
        val job = pickedFiles.start(
            peerHashHex,
            PendingFileSend(identity, content, quote, target, ttlSecs),
            open = { if (removeLocation && copy == null) openCleaned(uri, cleaned) else openPicked(uri, copy) },
            seal = { pick -> sealPicked(identity, uri, pick) },
            close = { it.close() },
        )
        copy?.deleteWhenDone(job)
        // The cleaned copy is made in the open step, inside the job: gone when the job is.
        job.invokeOnCompletion { cleaned.get()?.deleteWhenDone(null) }
    }

    /**
     * TASK-457: the picked file behind [uri] into "Favorites": sealed into
     * the files store as a chat's file is, then a note names it. The bubble
     * shows "preparing" in the Saved chat [savedHashHex] meanwhile.
     */
    fun saveNoteFile(savedHashHex: String, uri: android.net.Uri, content: String, removeLocation: Boolean = false) {
        val identity = app.activeIdentity ?: return
        // TASK-715: a note can be forwarded later, so the flag holds here too.
        val cleaned = java.util.concurrent.atomic.AtomicReference<OutgoingCopy?>()
        val job = pickedFiles.start(
            savedHashHex,
            PendingFileSend(identity, content, null, null, null, note = true),
            open = { if (removeLocation) openCleaned(uri, cleaned) else openPicked(uri) },
            seal = { pick -> sealPicked(identity, uri, pick) },
            close = { it.close() },
        )
        job.invokeOnCompletion { cleaned.get()?.deleteWhenDone(null) }
    }

    /** TASK-442: what [sendFile] sends besides the file, once it is sealed. */
    private class PendingFileSend(
        val identity: String,
        val content: String,
        val quote: String?,
        val target: ReplyTarget?,
        val ttlSecs: UInt?,
        // TASK-457: the file goes into a note, not to a peer.
        val note: Boolean = false,
    )

    private val pickedFiles = PickedFileSends(
        scope,
        Dispatchers.IO,
        object : PickedFileSends.Ui<android.os.ParcelFileDescriptor, PendingFileSend> {
            override fun showPreparing(
                peerHashHex: String,
                pick: OpenedPick<android.os.ParcelFileDescriptor>,
                send: PendingFileSend,
            ): String = showPreparingFile(peerHashHex, pick.name, pick.size, send)

            override fun sealed(peerHashHex: String, bubbleId: String, fileIdHex: String, send: PendingFileSend) {
                scope.launch {
                    if (send.note) {
                        noteSealed(peerHashHex, bubbleId, fileIdHex, send)
                    } else {
                        sendSealed(peerHashHex, bubbleId, fileIdHex, send)
                    }
                }
            }

            override fun dropped(peerHashHex: String, bubbleId: String, cause: Exception, size: Long) {
                dropPreparingFile(peerHashHex, bubbleId)
                app.notice(importFailureNotice(cause, app.filesDir.usableSpace, size))
            }

            override fun stillShown(peerHashHex: String, bubbleId: String): Boolean =
                msgMap[peerHashHex]?.any { it.id == bubbleId } == true

            override fun discarded(peerHashHex: String, bubbleId: String, fileIdHex: String?, send: PendingFileSend) {
                preparingPreviews.remove(bubbleId)
                fileIdHex ?: return
                // A file no message names; the files GC sweeps it after the
                // grace if this delete does not get through (a locked key).
                scope.launchFfi("fileDelete") { app.nodeRepository.fileDelete(send.identity, fileIdHex) }
            }

            override fun refused(why: PickRefusal) {
                app.notice(
                    when (why) {
                        PickRefusal.UNREADABLE -> R.string.err_file_unreadable
                        PickRefusal.OVER_LIMIT -> R.string.err_file_over_send_limit
                        PickRefusal.ALREADY_PREPARING -> R.string.err_file_already_preparing
                        PickRefusal.UNCLEAN -> R.string.err_file_location_unclean
                    },
                )
            }
        },
    )

    /**
     * TASK-715: open [uri] with its metadata removed ([fileSendSource]): a
     * photo is sealed through a cleaned copy, kept in [made] for the send to
     * delete; anything else as it is. A photo that does not clean is not
     * sent; a part cut off is not named after the send (decision
     * 2026-12-14: say it before or not at all — the flag's text says it).
     */
    private suspend fun openCleaned(
        uri: android.net.Uri,
        made: java.util.concurrent.atomic.AtomicReference<OutgoingCopy?>,
    ): PickOpening<android.os.ParcelFileDescriptor> = withContext(Dispatchers.IO) {
        when (val source = fileSendSource(true) { app.contentResolver.openInputStream(uri) }) {
            FileSendSource.AsPicked -> openPicked(uri)
            FileSendSource.Refused -> PickOpening.Unclean
            is FileSendSource.Cleaned -> {
                val copy = OutgoingCopy(java.io.File(app.cacheDir, OutgoingCopy.DIR), source.bytes)
                made.set(copy)
                openPicked(uri, copy)
            }
        }
    }

    /**
     * Open [uri] read-only: its name, type and size, refused over the send
     * limit. TASK-713: the content is the [copy]'s when there is one.
     */
    private fun openPicked(
        uri: android.net.Uri,
        copy: OutgoingCopy? = null,
    ): PickOpening<android.os.ParcelFileDescriptor> {
        val cr = app.contentResolver
        val name = cr.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { c -> if (c.moveToFirst()) c.getString(0) else null }
            ?: "file"
        val mime = cr.getType(uri) ?: "application/octet-stream"
        val pfd = sealSource(copy) { cr.openFileDescriptor(uri, "r") } ?: return PickOpening.Unreadable
        if (app.fileLimitsStore.refusesSend(pfd.statSize)) {
            pfd.close()
            return PickOpening.OverLimit
        }
        return PickOpening.Opened(OpenedPick(uri.toString(), name, mime, pfd.statSize, pfd))
    }

    /** Hand the picked file's descriptor to the core; returns the file's id. */
    private suspend fun sealPicked(
        identity: String,
        uri: android.net.Uri,
        pick: OpenedPick<android.os.ParcelFileDescriptor>,
    ): String = pick.handle.use { p ->
        // TASK-335: a video's bubble shows a frame and the length before the
        // download. A preview that fails is left off; the file still goes.
        val previewStarted = System.nanoTime()
        val preview = if (pick.mime.startsWith("video/")) {
            runCatching { videoPreview(app, uri, app.nodeRepository.filePreviewMaxBytes().toInt()) }
                .onFailure { Timber.w(it, "video preview failed") }
                .getOrNull()
        } else if (pick.mime.startsWith("image/")) {
            // TASK-708: a photo sent as a file shows as a photo before the download.
            runCatching {
                val cap = app.nodeRepository.filePreviewMaxBytes().toInt()
                withContext(Dispatchers.IO) { imagePreview({ app.contentResolver.openInputStream(uri) }, cap) }
            }
                .onFailure { Timber.w(it, "image preview failed") }
                .getOrNull()
        } else {
            null
        }
        val importStarted = System.nanoTime()
        // TASK-492 (5): a source that told no size (a pipe) stops at the send
        // limit in the core instead of being sealed whole.
        val imported = app.nodeRepository.fileImportFd(
            identity, p.detachFd(), pick.name, pick.mime, preview, app.fileLimitsStore.limits.maxSendBytes,
        )
        Timber.i(
            "file sealed: %d bytes, preview %d ms, import %d ms",
            pick.size,
            (importStarted - previewStarted) / 1_000_000,
            (System.nanoTime() - importStarted) / 1_000_000,
        )
        imported.fileIdHex
    }

    /** TASK-442: the bubble of a picked file still being sealed. */
    private fun showPreparingFile(peerHashHex: String, name: String, size: Long, send: PendingFileSend): String {
        val now = System.currentTimeMillis()
        val sendId = "snd-$now-${(0 until 0xFFFFFF).random().toString(16)}"
        msgMap.getOrPut(peerHashHex) { mutableListOf() }.add(
            ChatMsg(
                id = sendId,
                mine = true,
                text = send.content,
                timeMs = now,
                // Not sent yet: no send id, so nothing offers to delete or retry it.
                sendId = null,
                status = MsgStatus.SENDING,
                replyQuote = send.quote,
                replyTo = send.target,
                fileName = name,
                fileSize = size.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(),
                preparing = true,
                disappears = send.ttlSecs != null,
            ),
        )
        val line = ChatPreview(
            peerHashHex, nameFor(peerHashHex), send.content.ifBlank { "📎 $name" }, now,
            chatMap[peerHashHex]?.unread ?: 0,
        )
        preparingPreviews[sendId] = chatMap[peerHashHex] to line
        chatMap[peerHashHex] = line
        publish()
        return sendId
    }

    /**
     * TASK-491: the user cancelled the preparing bubble [bubbleId]. It goes
     * now; the seal cannot be stopped midway, so when it ends the file is
     * let go instead of sent ([PickedFileSends.Ui.discarded]).
     */
    fun cancelPreparingFile(peerHashHex: String, bubbleId: String) {
        if (msgMap[peerHashHex]?.any { it.id == bubbleId && it.preparing } != true) return
        dropPreparingFile(peerHashHex, bubbleId)
    }

    // TASK-442: per preparing bubble, the chat-list line it replaced and its own.
    private val preparingPreviews = mutableMapOf<String, Pair<ChatPreview?, ChatPreview>>()

    /**
     * TASK-442: a seal that failed takes its bubble back, and its chat-list
     * line when nothing newer has replaced it.
     */
    private fun dropPreparingFile(peerHashHex: String, bubbleId: String) {
        msgMap[peerHashHex]?.removeAll { it.id == bubbleId }
        val (before, line) = preparingPreviews.remove(bubbleId) ?: (null to null)
        if (line != null && chatMap[peerHashHex] == line) {
            if (before != null) chatMap[peerHashHex] = before else chatMap.remove(peerHashHex)
        }
        publish()
    }

    /**
     * The preparing bubble [sendId] becomes the sealed file, then the send;
     * queued when no node runs, as [send] does.
     */
    private suspend fun sendSealed(peerHashHex: String, sendId: String, fileIdHex: String, send: PendingFileSend) {
        preparingPreviews.remove(sendId)
        val replyRef = send.target?.let { ReplyRef(it.lxmfTimestampF64, it.mine) }
        val list = msgMap.getOrPut(peerHashHex) { mutableListOf() }
        val sent = NodeStateReducer.sealedFileSent(list, sendId, fileIdHex, System.currentTimeMillis())
        if (sent !== list) {
            // TASK-515 (3): the store and the receiver place the file by the
            // time it goes out, not by the pick; the chat shows the same order.
            msgMap[peerHashHex] = sent.toMutableList()
            val last = sent.last()
            chatMap[peerHashHex]?.let { preview ->
                chatMap[peerHashHex] = preview.copy(
                    lastText = last.previewText(app.previewLabels()),
                    lastMs = maxOf(preview.lastMs, last.timeMs),
                )
            }
            publish()
        }
        val content = send.content
        val quote = send.quote
        val ttlSecs = send.ttlSecs
        runCatching {
            withContext(Dispatchers.IO) {
                try {
                    app.nodeRepository.sendFile(
                        sendId, peerHashHex, content, ttlSecs, quote, replyRef, fileIdHex,
                    )
                } catch (_: FfiException.NotRunning) {
                    app.nodeRepository.queueFileOffline(
                        send.identity, sendId, peerHashHex, content, ttlSecs, quote, replyRef, fileIdHex,
                    )
                    null
                }
            }
        }
            .onSuccess { live -> if (live == null) markAwaitingTransport(peerHashHex, sendId) }
            .onFailure { e ->
                Timber.w(e, "sendFile failed")
                markFailed(peerHashHex, sendId)
                app.notice(newerAppNotice(e, R.string.err_send_failed))
            }
    }

    /**
     * TASK-457: the preparing bubble [bubbleId] in the Saved chat becomes a
     * note naming the sealed file; a refused note takes the bubble back.
     */
    private suspend fun noteSealed(savedHashHex: String, bubbleId: String, fileIdHex: String, send: PendingFileSend) {
        runCatching {
            withContext(Dispatchers.IO) {
                app.nodeRepository.savedAddFile(send.identity, send.content, fileIdHex)
            }
        }
            .onSuccess { noteId ->
                preparingPreviews.remove(bubbleId)
                val list = msgMap.getOrPut(savedHashHex) { mutableListOf() }
                val i = list.indexOfFirst { it.id == bubbleId }
                if (i >= 0) {
                    list[i] = list[i].copy(
                        sendId = noteId,
                        fileIdHex = fileIdHex,
                        preparing = false,
                        status = MsgStatus.LOCAL,
                    )
                }
                publish()
            }
            .onFailure { e ->
                Timber.w(e, "savedAddFile failed")
                dropPreparingFile(savedHashHex, bubbleId)
                app.notice(newerAppNotice(e, R.string.err_saved_failed))
            }
    }

    /**
     * TASK-457: forward [msg] of the chat [fromPeer] to the chat [toPeer]
     * ([toSaved] when that is "Favorites"). Nothing new goes on the wire: to
     * a contact it is an ordinary send, a sealed file is offered again by
     * its id through the file send, and into Saved it is a note; neither
     * copies a sealed file. A file whose content is not on this device is
     * refused: nobody could pull it from here.
     */
    fun forward(fromPeer: String, fromSaved: Boolean, msg: ChatMsg, toPeer: String, toSaved: Boolean) {
        val identity = app.activeIdentity ?: return
        scope.launch {
            // A failure later on, in the send or the note, has its own word.
            app.notice(forwardNow(identity, fromPeer, fromSaved, msg, toPeer, toSaved))
        }
    }

    /** [forward]'s work; the notice to show. */
    private suspend fun forwardNow(
        identity: String,
        fromPeer: String,
        fromSaved: Boolean,
        msg: ChatMsg,
        toPeer: String,
        toSaved: Boolean,
    ): Int {
        val text = msg.forwardText()
        val fileIdHex = msg.fileIdHex
        when {
            fileIdHex != null -> {
                when (fileHeldHere(identity, fileIdHex)) {
                    true -> {}
                    false -> return R.string.forward_file_not_here
                    // TASK-518 (7): a store that could not be read is not "download it first".
                    null -> return R.string.forward_failed
                }
                if (toSaved) {
                    saveNoteFileById(fileIdHex, text, msg.fileName)
                } else {
                    forwardSealedFile(identity, toPeer, text, msg.fileName, fileIdHex)
                }
            }
            !msg.carriesInline() -> if (toSaved) saveNote(text) else send(toPeer, text)
            else -> {
                val blob = if (msg.imageBytes != null || msg.fileBytes != null) {
                    null
                } else {
                    inlineOf(fromPeer, fromSaved, msg) ?: return R.string.forward_failed
                }
                val image = (msg.imageBytes ?: blob?.imageBytes)?.let { bytes ->
                    (msg.imageType ?: blob?.imageType ?: "webp") to bytes
                }
                val file = (msg.fileBytes ?: blob?.fileBytes)?.let { bytes ->
                    (msg.fileName ?: blob?.fileName ?: "file") to bytes
                }
                if (image == null && file == null) return R.string.forward_failed
                if (toSaved) {
                    saveNoteInline(text, image = image, file = file, voice = msg.voice)
                } else {
                    send(toPeer, text, image = image, file = file, voice = msg.voice)
                }
            }
        }
        return R.string.forward_done
    }

    /**
     * TASK-457: is the content of [fileIdHex] whole on this device, as the
     * store says; `null` when the store could not be read.
     */
    private suspend fun fileHeldHere(identity: String, fileIdHex: String): Boolean? {
        val read = withContext(Dispatchers.IO) {
            runCatching { app.nodeRepository.fileInfo(identity, fileIdHex) }
                .onFailure { Timber.w(it, "fileInfo failed") }
        }
        if (read.isFailure) return null
        val meta = read.getOrNull() ?: return false
        return heldHere(meta.dropped, meta.pull?.state)
    }

    /** TASK-457: the inline bytes of a history row, by the key its chat reads them with. */
    private suspend fun inlineOf(fromPeer: String, fromSaved: Boolean, msg: ChatMsg): AttachmentBlob? = when {
        fromSaved -> msg.sendId?.let { loadNoteAttachment(it) }
        else -> msg.lxmfTimestampF64?.let { loadAttachment(fromPeer, msg.mine, it) }
    }

    /**
     * TASK-457: offer the sealed file [fileIdHex] to [toPeer] again: a new
     * bubble, then the ordinary file send by id, which also lets the peer
     * pull it from here.
     */
    private suspend fun forwardSealedFile(
        identity: String,
        toPeer: String,
        text: String,
        fileName: String?,
        fileIdHex: String,
    ) {
        val now = System.currentTimeMillis()
        val sendId = "snd-$now-${(0 until 0xFFFFFF).random().toString(16)}"
        val ttlSecs = contactStore.ttlSeconds(toPeer)?.toUInt()
        msgMap.getOrPut(toPeer) { mutableListOf() }.add(
            ChatMsg(
                id = sendId,
                mine = true,
                text = text,
                timeMs = now,
                sendId = sendId,
                status = MsgStatus.SENDING,
                fileName = fileName,
                fileIdHex = fileIdHex,
                disappears = ttlSecs != null,
            ),
        )
        chatMap[toPeer] = ChatPreview(
            toPeer, nameFor(toPeer), text.ifBlank { "📎 ${fileName ?: ""}" }, now,
            chatMap[toPeer]?.unread ?: 0,
        )
        publish()
        sendSealed(toPeer, sendId, fileIdHex, PendingFileSend(identity, text, null, null, ttlSecs))
    }

    /**
     * SEND-WITHOUT-TRANSPORT-NOT-PERSISTED: put the message into the
     * "waiting for transport" queue.
     *
     * Not via the service: there is no node, and `nodeApi` is app-scoped and writes to
     * `messages.db` directly (like `savedAdd`). The node drains the queue itself on the
     * next start, so the `sendId` is the same — the bubble does not split in two, and
     * future `SendReceipt`s land on it.
     */
    private suspend fun queueOffline(
        peerHashHex: String,
        sendId: String,
        content: String,
        ttlSecs: UInt?,
        quote: String?,
        replyRef: ReplyRef?,
        image: Attachment?,
        files: List<Attachment>,
        voice: Boolean,
    ) {
        val identity = app.activeIdentity
        if (identity == null) {
            markFailed(peerHashHex, sendId)
            return
        }
        runCatching {
            withContext(Dispatchers.IO) {
                val note = files.singleOrNull()
                if (voice && note != null) {
                    app.nodeRepository.queueVoiceOffline(
                        identity, sendId, peerHashHex, ttlSecs, quote, replyRef, note,
                    )
                } else {
                    app.nodeRepository.queueLxmfOffline(
                        identity, sendId, peerHashHex, "", content, ttlSecs, quote, replyRef, image, files,
                    )
                }
            }
        }
            .onSuccess { markAwaitingTransport(peerHashHex, sendId) }
            .onFailure { e ->
                Timber.w(e, "queueLxmfOffline failed")
                markFailed(peerHashHex, sendId)
                state.update { it.copy(error = newerAppNotice(e, R.string.err_send_failed)) }
            }
    }

    /**
     * Unit 12 ("Favorites"): save a note to yourself.
     *
     * Not via [send]: the note is addressed to nobody and does not travel over the wire, and
     * — crucially — it must be saved with transport disabled, when the node is not running
     * and a command write never reaches the DB at all
     * (`SEND-WITHOUT-TRANSPORT-NOT-PERSISTED`). Hence a store-direct
     * `savedAdd`, and afterwards re-read the history so the note appears in the
     * feed by the same path as everything else.
     */
    fun saveNote(text: String) {
        if (text.isBlank()) return
        addNote(ChatMsg(id = "", mine = true, text = text, timeMs = 0)) { api, identity ->
            api.savedAdd(identity, text)
        }
    }

    /**
     * TASK-457: a picture, a voice note or a small file into "Favorites",
     * kept in the note's own row as a sent message keeps it. Store-direct,
     * as [saveNote]: nothing goes on the wire.
     */
    fun saveNoteInline(
        text: String,
        image: Pair<String, ByteArray>? = null,
        file: Pair<String, ByteArray>? = null,
        voice: Boolean = false,
    ) {
        if (text.isBlank() && image == null && file == null) return
        val shown = ChatMsg(
            id = "",
            mine = true,
            text = text,
            timeMs = 0,
            imageBytes = image?.second,
            imageType = image?.first,
            fileName = file?.first,
            fileBytes = file?.second,
            voice = voice && file != null,
        )
        addNote(shown) { api, identity ->
            api.savedAddInline(
                identity,
                text,
                image?.let { (type, bytes) -> Attachment(type, bytes) },
                file?.let { (name, bytes) -> Attachment(name, bytes) },
                voice && file != null,
            )
        }
    }

    /**
     * TASK-457: a note naming a file of the files store, by its id: nothing
     * is copied, the note is one more reference to the sealed file. Refused
     * by the core unless the content is on this device.
     */
    private fun saveNoteFileById(fileIdHex: String, text: String, fileName: String?) {
        val shown = ChatMsg(id = "", mine = true, text = text, timeMs = 0, fileName = fileName, fileIdHex = fileIdHex)
        addNote(shown) { api, identity -> api.savedAddFile(identity, text, fileIdHex) }
    }

    /**
     * Unit 12 / TASK-457: write a note with [write], then show [shown] in the
     * Saved feed under the note's id.
     */
    private fun addNote(shown: ChatMsg, write: (NodeRepository, String) -> String) {
        val identity = app.activeIdentity ?: return
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    val api = app.nodeRepository
                    // We take the address from Rust, not from [myDestHashHex]: it
                    // arrives asynchronously and can be empty on the first note, and
                    // a wrong address = diverting the note into a chat that is not
                    // on the screen.
                    write(api, identity) to api.savedChatHash(identity)
                }
            }
                .onSuccess { (sendId, me) ->
                    // We append to the feed by hand — as [send] does. A repeat
                    // `loadHistory()` is not allowed here: it does not clear `msgMap` but
                    // appends, which would double the whole conversation.
                    val now = System.currentTimeMillis()
                    val note = shown.copy(id = sendId, timeMs = now, sendId = sendId, status = MsgStatus.LOCAL)
                    msgMap.getOrPut(me) { mutableListOf() }.add(note)
                    chatMap[me] = ChatPreview(
                        me,
                        app.getString(R.string.saved_title),
                        note.previewText(app.previewLabels()),
                        now,
                        0,
                    )
                    publish()
                }
                .onFailure { e ->
                    Timber.w(e, "savedAdd failed")
                    app.notice(
                        if (e is FfiException.NotFound) R.string.forward_file_not_here else newerAppNotice(e, R.string.err_saved_failed),
                    )
                }
        }
    }

    /** TASK-457: the inline attachment of the note [sendId], off the main thread. */
    suspend fun loadNoteAttachment(sendId: String): AttachmentBlob? {
        val identity = app.activeIdentity ?: return null
        return withContext(Dispatchers.IO) {
            runCatching { app.nodeRepository.savedAttachment(identity, sendId) }
                .onFailure { Timber.w(it, "note attachment load failed") }
                .getOrNull()
        }
    }

    /** Unit 12: delete a "Favorites" note by its `sendId`. */
    fun deleteNote(sendId: String) {
        val identity = app.activeIdentity ?: return
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    app.nodeRepository.savedDelete(identity, sendId)
                }
            }
                .onSuccess { removed ->
                    if (!removed) return@onSuccess
                    val me = selfDest() ?: return@onSuccess
                    msgMap[me]?.removeAll { it.sendId == sendId }
                    val left = msgMap[me]
                    if (left.isNullOrEmpty()) {
                        msgMap.remove(me)
                        chatMap.remove(me)
                    } else {
                        val last = left.last()
                        chatMap[me] = chatMap[me]?.copy(
                            lastText = last.previewText(app.previewLabels()),
                            lastMs = last.timeMs,
                        ) ?: return@onSuccess
                    }
                    publish()
                }
                .onFailure { e ->
                    // TASK-518 (7): the note stays; say so instead of nothing.
                    Timber.w(e, "savedDelete failed")
                    state.update { it.copy(error = newerAppNotice(e, R.string.err_delete_failed)) }
                }
        }
    }

    /**
     * A-S4d: send LXMF over an Established secure session (MLS-encrypt).
     * If the session is not Established ⇒ core emits SendReceipt.Failed
     * (the caller sees it as an ordinary failure via reduce). UX invariant: call
     * only when state.secureSessions contains peerHashHex.
     */
    fun sendSecure(peerHashHex: String, content: String, reply: String? = null) {
        if (content.isBlank()) return
        // PQ-BODY-1 P1a: parity of the secure path with the opportunistic `send` for
        // reply/ttl (core builds the same LXMF wire). UI attachments are not routed into the
        // secure path — they stay on the opportunistic `send`.
        val quote = reply?.takeCodePoints(MAX_REPLY_CHARS)?.takeIf { it.isNotBlank() }
        val now = System.currentTimeMillis()
        val sendId = "snd-$now-${(0 until 0xFFFFFF).random().toString(16)}"
        // E1b-UI: per-chat TTL from sealed prefs (mirrors `send`); the secure path
        // builds an identical own-copy expiry (SendLxmfSecure.ttl_secs).
        val ttlSecs = contactStore.ttlSeconds(peerHashHex)?.toUInt()
        val list = msgMap.getOrPut(peerHashHex) { mutableListOf() }
        list.add(
            ChatMsg(
                id = sendId,
                mine = true,
                text = content,
                timeMs = now,
                sendId = sendId,
                status = MsgStatus.SENDING,
                replyQuote = quote,
                disappears = ttlSecs != null,
            ),
        )
        chatMap[peerHashHex] = ChatPreview(
            peerHashHex, nameFor(peerHashHex), content, now,
            chatMap[peerHashHex]?.unread ?: 0,
        )
        publish()
        val binder = AppContainer.binder.value
        if (binder == null) {
            markFailed(peerHashHex, sendId)
            state.update { it.copy(error = R.string.err_service_connecting) }
            return
        }
        scope.launch {
            // PROD-ANDROID-CONC: blocking UniFFI — on IO; onFailure (markFailed
            // mutates msgMap) stays on Main (launch without a dispatcher).
            runCatching {
                withContext(Dispatchers.IO) {
                    binder.nodeRepository.sendLxmfSecure(
                        sendId, peerHashHex, "", content, ttlSecs, quote, null, null, emptyList(),
                    )
                }
            }
                .onFailure { e ->
                    Timber.w(e, "send failed")
                    markFailed(peerHashHex, sendId)
                    state.update { it.copy(error = newerAppNotice(e, R.string.err_send_failed)) }
                }
        }
    }

    private fun markFailed(peerHashHex: String, sendId: String) {
        val list = msgMap[peerHashHex] ?: return
        val i = list.indexOfFirst { it.sendId == sendId }
        // TASK-711: the app's own refusal; a node's earlier reason no longer holds.
        if (i >= 0) list[i] = list[i].copy(status = MsgStatus.FAILED, failure = null)
        publish()
    }

    /** SEND-WITHOUT-TRANSPORT-NOT-PERSISTED: the bubble "waiting for the network". */
    private fun markAwaitingTransport(peerHashHex: String, sendId: String) {
        val list = msgMap[peerHashHex] ?: return
        val i = list.indexOfFirst { it.sendId == sendId }
        if (i >= 0) list[i] = list[i].copy(status = MsgStatus.AWAITING_TRANSPORT)
        publish()
    }

    /**
     * MSGR-DELIVERY: retry an undelivered message.
     *
     * Revives the existing queue row in core (the same `send_id`) instead of
     * sending a copy. Previously `send()` was called here — so a retry of a secure-
     * message silently went out via the opportunistic path, lowering the transport; the bubble
     * was deleted and recreated, losing its place in the history. Attachments no longer
     * get lost either: their bytes sit in the row, so the UI need not rebuild them.
     */
    fun retry(peerHashHex: String, msg: ChatMsg) {
        val list = msgMap[peerHashHex] ?: return
        val sendId = msg.sendId ?: return
        val i = list.indexOfFirst { it.sendId == sendId }
        if (i >= 0) list[i] = list[i].copy(status = MsgStatus.SENDING, failure = null)
        publish()
        val binder = AppContainer.binder.value
        if (binder == null) {
            markFailed(peerHashHex, sendId)
            state.update { it.copy(error = R.string.err_service_connecting) }
            return
        }
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    try {
                        binder.nodeRepository.outboxResend(sendId)
                        true
                    } catch (e: FfiException.NotRunning) {
                        // TASK-502 (1): no node, as `send` meets it: the row
                        // is revived store-direct and goes at the next start.
                        val identity = app.activeIdentity ?: throw e
                        if (!app.nodeRepository.outboxResendOffline(identity, sendId)) throw e
                        false
                    }
                }
            }
                .onSuccess { live -> if (!live) markAwaitingTransport(peerHashHex, sendId) }
                .onFailure { e ->
                    Timber.w(e, "send failed")
                    markFailed(peerHashHex, sendId)
                    state.update { it.copy(error = newerAppNotice(e, R.string.err_send_failed)) }
                }
        }
    }

    fun markRead(peerHashHex: String) {
        val c = chatMap[peerHashHex] ?: return
        if (c.unread == 0) return
        chatMap[peerHashHex] = c.copy(unread = 0)
        publish()
    }

    /**
     * TASK-446: the user started the voice note of [peerHashHex] stamped
     * [voiceTsF64]; its "not heard" dot goes now. The store's mark is
     * [PeerSignals.onVoiceStarted]'s, and the history reads it on restart.
     * Main only (PROD-ANDROID-CONC), as every msgMap mutation.
     */
    fun markVoiceHeardHere(peerHashHex: String, voiceTsF64: Double) {
        val list = msgMap[peerHashHex] ?: return
        val updated = NodeStateReducer.markVoiceHeardHere(list, voiceTsF64, System.currentTimeMillis())
        if (updated === list) return
        msgMap[peerHashHex] = updated.toMutableList()
        publish()
    }

    private companion object {
        /** TASK-537: how many older messages one scroll back to the top of a chat reads. */
        const val OLDER_PAGE = 100u

        // MSGR-SEARCH: cap on the number of global search matches (freshest first).
        const val SEARCH_LIMIT = 200u

        // MSGR-REPLY R3: mirror of Rust `MAX_REPLY_CHARS` (min-lxmf
        // encode_payload — `s.chars().take(120)`, char-safe). Truncation
        // at one point (send) → the local bubble == wire == the recipient's bubble
        // (an honest symmetry, like E3 honest-boundary).
        const val MAX_REPLY_CHARS = 120
    }
}

/**
 * Truncation to `n` Unicode code points — mirrors Rust
 * `s.chars().take(n)` (min-lxmf encode). NOT `String.take` (that cuts the
 * UTF-16 `Char` units): on a surrogate pair `take` would leave an unpaired
 * surrogate, and UniFFI Kotlin→Rust would replace it with U+FFFD → the quote
 * in the local bubble would diverge from the wire/recipient by 1 character.
 * So the cap symmetry sender==wire==receiver holds by construction.
 */
private fun String.takeCodePoints(n: Int): String {
    if (n <= 0) return ""
    val sb = StringBuilder()
    var i = 0
    var taken = 0
    while (i < length && taken < n) {
        val cp = codePointAt(i)
        sb.appendCodePoint(cp)
        i += Character.charCount(cp)
        taken++
    }
    return sb.toString()
}

/** The chat list's words for a message without text, from the app's strings. */
internal fun Context.previewLabels(): PreviewLabels =
    PreviewLabels(
        getString(R.string.notif_preview_voice),
        getString(R.string.notif_preview_photo),
        getString(R.string.chat_msg_needs_newer_app),
    )
