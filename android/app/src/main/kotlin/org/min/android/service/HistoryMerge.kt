// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.chat.PreviewLabels
import org.min.android.ui.chat.ReplyTarget
import org.min.android.ui.chat.previewText
import org.min.android.ui.chat.sendFailureOf
import org.min.android.ui.chat.toUi
import uniffi.min_ffi.HistoryItem

/**
 * Merge `messages.db` history rows into the in-memory chat maps.
 *
 * Rows append without clearing, so a second full pass doubles every chat.
 * With [only] set, that peer is rebuilt from scratch and every other chat
 * is left untouched (UNBLOCK-DUPLICATES-HISTORY). [labels] name a voice
 * note and a photo in the chat list (`previewText`). [unreadOlder] is how
 * many unread messages each chat has before [items] (TASK-537).
 */
internal fun mergeHistory(
    items: List<HistoryItem>,
    msgMap: MutableMap<String, MutableList<ChatMsg>>,
    chatMap: MutableMap<String, ChatPreview>,
    blockedPeers: Set<String>,
    nameFor: (String) -> String,
    labels: PreviewLabels,
    only: String? = null,
    unreadOlder: Map<String, Int> = emptyMap(),
) {
    if (only != null) {
        msgMap.remove(only)
        chatMap.remove(only)
    }
    // TASK-510: what a chat held before its history came (live events that
    // got here first). The history goes first and these after it, as for
    // groups (`mergeGroupHistory`), so a live message no longer stands above
    // all the history.
    val live = HashMap<String, List<ChatMsg>>()
    val livePreview = HashMap<String, ChatPreview>()
    // TASK-537: a name is read from the sealed prefs, so once per chat, not per row.
    val names = HashMap<String, String>()
    items.forEach { h ->
        if (h.peerHashHex in blockedPeers) return@forEach
        if (only != null && h.peerHashHex != only) return@forEach
        // TASK-417: a row soft-deleted before store v57 waits to be erased at
        // the next unlocked pass; a deleted message shows no bubble.
        if (h.deletedAtMs != null) return@forEach
        if (h.peerHashHex !in live) {
            live[h.peerHashHex] = msgMap[h.peerHashHex].orEmpty().toList()
            chatMap[h.peerHashHex]?.let { livePreview[h.peerHashHex] = it }
            msgMap[h.peerHashHex] = mutableListOf()
        }
        val list = msgMap.getValue(h.peerHashHex)
        // TASK-291: a live event got here before the history did; its bubble
        // takes the row's place and is not counted unread twice.
        val shownLive = if (h.mine) null else live.getValue(h.peerHashHex).firstOrNull {
            !it.mine && h.lxmfTimestampF64 != null && it.lxmfTimestampF64 == h.lxmfTimestampF64
        }
        val id =
            if (h.mine) h.sendId ?: "snd-hist-${h.timestampMs}-${list.size}"
            else "rx-${h.timestampMs}-${h.peerHashHex.take(8)}-${list.size}"
        val msg = shownLive ?: h.toChatMsg(id)
        list.add(msg)
        val prev = chatMap[h.peerHashHex]
        chatMap[h.peerHashHex] = ChatPreview(
            peerHashHex = h.peerHashHex,
            name = names.getOrPut(h.peerHashHex) { nameFor(h.peerHashHex) },
            // TASK-515 (2): the line shows the edit, as the bubble does.
            // TASK-700: and the stub of a message this version cannot show.
            lastText = msg.previewText(labels),
            lastMs = h.timestampMs,
            unread = (prev?.unread ?: 0) + if (!h.mine && !h.read && shownLive == null) 1 else 0,
        )
    }
    live.keys.forEach { peer ->
        val older = unreadOlder[peer] ?: return@forEach
        chatMap[peer]?.let { chatMap[peer] = it.copy(unread = it.unread + older) }
    }
    // TASK-510: live messages the history did not bring came after it; they
    // follow it, and the row keeps the preview they had set.
    live.forEach { (peer, held) ->
        val list = msgMap.getValue(peer)
        val later = held.filter { it !in list }
        if (later.isEmpty()) return@forEach
        list.addAll(later)
        val shown = livePreview[peer] ?: return@forEach
        chatMap[peer] = chatMap.getValue(peer).copy(lastText = shown.lastText, lastMs = shown.lastMs)
    }
}

/**
 * TASK-536: the history read again after the service's parking lost an event
 * about content (a message, its edit, deletion, reaction, ✓✓). The store is
 * the truth, so every chat is rebuilt from its rows as on a cold start; a
 * second full [mergeHistory] pass over the live chats would double them and
 * count unread twice. [items] hold the last rows of every chat (FFI
 * `history`), so a chat with none left lost them all. What only this device
 * holds stays, after the rows: a service row, a file still being sealed, and
 * a send of ours the store does not list.
 */
internal fun rereadHistory(
    items: List<HistoryItem>,
    msgMap: MutableMap<String, MutableList<ChatMsg>>,
    chatMap: MutableMap<String, ChatPreview>,
    blockedPeers: Set<String>,
    nameFor: (String) -> String,
    labels: PreviewLabels,
    unreadOlder: Map<String, Int> = emptyMap(),
) {
    val stored = items.mapTo(HashSet()) { it.peerHashHex }
    val sent = items.mapNotNullTo(HashSet()) { it.sendId }
    for (entry in msgMap.entries) {
        val peer = entry.key
        val kept = entry.value.filterTo(mutableListOf()) {
            it.system || it.preparing || (it.mine && it.sendId != null && it.sendId !in sent)
        }
        entry.setValue(kept)
        if (peer in stored) {
            chatMap.remove(peer)
        } else {
            chatMap[peer]?.let { preview ->
                val last = kept.lastOrNull { !it.system }
                chatMap[peer] = preview.copy(lastText = last?.previewText(labels).orEmpty(), unread = 0)
            }
        }
    }
    mergeHistory(items, msgMap, chatMap, blockedPeers, nameFor, labels, unreadOlder = unreadOlder)
}

/**
 * TASK-668: older rows of the chat [peer], read for a search hit before the
 * part of it this device holds, go in front of what the chat holds. A row the
 * chat already shows (the stretch's newest edge) is not added twice; a
 * deleted one shows no bubble, as in [mergeHistory].
 *
 * @return whether the chat got any row.
 */
internal fun prependHistory(
    items: List<HistoryItem>,
    msgMap: MutableMap<String, MutableList<ChatMsg>>,
    peer: String,
): Boolean {
    val list = msgMap.getOrPut(peer) { mutableListOf() }
    val held = list.mapTo(HashSet()) { it.historyKey() }
    val older = items
        .filter { it.peerHashHex == peer && it.deletedAtMs == null }
        .mapIndexed { i, h ->
            val id = if (h.mine) h.sendId ?: "snd-old-${h.timestampMs}-$i" else "rx-old-${h.timestampMs}-${peer.take(8)}-$i"
            h.toChatMsg(id)
        }
        .filter { it.historyKey() !in held }
    return list.addAll(0, older)
}

/** What names one message across a history read and the live chat. */
private fun ChatMsg.historyKey(): Any =
    if (mine) sendId ?: lxmfTimestampF64 ?: "t$timeMs:$text" else lxmfTimestampF64 ?: "t$timeMs:$text"

/** One history row as a bubble of the chat; [id] is its key in the feed. */
private fun HistoryItem.toChatMsg(id: String): ChatMsg = ChatMsg(
    id = id,
    mine = mine,
    text = text,
    timeMs = timestampMs,
    sendId = if (mine) sendId else null,
    status = mapStatus(status),
    // TASK-728: why our send failed survives a restart.
    failure = failure?.takeIf { mine }?.let(::sendFailureOf),
    verified = verified,
    // MSGR-REPLY-persist (v7): the quote survives a UI restart.
    replyQuote = replyQuote,
    // TASK-433: the reply's target, quoted from this device's copy.
    replyTo = replyTo?.let { ReplyTarget(it.lxmfTimestampF64, it.mine) },
    // MSGR-READ (v8): "read" survives a restart.
    readAtMs = readAtMs,
    // TASK-426 (v60): "heard" survives a restart.
    heardAtMs = heardAtMs,
    // MSGR-REACT (v9): identifier for the wire react +
    // persisted slots survive a restart.
    lxmfTimestampF64 = lxmfTimestampF64,
    reactionMineEmoji = reactionMineEmoji,
    reactionTheirsEmoji = reactionTheirsEmoji,
    // MSGR-EDITDEL (v12): an edit survives a restart.
    editContent = editContent,
    editAtMs = editAtMs,
    // PROD-ANDROID-ATTACH-RAM: history() gives ONLY
    // metadata + size; the picture/file bytes are loaded
    // lazily in the Bubble via loadAttachment (OOM fix —
    // bytes of ≤500 rows no longer hang in messages).
    imageType = imageType,
    fileName = fileName,
    imageSize = imageSize?.toInt(),
    fileSize = fileSize?.toInt(),
    voice = voice,
    fileIdHex = fileIdHex,
    // TASK-751: "the attachment did not come" survives a restart.
    attachmentsDropped = attachmentsDropped.toInt(),
    // TASK-812: how an incoming message reached the phone, as the row keeps it.
    arrival = arrival?.toUi(),
    // TASK-892: this copy gets erased, whatever the chat's timer says now.
    disappears = disappears,
)
