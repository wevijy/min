// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.ChatPreview
import org.min.android.ui.chat.PreviewLabels
import org.min.android.ui.chat.ReplyTarget
import org.min.android.ui.chat.chatPreviewText
import uniffi.min_ffi.HistoryItem

/**
 * Merge `messages.db` history rows into the in-memory chat maps.
 *
 * Rows append without clearing, so a second full pass doubles every chat.
 * With [only] set, that peer is rebuilt from scratch and every other chat
 * is left untouched (UNBLOCK-DUPLICATES-HISTORY). [labels] name a voice
 * note and a photo in the chat list (`chatPreviewText`).
 */
internal fun mergeHistory(
    items: List<HistoryItem>,
    msgMap: MutableMap<String, MutableList<ChatMsg>>,
    chatMap: MutableMap<String, ChatPreview>,
    blockedPeers: Set<String>,
    nameFor: (String) -> String,
    labels: PreviewLabels,
    only: String? = null,
) {
    if (only != null) {
        msgMap.remove(only)
        chatMap.remove(only)
    }
    items.forEach { h ->
        if (h.peerHashHex in blockedPeers) return@forEach
        if (only != null && h.peerHashHex != only) return@forEach
        // TASK-417: a row soft-deleted before store v57 waits to be erased at
        // the next unlocked pass; a deleted message shows no bubble.
        if (h.deletedAtMs != null) return@forEach
        val list = msgMap.getOrPut(h.peerHashHex) { mutableListOf() }
        // TASK-291: a live event got here before the history did.
        if (!h.mine && NodeStateReducer.holdsReceived(list, h.lxmfTimestampF64)) return@forEach
        val id =
            if (h.mine) h.sendId ?: "snd-hist-${h.timestampMs}-${list.size}"
            else "rx-${h.timestampMs}-${h.peerHashHex.take(8)}-${list.size}"
        list.add(
            ChatMsg(
                id = id,
                mine = h.mine,
                text = h.text,
                timeMs = h.timestampMs,
                sendId = if (h.mine) h.sendId else null,
                status = mapStatus(h.status),
                verified = h.verified,
                // MSGR-REPLY-persist (v7): the quote survives a UI restart.
                replyQuote = h.replyQuote,
                // TASK-433: the reply's target, quoted from this device's copy.
                replyTo = h.replyTo?.let { ReplyTarget(it.lxmfTimestampF64, it.mine) },
                // MSGR-READ (v8): "read" survives a restart.
                readAtMs = h.readAtMs,
                // TASK-426 (v60): "heard" survives a restart.
                heardAtMs = h.heardAtMs,
                // MSGR-REACT (v9): identifier for the wire react +
                // persisted slots survive a restart.
                lxmfTimestampF64 = h.lxmfTimestampF64,
                reactionMineEmoji = h.reactionMineEmoji,
                reactionTheirsEmoji = h.reactionTheirsEmoji,
                // MSGR-EDITDEL (v12): an edit survives a restart.
                editContent = h.editContent,
                editAtMs = h.editAtMs,
                // PROD-ANDROID-ATTACH-RAM: history() gives ONLY
                // metadata + size; the picture/file bytes are loaded
                // lazily in the Bubble via loadAttachment (OOM fix —
                // bytes of ≤500 rows no longer hang in messages).
                imageType = h.imageType,
                fileName = h.fileName,
                imageSize = h.imageSize?.toInt(),
                fileSize = h.fileSize?.toInt(),
                voice = h.voice,
                fileIdHex = h.fileIdHex,
            ),
        )
        val prev = chatMap[h.peerHashHex]
        chatMap[h.peerHashHex] = ChatPreview(
            peerHashHex = h.peerHashHex,
            name = nameFor(h.peerHashHex),
            lastText = chatPreviewText(
                h.text,
                image = h.imageType != null,
                fileName = h.fileName,
                voice = h.voice,
                labels = labels,
            ),
            lastMs = h.timestampMs,
            unread = (prev?.unread ?: 0) + if (!h.mine && !h.read) 1 else 0,
        )
    }
}
