// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.media.VoiceChat
import org.min.android.media.VoiceInfos
import org.min.android.media.VoiceSource
import org.min.android.media.voiceKey
import org.min.android.service.NodeViewModel

/**
 * TASK-902: what names this row to the player. Not [ChatMsg.id]: a received
 * row gets another one when the history is read again, and the voice that
 * plays would lose its bubble.
 */
internal fun ChatMsg.voiceRow(): String =
    (if (mine) sendId else null) ?: lxmfTimestampF64?.let { "at-$it" } ?: id

/**
 * TASK-665: the index of the voice that plays after the row [afterId] — the
 * next later voice of the peer the user has not started yet (`heardAtMs`
 * unset, TASK-446) — or `null`. Our own voices and the ones already heard are
 * passed over, as in Telegram.
 */
internal fun nextVoiceIndex(messages: List<ChatMsg>, afterId: String): Int? {
    val from = messages.indexOfFirst { it.id == afterId }
    if (from < 0) return null
    for (i in from + 1 until messages.size) {
        val m = messages[i]
        if (m.voice && !m.mine && m.heardAtMs == null) return i
    }
    return null
}

/**
 * TASK-665: the voices of one chat in the order they play. [after] loads the
 * next one ([nextVoiceIndex]) with its bytes — in memory only, like the
 * bubble's — and hands it to the player with its own [VoiceSource.next], so
 * the chain goes on. A row whose bytes do not load is passed over. [messages]
 * is read when the next voice is asked for, not when the queue is made.
 */
class ChatVoiceQueue internal constructor(
    private val messages: () -> List<ChatMsg>,
    private val chat: VoiceChat,
    private val load: suspend (ChatMsg) -> ByteArray?,
    private val onStart: (ChatMsg) -> Unit,
) {
    suspend fun after(messageId: String): VoiceSource? {
        val list = messages()
        var afterId = messageId
        while (true) {
            val i = nextVoiceIndex(list, afterId) ?: return null
            val m = list[i]
            val bytes = load(m)
            if (bytes == null) {
                afterId = m.id
                continue
            }
            val key = withContext(Dispatchers.Default) { voiceKey(bytes) }
            return VoiceSource(
                key = key,
                bytes = bytes,
                durationMs = VoiceInfos.cached(key)?.durationMs ?: 0,
                title = chat.name,
                chat = chat,
                onStart = { onStart(m) },
                messageId = m.voiceRow(),
                next = { after(m.id) },
            )
        }
    }
}

/**
 * The queue of a 1:1 chat or of Saved: bytes the way the bubble loads them,
 * and a queued voice counts as heard the way a tapped one does (TASK-426/446).
 */
@Composable
internal fun rememberChatVoiceQueue(
    messages: List<ChatMsg>,
    peerHashHex: String,
    isSaved: Boolean,
    chat: VoiceChat,
    nodeVm: NodeViewModel,
): ChatVoiceQueue {
    val current by rememberUpdatedState(messages)
    return remember(peerHashHex, isSaved, chat, nodeVm) {
        ChatVoiceQueue(
            messages = { current },
            chat = chat,
            load = { m ->
                m.fileBytes ?: runCatching {
                    if (isSaved) {
                        m.sendId?.let { nodeVm.messaging.loadNoteAttachment(it) }
                    } else {
                        m.lxmfTimestampF64?.let { nodeVm.messaging.loadAttachment(peerHashHex, m.mine, it) }
                    }?.fileBytes
                }.getOrNull()
            },
            onStart = { m ->
                val ts = m.lxmfTimestampF64
                if (ts != null && !m.mine && !isSaved) {
                    nodeVm.messaging.markVoiceHeardHere(peerHashHex, ts)
                    nodeVm.signals.onVoiceStarted(peerHashHex, ts)
                }
            },
        )
    }
}

/**
 * TASK-665: the mini-player was tapped for a voice of this chat — scroll to
 * its row once the row is in [messages]. One feed item per message, so the
 * row's index is the item's.
 */
@Composable
internal fun VoiceFocusEffect(messages: List<ChatMsg>, listState: LazyListState) {
    val playback = LocalVoicePlayback.current ?: return
    val focus by playback.focus.collectAsState()
    LaunchedEffect(focus, messages.size) {
        val id = focus ?: return@LaunchedEffect
        val i = messages.indexOfFirst { it.voiceRow() == id }
        if (i < 0) return@LaunchedEffect
        listState.animateScrollToItem(i)
        playback.focusDone(id)
    }
}
