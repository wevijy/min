// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.animation.core.Animatable
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Color
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.min.android.service.MsgSearchResult
import org.min.android.ui.theme.MinMotion
import kotlin.math.abs

/**
 * TASK-668: the message a search hit names, briefly lit in the feed after the
 * jump to it, as Telegram does: the light comes up on the enter spec, holds,
 * and fades out by itself ([MinMotion.highlightFade]). With animations off
 * the whole flash takes no time and ends dark — it never stays lit.
 */
@Stable
internal class FeedHighlight(private val scope: CoroutineScope) {
    /** The message lit now, or null. */
    var litId by mutableStateOf<String?>(null)
        private set

    private val progress = Animatable(0f)
    private var flash: Job? = null

    /** Lights message [id]; a flash still running gives way to it. */
    fun flash(id: String) {
        flash?.cancel()
        litId = id
        flash = scope.launch {
            try {
                progress.snapTo(0f)
                progress.animateTo(1f, MinMotion.enterSpec())
                progress.animateTo(0f, MinMotion.highlightFade())
            } finally {
                if (litId == id) litId = null
            }
        }
    }

    /** How lit message [id] is: 0 dark, 1 fully lit. */
    fun levelOf(id: String): Float = if (id == litId) progress.value else 0f
}

/** The [FeedHighlight] of one chat screen. */
@Composable
internal fun rememberFeedHighlight(): FeedHighlight {
    val scope = rememberCoroutineScope()
    return remember(scope) { FeedHighlight(scope) }
}

/** The row of message [id] lit by [highlight] in [color] (full width, behind the bubble). */
internal fun Modifier.highlighted(highlight: FeedHighlight, id: String, color: Color): Modifier = drawBehind {
    val level = highlight.levelOf(id)
    if (level > 0f) drawRect(color.copy(alpha = color.alpha * level))
}

/**
 * TASK-668: index in [chat] of the message [hit] found, or -1 when the loaded
 * part of the chat does not hold it. The wire stamp names a message exactly;
 * a note has none and goes by its side and time — exact, else the nearest
 * one with the same text (the live bubble and the stored row may differ by
 * a few milliseconds).
 */
internal fun indexOfHit(chat: List<ChatMsg>, hit: MsgSearchResult): Int {
    hit.lxmfTimestampF64?.let { ts ->
        val i = indexOfReplyTarget(chat, ReplyTarget(ts, hit.mine))
        if (i >= 0) return i
    }
    val exact = chat.indexOfFirst { !it.system && it.mine == hit.mine && it.timeMs == hit.timeMs }
    if (exact >= 0) return exact
    return chat.indices
        .filter { i ->
            val m = chat[i]
            !m.system && m.mine == hit.mine && abs(m.timeMs - hit.timeMs) <= SAME_NOTE_MS &&
                (m.text == hit.text || m.editContent == hit.text)
        }
        .minByOrNull { abs(chat[it].timeMs - hit.timeMs) } ?: -1
}

/** A live note and its stored row are written within this of each other. */
private const val SAME_NOTE_MS = 5_000L

/** How long the feed may take to show the older messages it was asked to load. */
private const val LOAD_WAIT_MS = 5_000L

/**
 * TASK-668: brings the message [hit] names into view and lights it. When the
 * loaded part of the chat ([feed], read anew each time) does not hold it,
 * [loadOlder] reads the chat back to the hit's time first, and the jump waits
 * for the feed to show it. A hit the chat no longer holds (deleted since)
 * moves nothing. [settled] waits for the keyboard to go away first: the feed
 * keeps its bottom in place while the keyboard closes, which would carry the
 * message down the screen after the jump.
 *
 * @return whether the message was found.
 */
internal suspend fun jumpToHit(
    hit: MsgSearchResult,
    feed: () -> List<ChatMsg>,
    loadOlder: suspend (fromMs: Long) -> Unit,
    listState: LazyListState,
    highlight: FeedHighlight,
    settled: suspend () -> Unit = {},
): Boolean {
    if (indexOfHit(feed(), hit) < 0) {
        loadOlder(hit.timeMs)
        withTimeoutOrNull(LOAD_WAIT_MS) {
            snapshotFlow { indexOfHit(feed(), hit) }.first { it >= 0 }
        } ?: return false
    }
    settled()
    // Taken again: a message may have arrived meanwhile.
    val shown = feed()
    val i = indexOfHit(shown, hit)
    if (i < 0) return false
    // A third down from the top, not under the header: the reader sees
    // what came before it, too.
    listState.scrollToItem(i, -listState.layoutInfo.viewportSize.height / JUMP_OFFSET_DIVISOR)
    highlight.flash(shown[i].id)
    return true
}

/**
 * TASK-719 (design audit #5): opens a search hit with [jump]. When the jump
 * finds no message — deleted since, or the older history did not come — the
 * screen goes back to the results ([onMissed]) and says so ([say]); before,
 * it showed the feed where it was, as if the tap had done nothing.
 */
internal suspend fun openHit(jump: suspend () -> Boolean, onMissed: () -> Unit, say: suspend () -> Unit) {
    if (jump()) return
    onMissed()
    say()
}

/**
 * TASK-668: waits until the keyboard is gone, at most [KEYBOARD_WAIT_MS]
 * (with slowed animations it may take longer; the jump then goes anyway).
 */
@Composable
internal fun rememberKeyboardGone(): suspend () -> Unit {
    val ime = WindowInsets.ime
    val density = LocalDensity.current
    return remember(ime, density) {
        {
            withTimeoutOrNull(KEYBOARD_WAIT_MS) {
                snapshotFlow { ime.getBottom(density) }.first { it == 0 }
            }
        }
    }
}

/** The keyboard closes in about a third of a second. */
private const val KEYBOARD_WAIT_MS = 1_000L

/** The found message lands this fraction of the viewport down from the top. */
private const val JUMP_OFFSET_DIVISOR = 3

/** TASK-668: how strongly the light of a message reached from search tints its row. */
internal const val HIGHLIGHT_ALPHA = 0.22f
