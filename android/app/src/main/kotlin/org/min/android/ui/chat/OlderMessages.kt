// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.snapshotFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull

/** So many rows before the oldest loaded message the next page is read. */
private const val LOAD_AHEAD = 20

/** How long the feed may take to show the messages just loaded. */
private const val SHOW_WAIT_MS = 5_000L

/**
 * TASK-537: reads the messages before [oldestId], the oldest one [listState]
 * shows, as the reader scrolls up to them. The list keeps its rows by key, so
 * the ones on screen stay where they are. A [loadOlder] that brought nothing
 * leaves [oldestId] as it was, and the chat is not asked again.
 */
@Composable
internal fun LoadOlderOnScroll(listState: LazyListState, oldestId: String?, loadOlder: suspend () -> Unit) {
    val oldest by rememberUpdatedState(oldestId)
    val load by rememberUpdatedState(loadOlder)
    LaunchedEffect(listState) {
        // Only after a scroll up: a chat being opened lays its first rows out
        // before it jumps to the newest.
        snapshotFlow {
            oldest?.takeIf { listState.lastScrolledBackward && listState.firstVisibleItemIndex < LOAD_AHEAD }
        }.filterNotNull().collect { load() }
    }
}

/**
 * TASK-537: the index in [feed] of the message [target] names, reading older
 * messages with [loadOlder] until the feed holds it; -1 when the chat ends
 * without it.
 */
internal suspend fun reachReplyTarget(
    target: ReplyTarget,
    feed: () -> List<ChatMsg>,
    loadOlder: suspend () -> Boolean,
): Int {
    while (true) {
        val held = feed()
        val i = indexOfReplyTarget(held, target)
        if (i >= 0) return i
        val oldest = held.firstOrNull()?.id
        if (!loadOlder()) return -1
        withTimeoutOrNull(SHOW_WAIT_MS) {
            snapshotFlow { feed().firstOrNull()?.id }.first { it != oldest }
        } ?: return -1
    }
}
