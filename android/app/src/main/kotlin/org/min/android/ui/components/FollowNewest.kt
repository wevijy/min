// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.platform.LocalDensity
import kotlinx.coroutines.flow.distinctUntilChanged

/**
 * Keeps a chat-like list (items in the same order as the [count] entries it
 * shows, newest last) at its newest entry without pulling the reader out of
 * history.
 *
 * - The first time the list has entries it jumps to the newest, without
 *   animating through the whole history.
 * - A new newest entry is followed only when the previous newest was on
 *   screen, or when it is the reader's own ([lastIsMine]).
 * - When the keyboard opens the list goes to the newest entry, so it is not
 *   left under the composer. The keyboard height is read inside a flow, not
 *   in the caller's body, so the keyboard animation does not recompose the
 *   screen on every frame.
 *
 * TASK-190: the chat, group and channel screens scrolled to the bottom on
 * every arrival, wherever the reader was.
 */
@Composable
fun FollowNewest(
    listState: LazyListState,
    count: Int,
    lastKey: Any?,
    lastIsMine: Boolean,
    followKeyboard: Boolean = true,
) {
    var seen by remember { mutableIntStateOf(0) }
    LaunchedEffect(lastKey) {
        val prev = seen
        seen = count
        if (count == 0) return@LaunchedEffect
        if (prev == 0) {
            listState.scrollToItem(count - 1)
            return@LaunchedEffect
        }
        val lastVisible = listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: -1
        val wasAtNewest = lastVisible >= prev - 1
        if (wasAtNewest || lastIsMine) listState.animateScrollToItem(count - 1)
    }
    if (!followKeyboard) return
    val ime = WindowInsets.ime
    val density = LocalDensity.current
    val currentCount by rememberUpdatedState(count)
    LaunchedEffect(listState, ime, density) {
        snapshotFlow { ime.getBottom(density) > 0 }
            .distinctUntilChanged()
            .collect { open ->
                if (open && currentCount > 0) listState.animateScrollToItem(currentCount - 1)
            }
    }
}
