// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.WindowInsets
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.launch
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.withFrameNanos
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.ui.theme.MinShapes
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
 * - When the keyboard opens or closes the list moves by its height, so the
 *   entry at the bottom of the screen stays there: the newest stays above
 *   the composer, and a reader up in the history keeps their place
 *   (TASK-573: the open threw them to the newest). The keyboard height is
 *   read inside a flow, not in the caller's body, so the keyboard animation
 *   does not recompose the screen on every frame.
 *
 * TASK-190: the chat, group and channel screens scrolled to the bottom on
 * every arrival, wherever the reader was.
 *
 * TASK-564: returns how many entries arrived while the reader was up in the
 * history — for a "N new" pill ([NewMessagesPill]); it goes back to zero
 * once the newest entry is on screen.
 */
@Composable
fun FollowNewest(
    listState: LazyListState,
    count: Int,
    lastKey: Any?,
    lastIsMine: Boolean,
    followKeyboard: Boolean = true,
): Int {
    var seen by remember { mutableIntStateOf(0) }
    var missed by remember { mutableIntStateOf(0) }
    val latestCount by rememberUpdatedState(count)
    LaunchedEffect(listState) {
        snapshotFlow {
            val last = listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: -1
            last >= latestCount - 1
        }
            .distinctUntilChanged()
            .collect { atNewest -> if (atNewest) missed = 0 }
    }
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
        if (wasAtNewest || lastIsMine) {
            listState.animateScrollToItem(count - 1)
        } else if (count > prev) {
            missed += count - prev
        }
    }
    if (followKeyboard) {
        val ime = WindowInsets.ime
        val density = LocalDensity.current
        FollowKeyboard(listState) { ime.getBottom(density) }
    }
    return missed
}

/**
 * [imeBottom] — the keyboard's height in px, which the root takes off the
 * bottom of the list; read inside a flow only. Every change scrolls the
 * list by the same amount, so its bottom edge keeps its entry.
 */
@Composable
internal fun FollowKeyboard(listState: LazyListState, imeBottom: () -> Int) {
    LaunchedEffect(listState) {
        var last = imeBottom()
        snapshotFlow { imeBottom() }
            .distinctUntilChanged()
            .collect { now ->
                val delta = now - last
                last = now
                if (delta == 0) return@collect
                // The root's padding reaches the list's layout on the next
                // frame; scrolled before it, the newest entry has nowhere to
                // go yet and the move is lost.
                withFrameNanos {}
                listState.scrollBy(delta.toFloat())
            }
    }
}

/** [NewMessagesPill] that scrolls [listState] to its last item. */
@Composable
fun NewMessagesPill(count: Int, listState: LazyListState, modifier: Modifier = Modifier) {
    val scope = rememberCoroutineScope()
    NewMessagesPill(count, onClick = {
        scope.launch {
            val last = listState.layoutInfo.totalItemsCount - 1
            if (last >= 0) listState.animateScrollToItem(last)
        }
    }, modifier = modifier)
}

/**
 * TASK-564: "N new" over the bottom of a chat list while the reader is up
 * in the history; a tap goes to the newest. Draws nothing for [count] 0.
 */
@Composable
fun NewMessagesPill(count: Int, onClick: () -> Unit, modifier: Modifier = Modifier) {
    if (count <= 0) return
    Row(
        modifier = modifier
            .clip(MinShapes.statusChip)
            .background(MaterialTheme.colorScheme.primary)
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        // The chevron points right; turned, it points down to the newest.
        Icon(MinIcons.Chevron, contentDescription = null, tint = MaterialTheme.colorScheme.onPrimary, modifier = Modifier.size(16.dp).rotate(90f))
        Text(
            pluralStringResource(R.plurals.chat_new_messages, count, count),
            color = MaterialTheme.colorScheme.onPrimary,
            style = MaterialTheme.typography.labelLarge,
        )
    }
}
