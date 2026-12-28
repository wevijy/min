// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.layout.WindowInsets
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.gestures.scrollBy
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.launch
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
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
    place: FeedPlace? = null,
): Int {
    var seen by remember { mutableIntStateOf(0) }
    var seenKey by remember { mutableStateOf<Any?>(null) }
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
    // TASK-672: rows that grow after the jump (pictures decoding) must not
    // carry a reader at the newest up into the history.
    LaunchedEffect(listState) { StayAtNewest(listState) }
    val latestPlace by rememberUpdatedState(place)
    DisposableEffect(listState, place?.chat) {
        // The chat being left, not the one [place] may name by now.
        val leaving = place
        onDispose { leaving?.let { it.positions[it.chat] = spotOf(listState) } }
    }
    // TASK-537: older entries loaded in front of the list are not new ones.
    LaunchedEffect(count) { if (lastKey == seenKey) seen = count }
    LaunchedEffect(lastKey) {
        val prev = seen
        seen = count
        seenKey = lastKey
        if (count == 0) return@LaunchedEffect
        if (prev == 0) {
            // TASK-672: back where the reader left this chat; at the newest
            // when they left it there, or when that entry is gone.
            val spot = latestPlace?.let { it.positions[it.chat] } as? FeedSpot.At
            val at = spot?.let { latestPlace?.indexOf?.invoke(it.key) } ?: -1
            if (spot != null && at >= 0) listState.scrollToItem(at, spot.offset) else listState.scrollToItem(count - 1)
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

/** Where [list] stands now, to come back to (TASK-672). */
private fun spotOf(list: LazyListState): FeedSpot {
    if (!list.canScrollForward) return FeedSpot.Newest
    val first = list.layoutInfo.visibleItemsInfo.firstOrNull() ?: return FeedSpot.Newest
    return FeedSpot.At(first.key, list.firstVisibleItemScrollOffset)
}

/** One layout of the list, as [StayAtNewest] compares them. */
private data class ListFrame(val first: Int, val offset: Int, val total: Int, val below: Boolean)

/**
 * TASK-672: keeps a reader who is at the newest entry there while rows grow.
 * The list holds its first visible row in place, so a picture that decodes
 * after the jump pushes the newest rows off the bottom. A layout that has
 * entries below the screen where the one before had none, with the same
 * first row at the same offset and the same entries, is that growth — no
 * scroll made it, neither the reader's nor a jump's — and the list goes back
 * to its end. A new entry (the count changes) is left to [FollowNewest].
 */
private suspend fun StayAtNewest(list: LazyListState) {
    var before: ListFrame? = null
    snapshotFlow {
        ListFrame(
            list.firstVisibleItemIndex,
            list.firstVisibleItemScrollOffset,
            list.layoutInfo.totalItemsCount,
            list.canScrollForward,
        )
    }.collect { now ->
        val was = before
        before = now
        val grew = was != null && !was.below && now.below &&
            now.first == was.first && now.offset == was.offset && now.total == was.total
        if (grew && !list.isScrollInProgress) list.toEnd()
    }
}

/** Scrolls to the very end, the last entry's bottom included when it is taller than the screen. */
private suspend fun LazyListState.toEnd() {
    val last = layoutInfo.totalItemsCount - 1
    if (last < 0) return
    scrollToItem(last)
    var rounds = 0
    while (canScrollForward && rounds++ < END_ROUNDS) {
        scrollBy(layoutInfo.viewportSize.height.toFloat().coerceAtLeast(1f))
    }
}

/** A last entry taller than this many screens is not followed to its bottom. */
private const val END_ROUNDS = 4

/**
 * [imeBottom] — the keyboard's height in px, which the root takes off the
 * bottom of the list; read inside a flow only. While the keyboard moves,
 * the list keeps its entries as far from its bottom edge as they stood
 * before it moved, so the bottom edge keeps its entry.
 *
 * TASK-672: the list is set back to where it stood, rather than moved by the
 * keyboard's change. A closing keyboard leaves room the list fills from
 * above by itself when it has no more entries below, and a move by the full
 * height on top of that threw a reader at the newest up into the history;
 * on a device that fill comes in the same frame as the new height, so how
 * far the list moved by itself cannot be told from the keyboard's events.
 */
@Composable
internal fun FollowKeyboard(listState: LazyListState, imeBottom: () -> Int) {
    LaunchedEffect(listState) {
        // How far each entry stood from the bottom edge, at the last layout
        // that neither the keyboard nor a new height had touched.
        var settled: Map<Any, Int> = emptyMap()
        var settledIme = imeBottom()
        var lastHeight = -1
        var lastIme = settledIme
        snapshotFlow { listState.layoutInfo }.collect { info ->
            val height = info.viewportSize.height
            val ime = imeBottom()
            val resized = lastHeight >= 0 && height != lastHeight
            val still = !resized && ime == lastIme
            lastHeight = height
            lastIme = ime
            if (still) {
                settled = info.visibleItemsInfo.associate { it.key to info.viewportEndOffset - it.offset }
                settledIme = ime
                return@collect
            }
            // A new height the keyboard did not make is left alone.
            if (!resized || ime == settledIme) return@collect
            val back = info.visibleItemsInfo.firstNotNullOfOrNull { item ->
                settled[item.key]?.let { it - (info.viewportEndOffset - item.offset) }
            } ?: return@collect
            if (back != 0) listState.scrollBy(back.toFloat())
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
