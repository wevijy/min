// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.animation.core.Animatable
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.Dp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import org.min.android.ui.theme.MinMotion

/**
 * TASK-658: messages that join the end of the feed while the chat is open
 * arrive in motion instead of popping in: a sent one rises out of the input
 * bar, an incoming one fades in from just below its place. The history the
 * chat opens with, and a page of it loaded later, stay still.
 *
 * Each arrival runs once, from the moment it joins the feed: one that
 * arrives while the reader is up in the history has settled by the time
 * they scroll down to it.
 */
@Stable
internal class FeedArrivals(private val scope: CoroutineScope) {
    private var known: HashSet<String>? = null
    private var newest: String? = null
    private val moving = mutableStateMapOf<String, Animatable<Float, *>>()

    /** Takes the feed, oldest first; the few new messages at its end start arriving. */
    fun update(feed: List<ChatMsg>) {
        val last = feed.lastOrNull()?.id
        val seen = known
        if (seen != null && last == newest) return
        newest = last
        val ids = feed.map { it.id }
        if (seen == null) {
            known = ids.toHashSet()
            return
        }
        val fresh = arrivalsIn(ids, seen)
        seen += ids
        for (id in fresh) {
            val progress = Animatable(0f)
            moving[id] = progress
            scope.launch {
                try {
                    progress.animateTo(1f, MinMotion.enterSpec())
                } finally {
                    moving.remove(id)
                }
            }
        }
    }

    /** 0 when message [id] has just joined, 1 once it has arrived (and for every other message). */
    fun progressOf(id: String): Float = moving[id]?.value ?: 1f
}

/**
 * The ids at the end of [ids] that [known] has not seen, oldest first; none
 * when more than [MAX_ARRIVALS] are new at once — that is a load, not an
 * arrival.
 */
internal fun arrivalsIn(ids: List<String>, known: Set<String>): List<String> {
    var start = ids.size
    while (start > 0 && ids[start - 1] !in known) start--
    val fresh = ids.subList(start, ids.size)
    return if (fresh.size in 1..MAX_ARRIVALS) fresh.toList() else emptyList()
}

/** More new messages at once than this is history arriving, not messages. */
private const val MAX_ARRIVALS = 3

/** The [FeedArrivals] of [feed], updated as the feed changes. */
@Composable
internal fun rememberFeedArrivals(feed: List<ChatMsg>): FeedArrivals {
    val scope = rememberCoroutineScope()
    val arrivals = remember(scope) { FeedArrivals(scope) }
    // After composition and before the lazy list composes its rows, so a
    // new row is never drawn settled for a frame first.
    SideEffect { arrivals.update(feed) }
    return arrivals
}

/**
 * The row of message [id] while it arrives: it fades in and rises by [rise]
 * into its place. A no-op once it has arrived.
 */
internal fun Modifier.arrival(arrivals: FeedArrivals, id: String, rise: Dp): Modifier = graphicsLayer {
    val p = arrivals.progressOf(id)
    if (p < 1f) {
        alpha = p
        translationY = (1f - p) * rise.toPx()
    }
}
