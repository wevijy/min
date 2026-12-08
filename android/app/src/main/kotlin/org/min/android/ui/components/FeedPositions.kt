// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import java.util.concurrent.ConcurrentHashMap

/**
 * TASK-672: where the reader left a chat's list — at its newest entry, or
 * at an entry (its list key) scrolled by [At.offset] px past the top.
 */
@Immutable
sealed interface FeedSpot {
    /** At the newest entry: the chat opens there again, whatever arrived meanwhile. */
    data object Newest : FeedSpot

    /** Up in the history, at the entry keyed [key]. */
    data class At(val key: Any, val offset: Int) : FeedSpot
}

/**
 * TASK-672: the spot each chat was left at, for this process. It lives in
 * memory only (nothing of a chat's content is written out) and is cleared
 * with the account ([clear], logout and restore, off the main thread too).
 */
class FeedPositions {
    private val spots = ConcurrentHashMap<String, FeedSpot>()

    /** The spot [chat] was left at; `null` = never opened, or forgotten. */
    operator fun get(chat: String): FeedSpot? = spots[chat]

    /** Remembers that [chat] was left at [spot]. */
    operator fun set(chat: String, spot: FeedSpot) {
        spots[chat] = spot
    }

    /** Forgets every chat's spot. */
    fun clear() = spots.clear()
}

/**
 * TASK-672: one chat's place in [positions]: its key [chat], and how an
 * entry's list key maps to its index now ([indexOf], -1 when the list no
 * longer holds it).
 */
data class FeedPlace(
    val positions: FeedPositions,
    val chat: String,
    val indexOf: (Any) -> Int,
)

/**
 * TASK-672: [chat]'s place in [positions] for a list showing [items] keyed
 * by [key]; the index lookup always reads the latest [items].
 */
@Composable
fun <T> rememberFeedPlace(positions: FeedPositions, chat: String, items: List<T>, key: (T) -> Any): FeedPlace {
    val latest by rememberUpdatedState(items)
    val latestKey by rememberUpdatedState(key)
    return remember(positions, chat) {
        FeedPlace(positions, chat) { wanted -> latest.indexOfFirst { latestKey(it) == wanted } }
    }
}
