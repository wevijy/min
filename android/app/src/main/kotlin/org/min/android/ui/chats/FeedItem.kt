// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.runtime.Immutable
import org.min.android.ui.chat.ChatMsg
import org.min.android.ui.chat.MsgStatus
import org.min.android.ui.chat.shownStatus

/**
 * UX-unified: a single Telegram-style feed of the main screen. It brings
 * 1:1 chats, MLS groups and channels/roster groups into one list sorted
 * by `lastActivityMs`. Source of truth — `NodeUiState`
 * (`chats` + `groups` + `rosters` + `channelPosts`), the aggregator —
 * `NodeViewModel.unifiedFeed`.
 *
 * The sealed typing: each item carries an identifier by which
 * `MinNavGraph` routes a tap to the right screen — `CHAT/{hash}/{name}`,
 * `GROUP_CHAT/{gid}/{name}` or `ROSTER_VIEW/{id}/{name}`.
 */
@Immutable
sealed class FeedItem {
    /** A unique key for `LazyColumn.items(key=…)`. */
    abstract val stableKey: String
    /** Wallclock of the last activity for the common sort (desc). */
    abstract val lastActivityMs: Long
    abstract val title: String
    /** The preview line under the title. Empty is allowed. */
    abstract val subtitle: String
    /** Unread. For group/channel an honest 0 (not tracked). */
    abstract val unread: Int

    /**
     * Unit 11: the chat is pinned to the top of the feed. It lives in
     * [org.min.android.store.ChatPinStore] (device-local, nothing goes out to the
     * network), and reaches the feed via `NodeUiState.pinnedChats`.
     */
    abstract val pinned: Boolean

    @Immutable
    data class Direct(
        val peerHashHex: String,
        override val title: String,
        override val subtitle: String,
        override val lastActivityMs: Long,
        override val unread: Int,
        override val pinned: Boolean = false,
        /** TASK-572: the unsent draft, shown instead of [subtitle]; null: none. */
        val draft: String? = null,
        /** TASK-677: the delivery of the last message when it is one's own; null: it is the peer's. */
        val lastOwn: OwnDelivery? = null,
    ) : FeedItem() {
        override val stableKey: String get() = directKey(peerHashHex)
    }

    @Immutable
    data class Group(
        val groupIdHex: String,
        override val title: String,
        override val subtitle: String,
        override val lastActivityMs: Long,
        override val unread: Int,
        override val pinned: Boolean = false,
    ) : FeedItem() {
        override val stableKey: String get() = groupKey(groupIdHex)
    }

    @Immutable
    data class Channel(
        val rosterIdHex: String,
        override val title: String,
        override val subtitle: String,
        override val lastActivityMs: Long,
        override val unread: Int,
        override val pinned: Boolean = false,
    ) : FeedItem() {
        override val stableKey: String get() = channelKey(rosterIdHex)
    }

    /**
     * Unit 11: building `stableKey` was moved out of the `get()`s, because
     * this same key now is built not only by the feed — `ChatPinStore`
     * remembers the pin by it, and `ContactActions.forgetContact` removes it.
     * Duplicating the literal `"d:"` across three files = a silent divergence at
     * the first rename.
     */
    companion object {
        fun directKey(peerHashHex: String): String = "d:$peerHashHex"
        fun groupKey(groupIdHex: String): String = "g:$groupIdHex"
        fun channelKey(rosterIdHex: String): String = "c:$rosterIdHex"
    }
}

/**
 * TASK-677: how far the chat's last message got when it is one's own:
 * [status] as its bubble shows it (`shownStatus`), and whether the peer
 * [read] it.
 */
@Immutable
data class OwnDelivery(val status: MsgStatus, val read: Boolean)

/** TASK-677: the delivery of the last message of [messages] when it is one's own, else `null`. */
internal fun lastOwnDelivery(messages: List<ChatMsg>?): OwnDelivery? {
    val last = messages?.lastOrNull { !it.system } ?: return null
    // Unit 12: a note in Saved did not travel, so it has no delivery to tell.
    if (!last.mine || last.status == MsgStatus.LOCAL) return null
    return OwnDelivery(last.shownStatus(), read = last.readAtMs != null)
}

/**
 * Unit 11: the feed order. Pinned chats — as a block on top, inside the block
 * and below it, still by the time of the last activity (desc).
 *
 * With no pins at all the function must give EXACTLY the same list as the
 * previous line `sortedByDescending { it.lastActivityMs }` — this is the control arm
 * of the measurement (`FeedOrderTest`), not a wish: pinning
 * must not silently shuffle the feed for those who do not use it.
 */
fun List<FeedItem>.orderedForFeed(): List<FeedItem> =
    sortedWith(
        compareByDescending<FeedItem> { it.pinned }
            .thenByDescending { it.lastActivityMs },
    )
