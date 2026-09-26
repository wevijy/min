// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.runtime.Immutable

/**
 * UX-unified: единая Telegram-style лента главного экрана. Сводит
 * 1:1 чаты, MLS-группы и каналы/группы-rosters в один отсортированный
 * по `lastActivityMs` список. Source-of-truth — `NodeUiState`
 * (`chats` + `groups` + `rosters` + `channelPosts`), агрегатор —
 * `NodeViewModel.unifiedFeed`.
 *
 * Типизация sealed: каждый элемент несёт идентификатор, по которому
 * `MinNavGraph` маршрутизирует тап на нужный экран — `CHAT/{hash}/{name}`,
 * `GROUP_CHAT/{gid}/{name}` либо `ROSTER_VIEW/{id}/{name}`.
 */
@Immutable
sealed class FeedItem {
    /** Уникальный ключ для `LazyColumn.items(key=…)`. */
    abstract val stableKey: String
    /** Wallclock последней активности для общей сортировки (desc). */
    abstract val lastActivityMs: Long
    abstract val title: String
    /** Превью-строка под заголовком. Пустая допустима. */
    abstract val subtitle: String
    /** Непрочитанные. Для group/channel честный 0 (не трекаем). */
    abstract val unread: Int

    /**
     * Единица 11: чат закреплён вверху ленты. Живёт в
     * [org.min.android.ChatPinStore] (device-local, ничего не уходит в
     * сеть), в ленту приезжает через `NodeUiState.pinnedChats`.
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
     * Единица 11: сборка `stableKey` вынесена из `get()`-ов, потому что
     * этот же ключ теперь строит не только лента — по нему `ChatPinStore`
     * помнит закрепление, а `NodeViewModel.forgetContact` его снимает.
     * Дублировать литерал `"d:"` по трём файлам = молча разъехаться на
     * первом же переименовании.
     */
    companion object {
        fun directKey(peerHashHex: String): String = "d:$peerHashHex"
        fun groupKey(groupIdHex: String): String = "g:$groupIdHex"
        fun channelKey(rosterIdHex: String): String = "c:$rosterIdHex"
    }
}

/**
 * Единица 11: порядок ленты. Закреплённые — блоком сверху, внутри блока
 * и под ним по-прежнему по времени последней активности (desc).
 *
 * Без единого закрепления функция обязана давать РОВНО тот же список, что
 * прежняя строка `sortedByDescending { it.lastActivityMs }` — это
 * контрольная рука замера (`FeedOrderTest`), а не пожелание: закрепление
 * не должно молча перетасовать ленту тем, кто им не пользуется.
 */
fun List<FeedItem>.orderedForFeed(): List<FeedItem> =
    sortedWith(
        compareByDescending<FeedItem> { it.pinned }
            .thenByDescending { it.lastActivityMs },
    )
