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

    @Immutable
    data class Direct(
        val peerHashHex: String,
        override val title: String,
        override val subtitle: String,
        override val lastActivityMs: Long,
        override val unread: Int,
    ) : FeedItem() {
        override val stableKey: String get() = "d:$peerHashHex"
    }

    @Immutable
    data class Group(
        val groupIdHex: String,
        override val title: String,
        override val subtitle: String,
        override val lastActivityMs: Long,
        override val unread: Int,
    ) : FeedItem() {
        override val stableKey: String get() = "g:$groupIdHex"
    }

    @Immutable
    data class Channel(
        val rosterIdHex: String,
        override val title: String,
        override val subtitle: String,
        override val lastActivityMs: Long,
        override val unread: Int,
    ) : FeedItem() {
        override val stableKey: String get() = "c:$rosterIdHex"
    }
}
