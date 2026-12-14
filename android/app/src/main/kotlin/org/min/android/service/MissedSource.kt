// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.min.android.store.ContactStore
import org.min.android.ui.chats.FeedItem
import uniffi.min_ffi.NodeEvent

/**
 * TASK-182 item 13: which inbound event raises a missed notification and
 * under which [MissedTracker] key. A direct message keys by the sender's
 * dest-hash (as before); a group message and a channel post key by the
 * chat (`FeedItem.groupKey` / `FeedItem.channelKey`), so the notification
 * line names the chat and its mute silences it. Muting a person does not
 * silence the groups they write in — the mutes are per chat.
 */
object MissedSource {

    /**
     * TASK-576 (decided 2026-11-26, "as in Telegram"): a direct chat's lines
     * stay until that chat is opened; a group's and a channel's still go on
     * the return to the foreground — their screens are hidden in v0.1, so
     * nothing would open them.
     */
    fun clearsOnForeground(key: String): Boolean =
        key.startsWith(FeedItem.groupKey("")) || key.startsWith(FeedItem.channelKey(""))

    /** TASK-576: whether [key] is the direct chat [peerHashHex], now on screen. */
    fun isChat(key: String, peerHashHex: String): Boolean = key.equals(peerHashHex, ignoreCase = true)

    /**
     * Whether [ev], recorded under [key], raises the missed notification
     * now. [shown] — the UI is in the foreground; [openChat] — the chat on
     * screen ([org.min.android.di.AppContainer.openChat]); [unlockedAtMs] —
     * wall clock of the last key unlock.
     *
     * TASK-736 (decided 2026-12-14, "as in Telegram"): with Min open a message
     * notifies too, unless its chat is the one on screen. A message received
     * before the last unlock is the unlock's drain of the spool: it came
     * under the locked key and was announced then (`BackgroundMessageSpooled`),
     * so it does not notify a second time (TASK-506's false duplicate).
     */
    fun notifiesNow(ev: NodeEvent, key: String, shown: Boolean, openChat: String?, unlockedAtMs: Long): Boolean {
        if (ev is NodeEvent.LxmfReceived && ev.receivedAtMs < unlockedAtMs) return false
        return !shown || openChat == null || !isChat(key, openChat)
    }

    /**
     * TASK-576: whether [key]'s lines leave the notification now that the UI
     * is shown: the open chat's ([openChat]) whenever it opens; a group's and
     * a channel's when the UI has just come back ([returned]). TASK-736: not
     * on any other change while it is open, or a group line that came while
     * Min was open would go when an unrelated chat opens.
     */
    fun clearsNow(key: String, returned: Boolean, openChat: String?): Boolean =
        (returned && clearsOnForeground(key)) || (openChat != null && isChat(key, openChat))

    /**
     * Key to record, or `null` when the event raises nothing, is muted, or
     * is a direct message from a blocked contact. TASK-428: the block lives
     * only in Android (the core still delivers such messages), so this is
     * where it keeps them out of the shade.
     */
    fun keyFor(
        ev: NodeEvent,
        isContactMuted: (String) -> Boolean,
        isContactBlocked: (String) -> Boolean,
        isChatMuted: (String) -> Boolean,
    ): String? {
        val direct = when (ev) {
            is NodeEvent.LxmfReceived -> ev.sourceHashHex
            is NodeEvent.BackgroundMessageSpooled -> ev.sourceHashHex
            else -> null
        }
        if (direct != null) return direct.takeUnless { isContactMuted(it) || isContactBlocked(it) }
        val chat = when (ev) {
            is NodeEvent.GroupMessageReceived -> FeedItem.groupKey(ev.groupIdHex.lowercase())
            is NodeEvent.ChannelPostReceived -> FeedItem.channelKey(ev.rosterIdHex.lowercase())
            else -> return null
        }
        return chat.takeUnless(isChatMuted)
    }

    /**
     * TASK-505: the LXMF timestamp a recorded event names its message by, as a
     * later delete names it (`target_ts_f64`); `null` for an event no delete reaches.
     */
    fun timestampOf(ev: NodeEvent): Double? = (ev as? NodeEvent.LxmfReceived)?.timestampUnix

    /**
     * TASK-505: the (direct-chat key, LXMF timestamp) of the message a delete
     * or its disappearing timer (TASK-520) erased, or `null` when it was ours — never a missed one — or the event
     * erases nothing.
     */
    fun deletedOf(ev: NodeEvent): Pair<String, Double>? = when (ev) {
        is NodeEvent.DeleteApplied -> if (ev.mine) null else ev.peerHashHex to ev.targetTsF64
        // TASK-520: the core announces only received ones — ours were never missed.
        is NodeEvent.MessageExpired -> ev.peerHashHex to ev.targetTsF64
        else -> null
    }

    /** A direct-chat key (bare dest-hash). */
    fun isDirect(key: String): Boolean = ':' !in key

    /**
     * The extra a tap on a notification of the single chat [soleKey] carries:
     * a direct chat by its hash, TASK-565 a group by its id. Null — a summary
     * of several chats, or a channel, whose name only the node store knows —
     * opens the app at the chat list.
     */
    fun tapExtra(soleKey: String?): Pair<String, String>? {
        val key = soleKey ?: return null
        if (isDirect(key)) return MinService.EXTRA_OPEN_CHAT_HASH to key
        val id = key.substringAfter(':')
        return if (key == FeedItem.groupKey(id)) MinService.EXTRA_OPEN_GROUP_ID to id else null
    }

    /**
     * Line name for a [MissedTracker] key: the contact's name, the group's
     * name, or the channel's name; fallback — the id's first 8 hex chars.
     */
    fun nameOf(
        key: String,
        contacts: ContactStore,
        groupName: (String) -> String?,
        channelName: (String) -> String?,
    ): String {
        val id = key.substringAfter(':')
        val name = when {
            isDirect(key) -> contacts.trustedName(key)
            key == FeedItem.groupKey(id) -> groupName(id)
            else -> channelName(id)
        }
        return name ?: id.take(8)
    }
}
