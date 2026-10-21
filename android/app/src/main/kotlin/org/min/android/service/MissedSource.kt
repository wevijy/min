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

    /** A direct-chat key (bare dest-hash) — the only kind a tap can deep-link to. */
    fun isDirect(key: String): Boolean = ':' !in key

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
