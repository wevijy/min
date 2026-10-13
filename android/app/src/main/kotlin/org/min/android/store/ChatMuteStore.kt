// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

/**
 * TASK-182 item 13: "Mute notifications" for groups and channels. Keys are
 * `FeedItem.groupKey` / `FeedItem.channelKey` (`"g:<group_id>"`,
 * `"c:<roster_id>"`). A 1:1 chat keeps its own mute in [ContactStore]
 * (`contact.<hash>.muted`), which predates this store and is not moved.
 *
 * Same kind of mark as [ChatPinStore]: device-local, never on the wire.
 * One csv value under [KEY] for the same reason — [SealingContactPrefs]
 * seals values but not key names, so a key per chat would list the muted
 * chats in `min_prefs.xml`.
 */
class ChatMuteStore(private val prefs: ContactPrefs) {

    private fun muted(): Set<String> =
        prefs.getString(KEY)
            ?.split(SEP)
            ?.filter { it.isNotBlank() }
            ?.toSet()
            .orEmpty()

    fun isMuted(stableKey: String): Boolean = stableKey in muted()

    /** Mute or unmute; idempotent. An empty set removes the key. */
    fun setMuted(stableKey: String, muted: Boolean) {
        val next = if (muted) muted() + stableKey else muted() - stableKey
        if (next.isEmpty()) {
            prefs.remove(KEY)
        } else {
            prefs.putString(KEY, next.joinToString(SEP))
        }
    }

    private companion object {
        const val KEY = "chats.muted"
        const val SEP = ","
    }
}
