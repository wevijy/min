// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

/**
 * Unit 11 of the `min-v1-e2e` cycle: pinned chats — a device-local set of
 * feed keys that stay at the top of the list regardless of the time of
 * the last activity.
 *
 * The key is `FeedItem.stableKey` (`"d:<dest_hash>"` | `"g:<group_id>"` |
 * `"c:<roster_id>"`), so a 1:1 chat, a group and a channel can be pinned
 * by ONE mechanism: the feed on the main screen is single, and there is no separate storage
 * for channels at all ([ContactStore] knows only the dest hash, [GroupStore]
 * only the group id).
 *
 * **No DB schema is needed or introduced.** A pin is the same kind of label
 * as alias/mute/block/ttl ([ContactStore]): it lives on one device,
 * it does not go to the network (the counterpart does not learn it was pinned), and it
 * survives a restart through the same sealed prefs.
 *
 * It is stored as ONE csv value under the key [KEY], not as a flag per chat:
 * [SealingContactPrefs] seals values, but NOT key names, and
 * a `pin.<hash>` layout would lay out the list of important chats right in
 * `min_prefs.xml`. The caveat is honest: `contact.<hash>.*` already enumerates the
 * known hashes — csv does not make the address book a secret, it only
 * does not add a NEW list of "these are important to me".
 *
 * The order in the csv is not meaningful (it is a set): within the pinned block
 * the feed is still sorted by activity — see `orderedForFeed`.
 */
class ChatPinStore(private val prefs: ContactPrefs) {

    /** The pinned keys. Empty if nothing is pinned. */
    fun pinned(): Set<String> =
        prefs.getString(KEY)
            ?.split(SEP)
            ?.filter { it.isNotBlank() }
            ?.toSet()
            .orEmpty()

    fun isPinned(stableKey: String): Boolean = stableKey in pinned()

    /**
     * Pin/unpin. Idempotent. An empty set removes the key
     * (rather than writing an empty string) — then `min_prefs.xml` does not even keep
     * the fact that "the user touched pinning".
     */
    fun setPinned(stableKey: String, pinned: Boolean) {
        // The separator is safe: feed keys are a prefix + a hex identifier,
        // and there is no comma in them by construction (`FeedItem.directKey` etc.).
        val next = if (pinned) pinned() + stableKey else pinned() - stableKey
        if (next.isEmpty()) {
            prefs.remove(KEY)
        } else {
            prefs.putString(KEY, next.joinToString(SEP))
        }
    }

    private companion object {
        const val KEY = "chats.pinned"
        const val SEP = ","
    }
}
