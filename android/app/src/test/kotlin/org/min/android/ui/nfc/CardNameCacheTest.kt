// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nfc

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.store.ContactPrefs
import org.min.android.store.ContactStore

/**
 * TASK-584: a card's name seeds the name of an address the book knows
 * nothing of, and renames nobody — a known contact's name comes over the
 * pair, and an old card of the same owner, replayed, must not undo it.
 */
class CardNameCacheTest {

    private class MapPrefs : ContactPrefs {
        val map = HashMap<String, String>()
        override fun getString(key: String): String? = map[key]
        override fun putString(key: String, value: String) {
            map[key] = value
        }
        override fun remove(key: String) {
            map.remove(key)
        }
    }

    private val anna = "a1".repeat(24)

    @Test
    fun intro_card_does_not_rename_known_peer() {
        val book = ContactStore(MapPrefs())
        assertTrue("a stranger's card names it", cardNameToCache(book, anna, "Anna"))
        assertFalse("an empty name names nothing", cardNameToCache(book, anna, ""))

        book.setCachedName(anna, "Anna")
        assertFalse("a held name stays", cardNameToCache(book, anna, "Mama"))

        val contact = ContactStore(MapPrefs()).apply { addContact(anna) }
        assertFalse("a contact is not renamed by a card", cardNameToCache(contact, anna, "Mama"))
    }
}
