// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** In-memory [ContactPrefs] for the plain-JVM test (in the app: SharedPreferences). */
private class FakePinPrefs : ContactPrefs {
    val map = HashMap<String, String>()
    override fun getString(key: String): String? = map[key]
    override fun putString(key: String, value: String) {
        map[key] = value
    }
    override fun remove(key: String) {
        map.remove(key)
    }
}

/**
 * Unit 11: chat pinning. Storage is device-local sealed prefs,
 * the same seam [ContactPrefs] as the address book.
 */
class ChatPinStoreTest {

    @Test
    fun nothing_is_pinned_by_default() {
        val store = ChatPinStore(FakePinPrefs())
        assertTrue(store.pinned().isEmpty())
        assertFalse(store.isPinned("d:aabb"))
    }

    @Test
    fun pin_then_unpin_roundtrip() {
        val store = ChatPinStore(FakePinPrefs())
        store.setPinned("d:aabb", true)
        assertTrue(store.isPinned("d:aabb"))
        store.setPinned("d:aabb", false)
        assertFalse(store.isPinned("d:aabb"))
    }

    @Test
    fun pin_survives_a_new_store_over_the_same_prefs() {
        // Process restart: the prefs are the same, the store object is a new one.
        val prefs = FakePinPrefs()
        ChatPinStore(prefs).setPinned("g:beef", true)
        assertTrue(ChatPinStore(prefs).isPinned("g:beef"))
    }

    @Test
    fun three_kinds_of_chat_coexist() {
        val store = ChatPinStore(FakePinPrefs())
        store.setPinned("d:aabb", true)
        store.setPinned("g:beef", true)
        store.setPinned("c:cafe", true)
        assertEquals(setOf("d:aabb", "g:beef", "c:cafe"), store.pinned())
    }

    @Test
    fun unpinning_the_last_one_removes_the_key_entirely() {
        // An empty string in prefs would record the fact that the user touched
        // pinning; when a pin is removed there is nothing to store.
        val prefs = FakePinPrefs()
        val store = ChatPinStore(prefs)
        store.setPinned("d:aabb", true)
        store.setPinned("d:aabb", false)
        assertNull(prefs.map["chats.pinned"])
    }

    @Test
    fun pinning_twice_does_not_duplicate() {
        val prefs = FakePinPrefs()
        val store = ChatPinStore(prefs)
        store.setPinned("d:aabb", true)
        store.setPinned("d:aabb", true)
        assertEquals("d:aabb", prefs.map["chats.pinned"])
    }

    @Test
    fun unpinning_one_keeps_the_others() {
        val store = ChatPinStore(FakePinPrefs())
        store.setPinned("d:aabb", true)
        store.setPinned("g:beef", true)
        store.setPinned("d:aabb", false)
        assertEquals(setOf("g:beef"), store.pinned())
    }
}
