// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** In-memory [ContactPrefs] для plain-JVM теста (в app — SharedPreferences). */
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
 * Единица 11: закрепление чатов. Хранилище — device-local sealed prefs,
 * тот же шов [ContactPrefs], что у адресной книги.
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
        // Рестарт процесса: prefs те же, объект store — другой.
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
        // Пустая строка в prefs хранила бы факт «пользователь трогал
        // закрепление» — при снятом закреплении хранить нечего.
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
