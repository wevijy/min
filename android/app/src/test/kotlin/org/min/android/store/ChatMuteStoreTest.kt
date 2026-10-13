// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** In-memory [ContactPrefs] for a plain-JVM test (the app uses SharedPreferences). */
private class FakeMutePrefs : ContactPrefs {
    val map = HashMap<String, String>()
    override fun getString(key: String): String? = map[key]
    override fun putString(key: String, value: String) {
        map[key] = value
    }
    override fun remove(key: String) {
        map.remove(key)
    }
}

/** TASK-182 item 13: the "Without notifications" UI label, for groups and channels. */
class ChatMuteStoreTest {

    @Test
    fun nothing_is_muted_by_default() {
        val store = ChatMuteStore(FakeMutePrefs())
        assertFalse(store.isMuted("g:aabb"))
        assertFalse(store.isMuted("c:ccdd"))
    }

    @Test
    fun mute_then_unmute_roundtrip() {
        val prefs = FakeMutePrefs()
        val store = ChatMuteStore(prefs)
        store.setMuted("g:aabb", true)
        assertTrue(store.isMuted("g:aabb"))
        assertFalse(store.isMuted("c:aabb"))
        store.setMuted("g:aabb", false)
        assertFalse(store.isMuted("g:aabb"))
        // An empty set leaves no trace in prefs.
        assertTrue(prefs.map.isEmpty())
    }

    @Test
    fun one_csv_value_not_a_key_per_chat() {
        // Sealed prefs seal values, not key names: a key per chat would list
        // the muted chats in min_prefs.xml.
        val prefs = FakeMutePrefs()
        val store = ChatMuteStore(prefs)
        store.setMuted("g:aabb", true)
        store.setMuted("c:ccdd", true)
        assertEquals(1, prefs.map.size)
        assertNull(prefs.map.keys.firstOrNull { "aabb" in it || "ccdd" in it })
    }

    @Test
    fun survives_a_new_store_over_the_same_prefs() {
        val prefs = FakeMutePrefs()
        ChatMuteStore(prefs).setMuted("c:ccdd", true)
        assertTrue(ChatMuteStore(prefs).isMuted("c:ccdd"))
    }
}
