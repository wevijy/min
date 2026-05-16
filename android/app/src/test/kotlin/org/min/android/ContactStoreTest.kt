package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** In-memory [ContactPrefs] для plain-JVM теста (в app — SharedPreferences). */
private class FakePrefs : ContactPrefs {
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
 * UX-B: персистентная адресная книга (alias по dest-hash). Имя контакта —
 * device-local UI-метка, переживает рестарт. Чистая логика (plain JVM).
 */
class ContactStoreTest {

    @Test
    fun unset_name_is_null() {
        val s = ContactStore(FakePrefs())
        assertNull(s.nameFor("0123456789abcdef0123456789abcdef"))
    }

    @Test
    fun set_then_get_roundtrip() {
        val s = ContactStore(FakePrefs())
        s.setName("aabbccddeeff00112233445566778899", "Alice")
        assertEquals("Alice", s.nameFor("aabbccddeeff00112233445566778899"))
    }

    @Test
    fun name_is_trimmed() {
        val s = ContactStore(FakePrefs())
        s.setName("hash1", "  Bob  ")
        assertEquals("Bob", s.nameFor("hash1"))
    }

    @Test
    fun blank_or_null_clears_entry() {
        val s = ContactStore(FakePrefs())
        s.setName("hash1", "Carol")
        s.setName("hash1", "   ")
        assertNull(s.nameFor("hash1")) // blank → запись удалена
        s.setName("hash1", "Dave")
        s.setName("hash1", null)
        assertNull(s.nameFor("hash1")) // null → запись удалена
    }

    @Test
    fun persists_across_new_store_same_prefs() {
        val prefs = FakePrefs()
        ContactStore(prefs).setName("h", "Eve")
        // Новый инстанс над теми же prefs — имитация рестарта приложения.
        assertEquals("Eve", ContactStore(prefs).nameFor("h")) // переживает «рестарт»
    }

    @Test
    fun overwrite_updates_name() {
        val s = ContactStore(FakePrefs())
        s.setName("h", "Frank")
        s.setName("h", "Franklin")
        assertEquals("Franklin", s.nameFor("h"))
    }
}
