// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

private class FakeProfilePrefs : ContactPrefs {
    val map = mutableMapOf<String, String>()
    override fun getString(key: String): String? = map[key]
    override fun putString(key: String, value: String) {
        map[key] = value
    }
    override fun remove(key: String) {
        map.remove(key)
    }
}

class ProfileStoreTest {

    @Test
    fun status_hue_avatar_round_trip() {
        val s = ProfileStore(FakeProfilePrefs())
        s.setStatusText("id", "online")
        s.setAvatarHueOverride("id", 120)
        s.setAvatarPhoto("id", byteArrayOf(1, 2, 3))
        assertEquals("online", s.statusText("id"))
        assertEquals(120, s.avatarHueOverride("id"))
        assertArrayEquals(byteArrayOf(1, 2, 3), s.avatarPhoto("id"))
    }

    @Test
    fun hue_out_of_range_is_ignored() {
        val s = ProfileStore(FakeProfilePrefs())
        s.setAvatarHueOverride("id", 400) // вне 0..359
        assertNull(s.avatarHueOverride("id"))
    }

    @Test
    fun migrate_moves_profile_to_new_name() {
        val prefs = FakeProfilePrefs()
        val s = ProfileStore(prefs)
        s.setStatusText("old", "online")
        s.setAvatarHueOverride("old", 200)
        s.setAvatarPhoto("old", byteArrayOf(9, 9))

        s.migrate("old", "new")

        // Новый ключ получил все поля...
        assertEquals("online", s.statusText("new"))
        assertEquals(200, s.avatarHueOverride("new"))
        assertArrayEquals(byteArrayOf(9, 9), s.avatarPhoto("new"))
        // ...а старый очищен полностью (баг: rename терял профиль).
        assertNull(s.statusText("old"))
        assertNull(s.avatarHueOverride("old"))
        assertNull(s.avatarPhoto("old"))
    }

    /**
     * Единица 16: старая запись `avatar_uri` больше не источник фото —
     * она была неисполнимым обещанием (грант picker'а живёт до перезапуска).
     * Осталась ровно в одном качестве: [ProfileStore.clear] её вычищает.
     */
    @Test
    fun legacy_uri_entry_is_only_cleaned_never_read() {
        val prefs = FakeProfilePrefs()
        val s = ProfileStore(prefs)
        prefs.map["profile.id.avatar_uri"] = "content://media/picker/1"
        assertNull("URI больше не считается фото", s.avatarPhoto("id"))
        s.clear("id")
        assertNull(prefs.map["profile.id.avatar_uri"])
    }

    @Test
    fun migrate_same_name_is_noop() {
        val s = ProfileStore(FakeProfilePrefs())
        s.setStatusText("id", "online")
        s.migrate("id", "id")
        assertEquals("online", s.statusText("id")) // не стёрт
    }

    @Test
    fun migrate_partial_profile_only_moves_present_fields() {
        val s = ProfileStore(FakeProfilePrefs())
        s.setStatusText("old", "hi") // только статус, без hue/фото
        s.migrate("old", "new")
        assertEquals("hi", s.statusText("new"))
        assertNull(s.avatarHueOverride("new"))
        assertNull(s.avatarPhoto("new"))
    }
}
