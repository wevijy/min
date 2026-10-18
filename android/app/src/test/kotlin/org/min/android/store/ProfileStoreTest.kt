// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import org.min.android.ui.components.AvatarColor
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
        s.setAvatarHueOverride("id", 400) // outside 0..359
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

        // New key got all the fields...
        assertEquals("online", s.statusText("new"))
        assertEquals(200, s.avatarHueOverride("new"))
        assertArrayEquals(byteArrayOf(9, 9), s.avatarPhoto("new"))
        // ...and the old one was cleared completely (bug: rename lost the profile).
        assertNull(s.statusText("old"))
        assertNull(s.avatarHueOverride("old"))
        assertNull(s.avatarPhoto("old"))
    }

    @Test
    fun migrate_same_name_is_noop() {
        val s = ProfileStore(FakeProfilePrefs())
        s.setStatusText("id", "online")
        s.migrate("id", "id")
        assertEquals("online", s.statusText("id")) // not erased
    }

    @Test
    fun migrate_partial_profile_only_moves_present_fields() {
        val s = ProfileStore(FakeProfilePrefs())
        s.setStatusText("old", "hi") // status only, no hue/photo
        s.migrate("old", "new")
        assertEquals("hi", s.statusText("new"))
        assertNull(s.avatarHueOverride("new"))
        assertNull(s.avatarPhoto("new"))
    }

    @Test
    fun avatar_color_round_trip_and_clear() {
        val s = ProfileStore(FakeProfilePrefs())
        assertNull(s.avatarColor("id"))
        s.setAvatarColor("id", AvatarColor(210, 45, 60))
        assertEquals(AvatarColor(210, 45, 60), s.avatarColor("id"))
        s.setAvatarColor("id", null)
        assertNull(s.avatarColor("id"))
    }

    @Test
    fun avatar_color_out_of_range_or_garbled_reads_as_auto() {
        val prefs = FakeProfilePrefs()
        val s = ProfileStore(prefs)
        s.setAvatarColor("id", AvatarColor(360, 45, 60))
        assertNull(s.avatarColor("id"))
        prefs.map["profile.id.color"] = "12,abc,40"
        assertNull(s.avatarColor("id"))
    }

    @Test
    fun avatar_color_is_migrated_and_cleared() {
        val s = ProfileStore(FakeProfilePrefs())
        s.setAvatarColor("old", AvatarColor(10, 20, 30))
        s.migrate("old", "new")
        assertEquals(AvatarColor(10, 20, 30), s.avatarColor("new"))
        assertNull(s.avatarColor("old"))
        s.clear("new")
        assertNull(s.avatarColor("new"))
    }
    /**
     * TASK-394 (A): every place that draws the own avatar reads one spec — the photo,
     * the hue override and the free colour together. The Settings header used to read
     * the photo alone, so a colour picked in Account never reached it.
     */
    @Test
    fun own_avatar_carries_colour_hue_and_photo() {
        val s = ProfileStore(FakeProfilePrefs())
        assertNull(s.ownAvatar("id").color)
        s.setAvatarColor("id", AvatarColor(0, 90, 50))
        s.setAvatarHueOverride("id", 33)
        s.setAvatarPhoto("id", byteArrayOf(7))
        val own = s.ownAvatar("id")
        assertEquals(AvatarColor(0, 90, 50), own.color)
        assertEquals(33, own.hueOverride)
        assertArrayEquals(byteArrayOf(7), own.photo)
    }
}
