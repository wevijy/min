// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import org.min.android.ui.components.AvatarColor
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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
    override fun keys(): Set<String> = map.keys.toSet()
}

/**
 * TASK-773: prefs over [map] that stop, as a killed process does, at the
 * [cutAt]-th write or remove; [dropTagged] makes a write under a tagged key
 * not land, as a disk that refused it; [unreadable] keys read as missing,
 * as a sealed value that does not open.
 */
private class CutPrefs(
    val map: MutableMap<String, String>,
    private val cutAt: Int = Int.MAX_VALUE,
    private val dropTagged: Boolean = false,
    private val unreadable: Set<String> = emptySet(),
) : ContactPrefs {
    var changes = 0
    var cut = false
    private fun change() {
        if (changes++ == cutAt) {
            cut = true
            throw IllegalStateException("cut at change $cutAt")
        }
    }
    override fun getString(key: String): String? = if (key in unreadable) null else map[key]
    override fun putString(key: String, value: String) {
        change()
        if (dropTagged && key.startsWith("profile.k/")) return
        map[key] = value
    }
    override fun remove(key: String) {
        change()
        map.remove(key)
    }
    override fun keys(): Set<String> = map.keys.toSet()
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
        // TASK-773: a value under the name is moved by the next start.
        assertNull(ProfileStore(prefs).avatarColor("id"))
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

    /** The profile of [name] as a build before TASK-773 left it, under its name. */
    private fun legacy(name: String): MutableMap<String, String> = mutableMapOf(
        "profile.$name.status" to "away",
        "profile.$name.hue" to "200",
        "profile.$name.color" to "10,20,30",
        "profile.$name.avatar_webp" to java.util.Base64.getEncoder().encodeToString(byteArrayOf(9, 8, 7)),
    )

    private fun assertReadsAsBefore(s: ProfileStore, name: String, scene: String) {
        assertEquals(scene, "away", s.statusText(name))
        assertEquals(scene, 200, s.avatarHueOverride(name))
        assertEquals(scene, AvatarColor(10, 20, 30), s.avatarColor(name))
        assertArrayEquals(scene, byteArrayOf(9, 8, 7), s.avatarPhoto(name))
    }

    /**
     * TASK-773: the move of the keys named by the account is cut at every
     * write or remove it makes; the next start finishes it, and the profile
     * reads as before, with no key naming the account.
     */
    @Test
    fun a_cut_anywhere_in_the_move_loses_nothing() {
        val name = "Mallory Zed"
        val whole = CutPrefs(legacy(name)).also { ProfileStore(it) }
        assertTrue("control: the move changes something (${whole.changes})", whole.changes >= 9)
        var cuts = 0
        for (cutAt in 0 until whole.changes) {
            val map = legacy(name)
            val cutting = CutPrefs(map, cutAt = cutAt)
            runCatching { ProfileStore(cutting) }
            if (cutting.cut) cuts++
            val next = ProfileStore(CutPrefs(map))
            assertReadsAsBefore(next, name, "cut at change $cutAt")
            assertEquals("cut at change $cutAt: keys naming the account", emptyList<String>(), map.keys.filter { name in it })
        }
        assertEquals("every cut point fired", whole.changes, cuts)
    }

    /** TASK-773: a key under the name goes only once its value reads back under the tag. */
    @Test
    fun a_write_that_does_not_land_keeps_the_old_key() {
        val name = "Mallory Zed"
        val map = legacy(name)
        ProfileStore(CutPrefs(map, dropTagged = true))
        assertEquals("the keys under the name stay", 4, map.keys.count { name in it })
        assertReadsAsBefore(ProfileStore(CutPrefs(map)), name, "after the disk took it")
    }

    /**
     * TASK-773: a tag secret there that does not open (a Keystore hiccup) is
     * not replaced: a new one would strand every key tagged under it.
     */
    @Test
    fun an_unreadable_secret_is_not_replaced() {
        val name = "Mallory Zed"
        val map = mutableMapOf<String, String>()
        ProfileStore(CutPrefs(map)).setStatusText(name, "away")
        val secret = map.getValue(org.min.android.MinApp.KEY_PROFILE_TAG_SECRET)
        val blind = ProfileStore(CutPrefs(map, unreadable = setOf(org.min.android.MinApp.KEY_PROFILE_TAG_SECRET)))
        assertNull("nothing reads without the secret", blind.statusText(name))
        blind.setStatusText(name, "lost")
        assertEquals("the secret stays", secret, map[org.min.android.MinApp.KEY_PROFILE_TAG_SECRET])
        assertEquals("the profile reads once it opens", "away", ProfileStore(CutPrefs(map)).statusText(name))
    }

    /**
     * TASK-773: the tag is keyed by a random secret of the phone. Under a
     * fixed key (all zeros, say) anyone with the APK computes the tag of a
     * guessed nickname and finds it in the file. Two phones tag one
     * nickname apart, and neither tags it as the HMAC under the zero key.
     */
    @Test
    fun the_tag_is_keyed_by_a_random_secret_of_the_phone() {
        val name = "Mallory Zed"
        val phones = List(2) { mutableMapOf<String, String>().also { ProfileStore(CutPrefs(it)).setStatusText(name, "away") } }
        val tagged = phones.map { phone -> phone.keys.single { it.startsWith("profile.k/") } }
        assertTrue("two phones tag one nickname apart: $tagged", tagged[0] != tagged[1])
        val mac = javax.crypto.Mac.getInstance("HmacSHA256")
        mac.init(javax.crypto.spec.SecretKeySpec(ByteArray(32), "HmacSHA256"))
        val unkeyed = mac.doFinal(name.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }.take(32)
        assertTrue("control: the unkeyed tag is ${unkeyed.length} hex", unkeyed.length == 32)
        assertEquals("keys holding the tag under the zero key", emptyList<String>(), tagged.filter { unkeyed in it })
    }
}
