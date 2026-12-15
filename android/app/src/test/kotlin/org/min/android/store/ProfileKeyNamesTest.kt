// SPDX-License-Identifier: Apache-2.0
package org.min.android.store

import android.app.Application
import android.content.Context
import android.content.SharedPreferences
import androidx.test.core.app.ApplicationProvider
import javax.crypto.spec.SecretKeySpec
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.security.PrefSealer
import org.min.android.security.cachedMasterKey
import org.min.android.security.forgetMasterKey
import org.min.android.security.sealedContactPrefs
import org.min.android.ui.components.AvatarColor
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * TASK-773: no key name in `min_prefs` holds the account name. The profile
 * used to live under `profile.<name>.*`, so whoever held the app's data read
 * the nickname TASK-755 seals in the account directory.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = Application::class)
class ProfileKeyNamesTest {

    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val prefs: SharedPreferences get() = app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)
    private fun sealed() = sealedContactPrefs(prefs)

    @Before
    fun softwareSealKey() {
        cachedMasterKey(PrefSealer.MASTER_ALIAS) { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
        prefs.edit().clear().commit()
    }

    @After
    fun dropSealKey() {
        forgetMasterKey(PrefSealer.MASTER_ALIAS)
    }

    /** The key names of the prefs file that hold [name]. */
    private fun keysNaming(name: String): List<String> = prefs.all.keys.filter { it.contains(name) }

    /** The profile of [name] as a build before TASK-773 wrote it: under its name, sealed. */
    private fun legacyProfile(name: String) {
        val p = sealed()
        p.putString("profile.$name.status", "away")
        p.putString("profile.$name.hue", "200")
        p.putString("profile.$name.color", "10,20,30")
        p.putString("profile.$name.avatar_webp", java.util.Base64.getEncoder().encodeToString(byteArrayOf(9, 8, 7)))
    }

    @Test
    fun no_pref_key_name_holds_the_account_name() {
        legacyProfile(OLD)
        // Control: the detector sees the name where an earlier build put it.
        assertEquals("control: the legacy keys naming $OLD", 4, keysNaming(OLD).size)

        ProfileStore(sealed()).apply {
            setStatusText(NEW, "here")
            setAvatarHueOverride(NEW, 10)
            setAvatarColor(NEW, AvatarColor(1, 2, 3))
            setAvatarPhoto(NEW, byteArrayOf(1))
        }

        val profileKeys = prefs.all.keys.filter { it.startsWith("profile.") }
        assertEquals("profile keys examined: $profileKeys", 8, profileKeys.size)
        assertEquals("key names holding $OLD", emptyList<String>(), keysNaming(OLD))
        assertEquals("key names holding $NEW", emptyList<String>(), keysNaming(NEW))
    }

    @Test
    fun the_profile_reads_as_before_after_the_move() {
        legacyProfile(OLD)
        val store = ProfileStore(sealed())
        assertEquals("away", store.statusText(OLD))
        assertEquals(200, store.avatarHueOverride(OLD))
        assertEquals(AvatarColor(10, 20, 30), store.avatarColor(OLD))
        assertArrayEquals(byteArrayOf(9, 8, 7), store.avatarPhoto(OLD))
        // A new instance (the next start) reads the same.
        assertEquals("away", ProfileStore(sealed()).statusText(OLD))
        assertEquals(emptyList<String>(), keysNaming(OLD))
    }

    @Test
    fun a_rename_moves_the_profile_without_naming_either_name() {
        val store = ProfileStore(sealed())
        store.setStatusText(OLD, "away")
        store.setAvatarPhoto(OLD, byteArrayOf(5))
        store.migrate(OLD, NEW)
        assertEquals("away", store.statusText(NEW))
        assertArrayEquals(byteArrayOf(5), store.avatarPhoto(NEW))
        assertEquals(null, store.statusText(OLD))
        assertEquals(emptyList<String>(), keysNaming(OLD) + keysNaming(NEW))
    }

    /**
     * A backup carries the profile under the name, since the tag is the
     * phone's; on a new phone the store the app made at start reads it.
     */
    @Test
    fun a_backup_restored_on_a_new_phone_reads_in_a_store_made_before() {
        ProfileStore(sealed()).setStatusText(OLD, "away")
        val backup = AccountSettings.snapshot(prefs, sealed(), OLD)
        prefs.edit().clear().commit()
        val live = ProfileStore(sealed())
        assertTrue("applied", AccountSettings.restoreSnapshot(backup, prefs, sealed()) != null)
        assertEquals("away", live.statusText(OLD))
        assertEquals(emptyList<String>(), keysNaming(OLD))
        // The old phone's tagged keys do not come along: they open nothing here.
        assertEquals("profile keys", 1, prefs.all.keys.count { it.startsWith("profile.") })
    }

    @Test
    fun the_tag_secret_is_sealed_and_the_phones() {
        ProfileStore(sealed()).setStatusText(OLD, "away")
        val raw = prefs.getString(MinApp.KEY_PROFILE_TAG_SECRET, null)
        assertTrue("the secret is sealed at rest: $raw", raw != null && raw.startsWith("s1c:"))
        assertTrue("the secret is not the account's", !AccountPrefs.isAccountKey(MinApp.KEY_PROFILE_TAG_SECRET))
        assertTrue("nor carried by a backup", !AccountSettings.isCarried(MinApp.KEY_PROFILE_TAG_SECRET))
    }

    private companion object {
        // Not hex: a tag of hex digits cannot hold either by chance.
        const val OLD = "Mallory Zed"
        const val NEW = "Quinn Wyx"
    }
}
