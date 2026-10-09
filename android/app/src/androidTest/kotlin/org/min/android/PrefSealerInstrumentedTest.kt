// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * SEC-1c on-device proof: the real `AndroidKeyStore` cipher + the ciphertext
 * physically on disk (the raw value of `SharedPreferences` = what
 * is serialized into `min_prefs.xml`) + the legacy migration on the device.
 *
 * It closes what the plain-JVM unit (FakeSealer) fundamentally cannot: the
 * production [PrefSealer] on TEE/StrongBox, and that there is no
 * plaintext alias in the persistent prefs after the fix. A different key+format+call site from
 * SEC-1
 * Tier-1 → NOT a precedent, it needs its own device proof (advisor).
 */
@RunWith(AndroidJUnit4::class)
class PrefSealerInstrumentedTest {

    private val ctx: Context get() = InstrumentationRegistry.getInstrumentation().targetContext

    /** An isolated prefs file (the production `min_prefs` is not touched). */
    private fun realPrefs() = ctx.getSharedPreferences(TEST_PREFS, Context.MODE_PRIVATE)

    /** [ContactPrefs] over a real `SharedPreferences` with sync commit. */
    private fun realContactPrefs(): ContactPrefs = object : ContactPrefs {
        private val p = realPrefs()
        override fun getString(key: String): String? = p.getString(key, null)
        override fun putString(key: String, value: String) {
            p.edit().putString(key, value).commit() // sync — test determinism
        }
        override fun remove(key: String) {
            p.edit().remove(key).commit()
        }
    }

    @Before
    fun clean() = realPrefs().edit().clear().commit().let {}

    @After
    fun wipe() = realPrefs().edit().clear().commit().let {}

    @Test
    fun prefSealer_real_keystore_roundtrip() {
        for (s in listOf("Alice", "Алиса 🦊 секрет", "", "x".repeat(4096))) {
            val blob = PrefSealer.seal(s)
            assertNotEquals("ciphertext ≠ plaintext", s, blob)
            assertEquals("roundtrip на реальном Keystore", s, PrefSealer.unseal(blob))
        }
        // A fresh GCM-IV per value → the same plaintext gives different blobs.
        assertNotEquals(PrefSealer.seal("same"), PrefSealer.seal("same"))
    }

    @Test
    fun unseal_rejects_garbage_returns_null() {
        assertNull(PrefSealer.unseal("not-base64-$$$"))
        assertNull(PrefSealer.unseal("YWJj")) // valid base64, but shorter than the IV / invalid GCM
    }

    @Test
    fun sealed_contact_has_no_plaintext_in_persistent_prefs() {
        val sealed = SealingContactPrefs(realContactPrefs(), PrefSealer)
        sealed.putString("contact.h", SECRET)

        // The raw value in the real SharedPreferences = what ends up in the xml.
        val onDisk = realPrefs().getString("contact.h", null)!!
        assertTrue("sentinel присутствует", onDisk.startsWith("s1c:"))
        assertFalse("plaintext НЕ на диске", onDisk.contains(SECRET))

        // A fresh instance of the decorator over the same file — a simulation of a restart.
        val reopened = SealingContactPrefs(realContactPrefs(), PrefSealer)
        assertEquals(SECRET, reopened.getString("contact.h"))
    }

    @Test
    fun legacy_plaintext_migrates_on_device() {
        // A simulation of a write BEFORE SEC-1c: plaintext directly into the real prefs.
        realPrefs().edit().putString("contact.h", LEGACY).commit()

        val sealed = SealingContactPrefs(realContactPrefs(), PrefSealer)
        assertEquals("legacy отдаётся прозрачно", LEGACY, sealed.getString("contact.h"))

        // After reading, the disk already holds the sealed form; the plaintext is gone.
        val migrated = realPrefs().getString("contact.h", null)!!
        assertTrue(migrated.startsWith("s1c:"))
        assertFalse(migrated.contains(LEGACY))
    }

    private companion object {
        const val TEST_PREFS = "sec1c_itest_prefs"
        const val SECRET = "AliceSecretAlias"
        const val LEGACY = "BobLegacyAlias"
    }
}
