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
 * SEC-1c on-device proof: реальный `AndroidKeyStore`-cipher + ciphertext
 * физически на диске (raw-значение `SharedPreferences` = то, что
 * сериализуется в `min_prefs.xml`) + legacy-миграция на устройстве.
 *
 * Закрывает то, что plain-JVM unit (FakeSealer) принципиально не может:
 * боевой [PrefSealer] на TEE/StrongBox, и что в персистентном prefs нет
 * plaintext-alias после фикса. Другой ключ+формат+call-site, чем SEC-1
 * Tier-1 → НЕ precedent, нужен собственный device-proof (advisor).
 */
@RunWith(AndroidJUnit4::class)
class PrefSealerInstrumentedTest {

    private val ctx: Context get() = InstrumentationRegistry.getInstrumentation().targetContext

    /** Изолированный prefs-файл (не трогаем боевой `min_prefs`). */
    private fun realPrefs() = ctx.getSharedPreferences(TEST_PREFS, Context.MODE_PRIVATE)

    /** [ContactPrefs] поверх реального `SharedPreferences` с sync-commit. */
    private fun realContactPrefs(): ContactPrefs = object : ContactPrefs {
        private val p = realPrefs()
        override fun getString(key: String): String? = p.getString(key, null)
        override fun putString(key: String, value: String) {
            p.edit().putString(key, value).commit() // sync — детерминизм теста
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
        // Свежий GCM-IV на значение → один и тот же plaintext даёт разные blob.
        assertNotEquals(PrefSealer.seal("same"), PrefSealer.seal("same"))
    }

    @Test
    fun unseal_rejects_garbage_returns_null() {
        assertNull(PrefSealer.unseal("not-base64-$$$"))
        assertNull(PrefSealer.unseal("YWJj")) // валидный base64, но короче IV/невалид GCM
    }

    @Test
    fun sealed_contact_has_no_plaintext_in_persistent_prefs() {
        val sealed = SealingContactPrefs(realContactPrefs(), PrefSealer)
        sealed.putString("contact.h", SECRET)

        // Raw-значение в реальном SharedPreferences = то, что попадёт в xml.
        val onDisk = realPrefs().getString("contact.h", null)!!
        assertTrue("sentinel присутствует", onDisk.startsWith("s1c:"))
        assertFalse("plaintext НЕ на диске", onDisk.contains(SECRET))

        // Свежий инстанс декоратора над тем же файлом — имитация рестарта.
        val reopened = SealingContactPrefs(realContactPrefs(), PrefSealer)
        assertEquals(SECRET, reopened.getString("contact.h"))
    }

    @Test
    fun legacy_plaintext_migrates_on_device() {
        // Имитация записи ДО SEC-1c: plaintext напрямую в реальный prefs.
        realPrefs().edit().putString("contact.h", LEGACY).commit()

        val sealed = SealingContactPrefs(realContactPrefs(), PrefSealer)
        assertEquals("legacy отдаётся прозрачно", LEGACY, sealed.getString("contact.h"))

        // После чтения на диске уже запечатано, plaintext исчез.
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
