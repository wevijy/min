// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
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
 * MSGR-APPLOCK A2 on-device proof: боевой [AppLockSealer] на реальном
 * `AndroidKeyStore` (TEE/StrongBox) + полный [AppLockVault] поверх
 * реального `SharedPreferences` (то, что физически в xml).
 *
 * Закрывает то, что plain-JVM unit (FakeSealer) принципиально не
 * может: настоящий Keystore-cipher, отсутствие plaintext-PIN на диске,
 * wrong-PIN-reject через весь крипто-стек. Отдельный alias+формат vs
 * SEC-1c → НЕ precedent, нужен свой device-proof (advisor).
 */
@RunWith(AndroidJUnit4::class)
class AppLockSealerInstrumentedTest {

    private val ctx: Context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private fun realPrefs() = ctx.getSharedPreferences(TEST_PREFS, Context.MODE_PRIVATE)

    @Before
    fun clean() = realPrefs().edit().clear().commit().let {}

    @After
    fun wipe() = realPrefs().edit().clear().commit().let {}

    @Test
    fun real_keystore_byte_roundtrip_fresh_iv() {
        for (n in listOf(0, 1, 48, 4096)) {
            val data = ByteArray(n) { (it * 7 + 3).toByte() }
            val blob = AppLockSealer.seal(data)
            assertTrue("sentinel присутствует", blob.startsWith("s1c_pin:"))
            assertTrue("roundtrip на реальном Keystore", AppLockSealer.unseal(blob)!!.contentEquals(data))
        }
        // Свежий GCM-IV на значение → один и тот же plaintext = разные blob.
        val d = ByteArray(48) { 9 }
        assertNotEquals(AppLockSealer.seal(d), AppLockSealer.seal(d))
    }

    @Test
    fun unseal_rejects_garbage_and_missing_sentinel() {
        assertNull("нет sentinel", AppLockSealer.unseal("not-base64-$$$"))
        assertNull("нет sentinel у валидного b64", AppLockSealer.unseal("YWJj"))
        assertNull("sentinel есть, тело мусор", AppLockSealer.unseal("s1c_pin:notb64$$"))
        assertNull("sentinel есть, слишком коротко для IV/GCM", AppLockSealer.unseal("s1c_pin:YWJj"))
    }

    @Test
    fun vault_over_real_keystore_end_to_end_wrong_pin_rejected() {
        val store = AppLockVault.sharedStore(realPrefs())
        val v = AppLockVault(store, AppLockSealer)
        v.setPin("2580")

        // Свежий инстанс над тем же prefs — имитация рестарта процесса.
        val reopened = AppLockVault(AppLockVault.sharedStore(realPrefs()), AppLockSealer)
        assertTrue("верный PIN после рестарта", runBlocking { reopened.verify("2580") })
        assertFalse(
            "неверный PIN отвергнут через весь Keystore-стек",
            runBlocking { reopened.verify("0000") },
        )
        assertTrue(reopened.isEnabled())

        // На диске — sentinel'ный ciphertext, НЕ plaintext-PIN.
        val onDisk = realPrefs().getString(AppLockVault.KEY_CRED, null)!!
        assertTrue(onDisk.startsWith("s1c_pin:"))
        assertFalse("PIN не лежит plaintext'ом", onDisk.contains("2580"))
    }

    @Test
    fun pin_persists_across_vault_recreation_restart() {
        // FT-5 regression: PIN+enabled должны переживать рестарт процесса.
        // setPin через боевой Keystore-sealer + реальный SharedPreferences,
        // затем свежий Vault поверх ТОГО ЖЕ prefs (имитация рестарта) —
        // флаг enabled и verify обязаны сохраниться.
        AppLockVault(AppLockVault.sharedStore(realPrefs()), AppLockSealer).setPin("1379")

        val restarted = AppLockVault(AppLockVault.sharedStore(realPrefs()), AppLockSealer)
        assertTrue("enabled переживает рестарт", restarted.isEnabled())
        assertTrue("credential переживает рестарт", restarted.hasCredential())
        assertTrue("верный PIN после рестарта", runBlocking { restarted.verify("1379") })
    }

    @Test
    fun disable_wipes_credential_on_disk() {
        val v = AppLockVault(AppLockVault.sharedStore(realPrefs()), AppLockSealer)
        v.setPin("4815")
        assertTrue(v.isEnabled())
        assertTrue(runBlocking { v.disable("4815") })
        assertNull("credential стёрт с диска", realPrefs().getString(AppLockVault.KEY_CRED, null))
        assertFalse(realPrefs().getBoolean(AppLockVault.KEY_ENABLED, false))
        val reopened = AppLockVault(AppLockVault.sharedStore(realPrefs()), AppLockSealer)
        assertFalse(reopened.isEnabled())
        assertFalse(runBlocking { reopened.verify("4815") })
    }

    private companion object {
        const val TEST_PREFS = "applock_itest_prefs"
    }
}
