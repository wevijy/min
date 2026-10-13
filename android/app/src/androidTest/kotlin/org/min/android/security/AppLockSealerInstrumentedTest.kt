// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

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
 * MSGR-APPLOCK A2 on-device proof: the real [AppLockSealer] on a real
 * `AndroidKeyStore` (TEE/StrongBox) + the full [AppLockVault] on top of a
 * real `SharedPreferences` (what physically lands in the xml).
 *
 * Covers what the plain-JVM unit (FakeSealer) fundamentally cannot
 * do: a real Keystore cipher, no plaintext PIN on disk,
 * wrong-PIN rejection through the whole crypto stack. A separate alias+format vs
 * SEC-1c → NOT a precedent; it needs its own device proof (advisor).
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
            assertTrue("sentinel present", blob.startsWith("s1c_pin:"))
            assertTrue("roundtrip on the real Keystore", AppLockSealer.unseal(blob)!!.contentEquals(data))
        }
        // A fresh GCM IV per value → the same plaintext gives different blobs.
        val d = ByteArray(48) { 9 }
        assertNotEquals(AppLockSealer.seal(d), AppLockSealer.seal(d))
    }

    @Test
    fun unseal_rejects_garbage_and_missing_sentinel() {
        assertNull("no sentinel", AppLockSealer.unseal("not-base64-$$$"))
        assertNull("no sentinel on a valid b64", AppLockSealer.unseal("YWJj"))
        assertNull("sentinel present, body is garbage", AppLockSealer.unseal("s1c_pin:notb64$$"))
        assertNull("sentinel present, too short for IV/GCM", AppLockSealer.unseal("s1c_pin:YWJj"))
    }

    @Test
    fun vault_over_real_keystore_end_to_end_wrong_pin_rejected() {
        val store = AppLockVault.sharedStore(realPrefs())
        val v = AppLockVault(store, AppLockSealer)
        v.setPin("2580")

        // A fresh instance over the same prefs — simulates a process restart.
        val reopened = AppLockVault(AppLockVault.sharedStore(realPrefs()), AppLockSealer)
        assertTrue("correct PIN after restart", runBlocking { reopened.verify("2580") })
        assertFalse(
            "wrong PIN rejected through the whole Keystore stack",
            runBlocking { reopened.verify("0000") },
        )
        assertTrue(reopened.isEnabled())

        // On disk — the sentinel ciphertext, NOT the plaintext PIN.
        val onDisk = realPrefs().getString(AppLockVault.KEY_CRED, null)!!
        assertTrue(onDisk.startsWith("s1c_pin:"))
        assertFalse("PIN is not stored as plaintext", onDisk.contains("2580"))
    }

    @Test
    fun pin_persists_across_vault_recreation_restart() {
        // FT-5 regression: PIN+enabled must survive a process restart.
        // setPin through the real Keystore sealer + the real SharedPreferences,
        // then a fresh Vault over THE SAME prefs (simulating a restart) —
        // the enabled flag and verify must be preserved.
        AppLockVault(AppLockVault.sharedStore(realPrefs()), AppLockSealer).setPin("1379")

        val restarted = AppLockVault(AppLockVault.sharedStore(realPrefs()), AppLockSealer)
        assertTrue("enabled survives restart", restarted.isEnabled())
        assertTrue("credential survives restart", restarted.hasCredential())
        assertTrue("correct PIN after restart", runBlocking { restarted.verify("1379") })
    }

    @Test
    fun disable_wipes_credential_on_disk() {
        val v = AppLockVault(AppLockVault.sharedStore(realPrefs()), AppLockSealer)
        v.setPin("4815")
        assertTrue(v.isEnabled())
        assertTrue(runBlocking { v.disable("4815") })
        assertNull("credential erased from disk", realPrefs().getString(AppLockVault.KEY_CRED, null))
        assertFalse(realPrefs().getBoolean(AppLockVault.KEY_ENABLED, false))
        val reopened = AppLockVault(AppLockVault.sharedStore(realPrefs()), AppLockSealer)
        assertFalse(reopened.isEnabled())
        assertFalse(runBlocking { reopened.verify("4815") })
    }

    private companion object {
        const val TEST_PREFS = "applock_itest_prefs"
    }
}
