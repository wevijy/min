// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.recovery

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import java.security.ProviderException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.recovery.RecoverySession
import org.min.android.security.AppLockVault
import org.min.android.security.ByteSealer
import org.min.android.security.LockStore
import org.min.android.security.SealingLockStore
import org.min.android.security.ValueSealer
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-533: the recovery screen called `session.persistPassword` bare inside
 * `scope.launch`. The blob is sealed under the Keystore on its way into the
 * prefs (`SealingLockStore`), and a seal that throws left the coroutine the
 * way the wrap did before TASK-522.
 */
@RunWith(RobolectricTestRunner::class)
class RecoveryStepTest {

    @get:Rule
    val compose = createComposeRule()

    private class MemoryStore : LockStore {
        val strings = mutableMapOf<String, String>()
        val bools = mutableMapOf<String, Boolean>()
        override fun string(key: String): String? = strings[key]
        override fun bool(key: String): Boolean = bools[key] ?: false
        override fun int(key: String): Int = 0
        override fun write(strings: Map<String, String?>, bools: Map<String, Boolean>, ints: Map<String, Int>): Boolean {
            strings.forEach { (k, v) -> if (v == null) this.strings.remove(k) else this.strings[k] = v }
            this.bools.putAll(bools)
            return true
        }
    }

    /** The Keystore refusing to seal, as `PrefSealer.seal` does with no catch of its own. */
    private object BrokenSealer : ValueSealer {
        override fun seal(plaintext: String): String = throw ProviderException("keystore")
        override fun unseal(blob: String): String? = null
    }

    private object NoPin : ByteSealer {
        override fun seal(plaintext: ByteArray): String = ""
        override fun unseal(blob: String): ByteArray? = null
    }

    private fun session(store: LockStore) =
        RecoverySession(store, AppLockVault(store, NoPin), opens = { _, pw -> pw == "right" }, sleeper = {})

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    @Test
    fun a_failed_recovery_persist_is_shown_not_thrown() {
        val raw = MemoryStore()
        val broken = session(SealingLockStore(raw, BrokenSealer, setOf(RecoverySession.KEY_RECOVERY_BLOB)))
        assertThrows("premise: the session throws when the seal fails", ProviderException::class.java) {
            runBlocking { broken.persistPassword("blob", "") }
        }

        val failed = runBlocking { recoveryStep(R.string.recovery_save_failed) { broken.persistPassword("blob", "") } }

        assertEquals(RecoveryStep.Failed(R.string.recovery_save_failed), failed)
        assertFalse("nothing is written", broken.isSet())
        assertTrue("nothing is written", raw.strings.isEmpty())

        val working = session(raw)
        assertEquals(
            "control: a write that works is done",
            RecoveryStep.Done,
            runBlocking { recoveryStep(R.string.recovery_save_failed) { working.persistPassword("blob", "") } },
        )
        assertEquals(
            "control: a wrong secret stays a wrong secret",
            RecoveryStep.WrongSecret,
            runBlocking { recoveryStep(R.string.recovery_logout_failed) { working.logout("wrong") } },
        )

        compose.setContent {
            MinTheme {
                PasswordSetDialog(
                    title = "",
                    proof = RecoverySession.Proof.NONE,
                    wrongSecret = false,
                    failure = (failed as RecoveryStep.Failed).notice,
                    onEdit = {},
                    onConfirm = { _, _ -> },
                    onDismiss = {},
                )
            }
        }
        compose.onNodeWithText(str(R.string.recovery_save_failed)).assertIsDisplayed()
    }
}
