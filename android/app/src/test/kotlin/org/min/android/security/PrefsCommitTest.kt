// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import android.content.Context
import android.content.SharedPreferences
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import java.util.Base64
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.recovery.RecoverySession
import org.min.android.ui.applock.PinSetDialog
import org.min.android.ui.theme.MinTheme
import org.min.android.ui.recovery.RecoveryStep
import org.min.android.ui.recovery.recoveryStep
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-538: `SharedPreferences.commit()` does not throw when the disk refuses
 * the write, it says `false`, and the app-lock and recovery stores ignored it:
 * the screen said "PIN set" or "password set" with nothing on disk.
 */
@RunWith(RobolectricTestRunner::class)
class PrefsCommitTest {

    @get:Rule
    val compose = createComposeRule()

    /**
     * A disk that refuses every write, as `SharedPreferencesImpl.commit()` on a
     * full or failing disk: the values land in memory first, then the disk
     * write fails and `commit()` says `false`.
     */
    private class RefusingDisk(private val real: SharedPreferences) : SharedPreferences by real {
        override fun edit(): SharedPreferences.Editor = Refusing(real.edit())
    }

    private class Refusing(private val inner: SharedPreferences.Editor) : SharedPreferences.Editor by inner {
        override fun commit(): Boolean {
            inner.apply()
            return false
        }
    }

    /** Reversible [ByteSealer]; the PIN crypto is [AppLockCryptoTest]'s. */
    private object PlainSealer : ByteSealer {
        override fun seal(plaintext: ByteArray): String = Base64.getEncoder().encodeToString(plaintext)
        override fun unseal(blob: String): ByteArray? = Base64.getDecoder().decode(blob)
    }

    /** Reversible [ValueSealer] for the sealed recovery blob. */
    private object ReversingSealer : ValueSealer {
        override fun seal(plaintext: String): String = plaintext.reversed()
        override fun unseal(blob: String): String? = blob.reversed()
    }

    private val prefs = RuntimeEnvironment.getApplication().getSharedPreferences("task538", Context.MODE_PRIVATE)

    /** The store [AppLockVault.sharedStore] builds, over [p]. */
    private fun store(p: SharedPreferences): LockStore =
        SealingLockStore(AppLockVault.rawStore(p), ReversingSealer, MinApp.SEALED_PREF_KEYS)

    private fun vault(s: LockStore) = AppLockVault(s, PlainSealer, sleeper = {})

    private fun session(s: LockStore) =
        RecoverySession(s, vault(s), opens = { blob, pw -> blob == "blob" && pw == "right" }, sleeper = {})

    @Test
    fun a_failed_prefs_commit_is_not_reported_as_saved() {
        refusalsAreSteps()
        // The PIN dialog shows the refusal in place (the recovery dialog's
        // display is `RecoveryStepTest`'s).
        // TASK-558: the dialog runs the save itself; drive it through the refusing disk.
        compose.setContent {
            MinTheme {
                PinSetDialog(
                    title = "",
                    save = { pin ->
                        recoveryStep(R.string.applock_save_failed) {
                            vault(store(RefusingDisk(prefs))).setPin(pin)
                            true
                        }
                    },
                    onSaved = {},
                    onDismiss = {},
                )
            }
        }
        compose.onAllNodes(hasSetTextAction())[0].performTextInput("2580")
        compose.onAllNodes(hasSetTextAction())[1].performTextInput("2580")
        compose.onNode(hasText(RuntimeEnvironment.getApplication().getString(R.string.applock_save)) and hasClickAction())
            .performClick()
        compose.waitForIdle()
        compose.onNodeWithText(RuntimeEnvironment.getApplication().getString(R.string.applock_save_failed))
            .assertIsDisplayed()
    }

    private fun refusalsAreSteps() = runBlocking {
        val working = store(prefs)
        val refusing = store(RefusingDisk(prefs))
        val saveFailed = RecoveryStep.Failed(R.string.recovery_save_failed)
        val pinFailed = RecoveryStep.Failed(R.string.applock_save_failed)
        val pin = "2580"

        assertEquals(
            "a recovery password the disk refused is not reported as set",
            saveFailed,
            recoveryStep(R.string.recovery_save_failed) { session(refusing).persistPassword("blob", "") },
        )
        assertFalse("and this process does not run on it", session(working).isSet())
        assertEquals(
            "a PIN the disk refused is not reported as set",
            pinFailed,
            recoveryStep(R.string.applock_save_failed) {
                vault(refusing).setPin(pin)
                true
            },
        )
        assertFalse("and the lock is not on in this process", vault(working).isEnabled())

        // Control: a disk that takes the writes saves both.
        assertEquals(
            RecoveryStep.Done,
            recoveryStep(R.string.recovery_save_failed) { session(working).persistPassword("blob", "") },
        )
        assertEquals(
            RecoveryStep.Done,
            recoveryStep(R.string.applock_save_failed) {
                vault(working).setPin(pin)
                true
            },
        )
        assertTrue("control: saved", session(working).isSet() && vault(working).isEnabled())

        // The other settings of the two screens: log out, lock off, biometrics on and off.
        working.write(strings = mapOf(IdentityDek.PREF_DEK_CT to "ct"))
        assertEquals(
            "a logout the disk refused is not reported as done",
            RecoveryStep.Failed(R.string.recovery_logout_failed),
            recoveryStep(R.string.recovery_logout_failed) { session(refusing).logout("right") },
        )
        assertEquals("the wrapped DEK stays in this process", "ct", prefs.getString(IdentityDek.PREF_DEK_CT, null))
        assertFalse("no password is asked for", prefs.getBoolean(RecoverySession.KEY_REQUIRES_PASSPHRASE, false))
        assertEquals(pinFailed, recoveryStep(R.string.applock_save_failed) { vault(refusing).disable(pin) })
        assertTrue("the lock stays on", vault(working).isEnabled())
        assertEquals(pinFailed, recoveryStep(R.string.applock_save_failed) { vault(refusing).enableBiometric(pin) })
        assertFalse("biometrics stay off", vault(working).isBiometricEnabled())
        assertEquals(
            "control: a wrong PIN stays a wrong PIN",
            RecoveryStep.WrongSecret,
            recoveryStep(R.string.applock_save_failed) { vault(working).enableBiometric("0000") },
        )
        assertEquals(RecoveryStep.Done, recoveryStep(R.string.applock_save_failed) { vault(working).enableBiometric(pin) })
        assertEquals(
            pinFailed,
            recoveryStep(R.string.applock_save_failed) {
                vault(refusing).disableBiometric()
                true
            },
        )
        assertTrue("biometrics stay on", vault(working).isBiometricEnabled())
    }
}
