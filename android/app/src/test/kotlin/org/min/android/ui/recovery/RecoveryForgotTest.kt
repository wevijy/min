// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.recovery

import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.recovery.RecoverySession
import org.min.android.security.AppLockVault
import org.min.android.security.ByteSealer
import org.min.android.security.LockStore
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-562: the recovery gate covers the whole app; without the password it
 * was a dead end. "Forgot the password?" offers a restore from a backup or
 * erasing everything, and the erase waits for its confirmation.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class RecoveryForgotTest {

    @get:Rule
    val compose = createComposeRule()

    private fun s(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private fun shown(id: Int) = compose.onAllNodesWithText(s(id)).fetchSemanticsNodes().isNotEmpty()

    private var wipes = 0

    private fun show() {
        val store = MemoryStore()
        compose.setContent {
            MinTheme {
                RecoveryGateScreen(
                    session = RecoverySession(store, AppLockVault(store, NoPin), opens = { _, _ -> false }),
                    onReauthed = {},
                    wipeAll = { _, _ -> wipes++; true },
                )
            }
        }
        compose.waitForIdle()
    }

    private fun click(id: Int) {
        compose.onNode(hasText(s(id)) and hasClickAction()).performClick()
        compose.waitForIdle()
    }

    @Test
    fun recoveryGateOffersForgotPassword() {
        show()
        compose.onNode(hasText(s(R.string.recovery_forgot)) and hasClickAction()).performScrollTo().performClick()
        compose.waitForIdle()
        assertTrue("says why there is no reset", shown(R.string.recovery_forgot_title))
        assertTrue("path 1: restore from a backup", shown(R.string.recovery_forgot_restore))
        assertTrue("path 2: start over", shown(R.string.recovery_forgot_wipe))
    }

    @Test
    fun forgotPasswordWipeNeedsConfirmation() {
        show()
        compose.onNode(hasText(s(R.string.recovery_forgot)) and hasClickAction()).performScrollTo().performClick()
        compose.waitForIdle()
        click(R.string.recovery_forgot_wipe)
        assertEquals("choosing the path erases nothing yet", 0, wipes)
        assertTrue("the confirmation says what goes", shown(R.string.wipe_all_body))
        assertTrue("TASK-443: it offers to erase Download/Min too", shown(R.string.wipe_all_downloads))

        // Control arm: Cancel erases nothing.
        click(R.string.cancel)
        assertEquals(0, wipes)

        compose.onNode(hasText(s(R.string.recovery_forgot)) and hasClickAction()).performScrollTo().performClick()
        compose.waitForIdle()
        click(R.string.recovery_forgot_wipe)
        click(R.string.wipe_all_confirm)
        assertEquals("confirmed: erased once", 1, wipes)
    }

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

    private object NoPin : ByteSealer {
        override fun seal(plaintext: ByteArray): String = ""
        override fun unseal(blob: String): ByteArray? = null
    }
}
