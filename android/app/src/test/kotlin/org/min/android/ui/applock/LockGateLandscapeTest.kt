// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.applock

import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.security.AppLockVault
import org.min.android.security.ByteSealer
import org.min.android.security.LockStore
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-190: the PIN gate fits a landscape phone. MainActivity is not locked
 * to portrait, and the gate (icon, dots, keypad, "forgot PIN") is taller
 * than a 360 dp landscape screen, so its end must be reachable by scrolling.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w640dp-h360dp-land")
class LockGateLandscapeTest {

    @get:Rule
    val compose = createComposeRule()

    private class MemoryStore : LockStore {
        val strings = mutableMapOf<String, String?>()
        val bools = mutableMapOf<String, Boolean>()
        val ints = mutableMapOf<String, Int>()
        override fun string(key: String): String? = strings[key]
        override fun bool(key: String): Boolean = bools[key] ?: false
        override fun int(key: String): Int = ints[key] ?: 0
        override fun write(
            strings: Map<String, String?>,
            bools: Map<String, Boolean>,
            ints: Map<String, Int>,
        ): Boolean {
            strings.forEach { (k, v) -> if (v == null) this.strings.remove(k) else this.strings[k] = v }
            bools.forEach { (k, v) -> this.bools[k] = v }
            ints.forEach { (k, v) -> this.ints[k] = v }
            return true
        }
    }

    private class PlainSealer : ByteSealer {
        override fun seal(plaintext: ByteArray): String = plaintext.joinToString(",")
        override fun unseal(blob: String): ByteArray? =
            if (blob.isEmpty()) ByteArray(0) else blob.split(",").map { it.toByte() }.toByteArray()
    }

    @Test
    fun forgot_pin_is_reachable_in_landscape() {
        val forgot = RuntimeEnvironment.getApplication().getString(R.string.applock_forgot)
        compose.setContent {
            MinTheme { LockGateScreen(vault = AppLockVault(MemoryStore(), PlainSealer()), onUnlocked = {}) }
        }
        val screen = compose.onRoot().getUnclippedBoundsInRoot()
        // Without a scroll container the column hands the last child what is
        // left of 360 dp — nothing — and the button collapses to zero height.
        compose.onNodeWithText(forgot).performScrollTo().assertIsDisplayed()
        val shown = compose.onNodeWithText(forgot).getUnclippedBoundsInRoot()
        assertTrue("forgot PIN squeezed: $shown in $screen", shown.bottom - shown.top >= 20.dp)
        assertTrue("forgot PIN off screen: $shown in $screen", shown.bottom <= screen.bottom)
    }

    /** Scrolling must not cost the portrait gate its vertical centring. */
    @Test
    @Config(qualifiers = "w360dp-h800dp-port")
    fun gate_stays_centred_in_portrait() {
        val app = RuntimeEnvironment.getApplication()
        compose.setContent {
            MinTheme { LockGateScreen(vault = AppLockVault(MemoryStore(), PlainSealer()), onUnlocked = {}) }
        }
        val screen = compose.onRoot().getUnclippedBoundsInRoot()
        val title = compose.onNodeWithText(app.getString(R.string.applock_enter_pin)).getUnclippedBoundsInRoot()
        val forgot = compose.onNodeWithText(app.getString(R.string.applock_forgot)).getUnclippedBoundsInRoot()
        // The 48 dp shield and a 16 dp spacer sit above the title.
        val above = title.top - 64.dp - screen.top
        val below = screen.bottom - forgot.bottom
        assertTrue("not centred: above=$above below=$below", above > 16.dp && (above - below).value in -4f..4f)
    }

    /**
     * TASK-190 P3: the keypad keys are buttons for TalkBack, and the status
     * line ("wrong PIN", "locked for …") is announced when it changes.
     */
    @Test
    @Config(qualifiers = "w360dp-h800dp-port")
    fun keys_are_buttons_and_the_status_is_announced() {
        compose.setContent {
            MinTheme { LockGateScreen(vault = AppLockVault(MemoryStore(), PlainSealer()), onUnlocked = {}) }
        }
        compose.onNodeWithText("5").assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Button))
        compose.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsProperties.LiveRegion)).assertCountEquals(1)
    }
}
