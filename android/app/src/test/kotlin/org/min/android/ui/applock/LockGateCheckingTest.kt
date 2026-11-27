// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.applock

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import kotlinx.coroutines.awaitCancellation
import org.junit.Assert.assertFalse
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.security.AppLockVault
import org.min.android.security.ByteSealer
import org.min.android.security.LockStore
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-550: the gate wrote "Try again in 0 s" while the PIN was checked —
 * `locked` also covers a check in flight, and the status line then took the
 * pause text with a pause of zero. A check with no pause left says it is
 * checking; a real pause still counts down.
 */
@RunWith(RobolectricTestRunner::class)
@Config(qualifiers = "w360dp-h800dp-port")
class LockGateCheckingTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private class MemoryStore : LockStore {
        val strings = mutableMapOf<String, String?>()
        val bools = mutableMapOf<String, Boolean>()
        val ints = mutableMapOf<String, Int>()

        /** TASK-546: the disk refuses every write. */
        var refuse = false
        override fun string(key: String): String? = strings[key]
        override fun bool(key: String): Boolean = bools[key] ?: false
        override fun int(key: String): Int = ints[key] ?: 0
        override fun write(
            strings: Map<String, String?>,
            bools: Map<String, Boolean>,
            ints: Map<String, Int>,
        ): Boolean {
            if (refuse) return false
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

    /** A vault whose check never ends: the gate stays in flight for the test. */
    private fun hangingVault(failedBefore: Int): AppLockVault {
        val store = MemoryStore()
        val vault = AppLockVault(store, PlainSealer(), sleeper = { awaitCancellation() })
        vault.setPin(PIN)
        store.ints[AppLockVault.KEY_FAILED] = failedBefore
        return vault
    }

    private fun typePinAndSubmit() {
        PIN.forEach { compose.onNodeWithText(it.toString()).performClick() }
        compose.onNodeWithContentDescription(app.getString(R.string.applock_unlock)).performClick()
    }

    private fun zeroWait() = compose.onAllNodesWithText(app.getString(R.string.applock_locked_for, 0))

    @Test
    fun a_check_in_flight_shows_no_zero_second_wait() {
        compose.setContent { MinTheme { LockGateScreen(vault = hangingVault(failedBefore = 0), onUnlocked = {}) } }
        typePinAndSubmit()
        zeroWait().assertCountEquals(0)
        compose.onNodeWithText(app.getString(R.string.applock_checking)).assertIsDisplayed()
    }

    /**
     * The field path, TASK-571: the pause a wrong PIN earned counts down at
     * once — here as the gate opens, input locked — and the PIN entered
     * after it is checked, the gate saying so, never "0 s".
     */
    @Test
    fun a_pause_after_a_wrong_pin_counts_down_and_then_says_it_is_checking() {
        compose.mainClock.autoAdvance = false
        compose.setContent { MinTheme { LockGateScreen(vault = hangingVault(failedBefore = 1), onUnlocked = {}) } }
        compose.mainClock.advanceTimeByFrame()
        compose.onNodeWithText(app.getString(R.string.applock_locked_for, 1)).assertIsDisplayed()
        compose.mainClock.advanceTimeBy(PAUSE_PLUS_FRAMES_MS)
        typePinAndSubmit()
        compose.mainClock.advanceTimeByFrame()
        zeroWait().assertCountEquals(0)
        compose.onNodeWithText(app.getString(R.string.applock_checking)).assertIsDisplayed()
    }

    /**
     * TASK-571, the round of 2026-11-03: a wrong PIN shows its pause at once,
     * not on the next "ok" — there it read as the right PIN refused.
     */
    @Test
    fun a_wrong_pin_shows_its_pause_at_once() {
        val store = MemoryStore()
        val vault = AppLockVault(store, PlainSealer(), sleeper = {})
        vault.setPin(PIN)
        store.ints[AppLockVault.KEY_FAILED] = 1
        store.strings[AppLockVault.KEY_FAILED_AT] = "0"
        compose.mainClock.autoAdvance = false
        compose.setContent { MinTheme { LockGateScreen(vault = vault, onUnlocked = {}) } }
        "9876".forEach { compose.onNodeWithText(it.toString()).performClick() }
        compose.onNodeWithContentDescription(app.getString(R.string.applock_unlock)).performClick()
        val paused = app.getString(R.string.applock_locked_for, 5)
        // The check runs off the main thread; frames go one at a time, so the
        // countdown cannot run out before it is seen.
        compose.waitUntil(timeoutMillis = 10_000) {
            compose.mainClock.advanceTimeByFrame()
            compose.onAllNodesWithText(paused).fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithText(paused).assertIsDisplayed()
    }

    /**
     * TASK-546 AC#2: a failed-attempts count the disk refuses opens nothing
     * — the PIN, right as it is, is not checked — and the gate says why.
     */
    @Test
    fun a_refused_count_keeps_the_lock_gate_closed() {
        val store = MemoryStore()
        val vault = AppLockVault(store, PlainSealer(), sleeper = {})
        vault.setPin(PIN)
        store.refuse = true
        var unlocked = false
        compose.setContent { MinTheme { LockGateScreen(vault = vault, onUnlocked = { unlocked = true }) } }
        typePinAndSubmit()
        compose.waitUntil(timeoutMillis = 10_000) {
            compose.onAllNodesWithText(app.getString(R.string.applock_write_failed)).fetchSemanticsNodes().isNotEmpty()
        }
        compose.onNodeWithText(app.getString(R.string.applock_write_failed)).assertIsDisplayed()
        assertFalse("the right PIN opened a gate whose count was refused", unlocked)
    }

    private companion object {
        const val PIN = "1234"
        const val PAUSE_PLUS_FRAMES_MS = 1_100L
    }
}
