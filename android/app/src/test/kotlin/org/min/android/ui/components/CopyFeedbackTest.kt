// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.content.ClipboardManager
import android.content.Context
import android.os.Looper
import android.provider.Settings
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.TextButton
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.security.SensitiveClipboard
import org.min.android.ui.contacts.CardShowPane
import org.min.android.ui.nfc.NfcNotice
import org.min.android.ui.theme.LocalMinHaptics
import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.MinHapticPlayer
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowToast
import java.time.Duration

/**
 * TASK-391, TASK-719 (design audit №7, decision 2026-12-13): a copy
 * of the phrase or of the intro link is confirmed by the one Min snackbar
 * ([MinNotices]) — not on the button, not by a system toast. The button
 * keeps its label. TASK-724: the snackbar is said only before Android 13
 * (the system's clipboard preview confirms from 13 on), so the tests that
 * expect it run on API 30; `CopyConfirmedOnceTest` pins both sides.
 *
 * The 60 s clearing of the phrase is pinned by
 * `SensitiveClipboardTest.the_copied_secret_is_cleared_after_the_timeout`.
 */
@RunWith(RobolectricTestRunner::class)
class CopyFeedbackTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()
    private val cm = app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

    /** Notices left by an earlier test: the channel is the app's, one per process. */
    private fun drainNotices() {
        while (MinNotices.takeForTest() != null) Unit
    }

    private fun assertSaidBySnackbar(label: String, notice: String) {
        compose.mainClock.autoAdvance = false
        compose.onNodeWithText(label).performClick()
        compose.mainClock.advanceTimeBy(100)
        assertEquals("the snackbar says it", notice, MinNotices.takeForTest())
        assertNull("said once", MinNotices.takeForTest())
        compose.onAllNodesWithText(label).assertCountEquals(1)
        compose.onAllNodesWithText(notice).assertCountEquals(0)
        assertNull("no system toast", ShadowToast.getLatestToast())
    }

    @Test
    @Config(sdk = [30])
    fun phrase_copy_is_confirmed_by_the_snackbar() {
        drainNotices()
        compose.setContent { MinTheme { SecretCopyButton(secret = "alpha beta") } }
        assertSaidBySnackbar(app.getString(R.string.id_copy), app.getString(R.string.copied))
        val clip = cm.primaryClip!!
        assertEquals("alpha beta", clip.getItemAt(0).text.toString())
        assertTrue(clip.description.extras.getBoolean(SensitiveClipboard.EXTRA_IS_SENSITIVE))
    }

    @Test
    @Config(sdk = [30])
    fun link_copy_is_confirmed_by_the_snackbar() {
        drainNotices()
        // TASK-414: the one link button of "Show"; the VM answers a tap with the link.
        val link = "min://intro/abc"
        compose.setContent {
            var notice by remember { mutableStateOf<NfcNotice?>(null) }
            MinTheme {
                Column {
                    CardShowPane(frames = null, me = null, notice = notice, onTap = {}, onLink = {
                        notice = NfcNotice.LinkReady(link)
                    })
                }
            }
        }
        assertSaidBySnackbar(
            app.getString(R.string.card_link),
            app.getString(R.string.card_link_copied),
        )
        assertEquals(link, cm.primaryClip!!.getItemAt(0).text.toString())
    }

    @Test
    fun the_copied_link_leaves_the_clipboard_after_the_timeout() {
        // TASK-595: the link carries the first-contact secret, so it is
        // short-lived on the clipboard like the recovery phrase.
        val link = "min://intro/abc"
        compose.setContent {
            MinTheme {
                Column {
                    CardShowPane(
                        frames = null, me = null, notice = NfcNotice.LinkReady(link),
                        onTap = {}, onLink = {},
                    )
                }
            }
        }
        compose.waitForIdle()
        val clip = cm.primaryClip!!
        assertEquals(link, clip.getItemAt(0).text.toString())
        assertTrue(clip.description.extras.getBoolean(SensitiveClipboard.EXTRA_IS_SENSITIVE))

        shadowOf(Looper.getMainLooper()).idleFor(SensitiveClipboard.CLEAR_AFTER.minusSeconds(1))
        assertTrue("cleared too early", cm.hasPrimaryClip())
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(2))
        assertFalse("the link is still on the clipboard", cm.hasPrimaryClip())
    }

    // --- TASK-416: a repeated tap is confirmed too -------------------------

    private class CountingHaptics : MinHapticPlayer {
        val performed = mutableListOf<MinHaptic>()
        override fun play(event: MinHaptic) {
            performed += event
        }
    }

    private lateinit var feedback: CopyFeedback

    private fun setCopyButton(haptics: MinHapticPlayer) {
        compose.setContent {
            CompositionLocalProvider(LocalMinHaptics provides haptics) {
                MinTheme {
                    feedback = rememberCopyFeedback()
                    TextButton(onClick = feedback::copied) {
                        CopyLabel(feedback, label = IDLE)
                    }
                }
            }
        }
        compose.mainClock.autoAdvance = false
    }

    @Test
    @Config(sdk = [30])
    fun every_tap_vibrates_and_is_said() {
        drainNotices()
        val haptics = CountingHaptics()
        setCopyButton(haptics)
        compose.onNodeWithText(IDLE).performClick()
        compose.mainClock.advanceTimeBy(100)
        compose.onNodeWithText(IDLE).performClick()
        compose.mainClock.advanceTimeBy(100)
        assertEquals("the label stays", 1, compose.onAllNodesWithText(IDLE).fetchSemanticsNodes().size)
        assertEquals(listOf(MinHaptic.Copy, MinHaptic.Copy), haptics.performed)
        assertEquals(app.getString(R.string.copied), MinNotices.takeForTest())
        assertEquals(app.getString(R.string.copied), MinNotices.takeForTest())
    }

    @Test
    fun every_tap_pulses_the_label_and_the_pulse_settles() {
        setCopyButton(CountingHaptics())
        compose.onNodeWithText(IDLE).performClick()
        compose.mainClock.advanceTimeBy(PULSE_PROBE_MS)
        assertTrue("first tap: scale ${feedback.pulse}", feedback.pulse > 1f)
        compose.mainClock.advanceTimeBy(PULSE_SETTLED_MS)
        assertEquals("settled after the first tap", 1f, feedback.pulse)
        compose.onNodeWithText(IDLE).performClick()
        compose.mainClock.advanceTimeBy(PULSE_PROBE_MS)
        assertTrue("second tap: scale ${feedback.pulse}", feedback.pulse > 1f)
    }

    @Test
    fun with_animations_removed_a_tap_vibrates_and_does_not_pulse() {
        Settings.Global.putFloat(app.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 0f)
        val haptics = CountingHaptics()
        setCopyButton(haptics)
        compose.onNodeWithText(IDLE).performClick()
        compose.mainClock.advanceTimeBy(PULSE_PROBE_MS)
        assertEquals(1f, feedback.pulse)
        assertEquals("execution proof: the tap was taken", listOf(MinHaptic.Copy), haptics.performed)
    }

    private companion object {
        const val IDLE = "Copy"

        /** Inside the rise of the pulse. */
        const val PULSE_PROBE_MS = 48L

        /** Past rise and fall. */
        const val PULSE_SETTLED_MS = 600L
    }
}
