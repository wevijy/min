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
import androidx.compose.ui.hapticfeedback.HapticFeedback
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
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
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.shadows.ShadowToast
import java.time.Duration

/**
 * TASK-391: a copy of the phrase or of the intro link is confirmed on the
 * button that copied, for [COPIED_SHOWN_FOR], and announced politely. No
 * toast: from Android 13 the system overlay already says "copied", and a
 * popup of ours would be the duplicate.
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

    private val politeLive = SemanticsMatcher.keyIsDefined(SemanticsProperties.LiveRegion)

    private fun assertConfirmsThenReverts(idle: String, done: String) {
        compose.mainClock.autoAdvance = false
        compose.onNodeWithText(idle).performClick()
        compose.mainClock.advanceTimeBy(100)
        compose.onAllNodesWithText(done).assertCountEquals(1)
        compose.onAllNodesWithText(idle).assertCountEquals(0)
        compose.onAllNodes(politeLive and androidx.compose.ui.test.hasText(done))
            .assertCountEquals(1)
        assertNull("a toast duplicates the system overlay", ShadowToast.getLatestToast())

        compose.mainClock.advanceTimeBy(COPIED_SHOWN_FOR.inWholeMilliseconds + 100)
        compose.onAllNodesWithText(idle).assertCountEquals(1)
        compose.onAllNodesWithText(done).assertCountEquals(0)
    }

    @Test
    fun phrase_copy_is_confirmed_on_the_button_and_reverts() {
        compose.setContent { MinTheme { SecretCopyButton(secret = "alpha beta") } }
        assertConfirmsThenReverts(app.getString(R.string.id_copy), app.getString(R.string.copied))
        val clip = cm.primaryClip!!
        assertEquals("alpha beta", clip.getItemAt(0).text.toString())
        assertTrue(clip.description.extras.getBoolean(SensitiveClipboard.EXTRA_IS_SENSITIVE))
    }

    @Test
    fun link_copy_is_confirmed_on_the_button_and_reverts() {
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
        assertConfirmsThenReverts(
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

    private class CountingHaptics : HapticFeedback {
        val performed = mutableListOf<HapticFeedbackType>()
        override fun performHapticFeedback(hapticFeedbackType: HapticFeedbackType) {
            performed += hapticFeedbackType
        }
    }

    private lateinit var feedback: CopyFeedback

    private fun setCopyButton(haptics: HapticFeedback) {
        compose.setContent {
            CompositionLocalProvider(LocalHapticFeedback provides haptics) {
                MinTheme {
                    feedback = rememberCopyFeedback()
                    TextButton(onClick = feedback::copied) {
                        CopyLabel(feedback, idle = IDLE, done = DONE)
                    }
                }
            }
        }
        compose.mainClock.autoAdvance = false
    }

    @Test
    fun every_tap_vibrates_although_the_label_already_reads_copied() {
        val haptics = CountingHaptics()
        setCopyButton(haptics)
        compose.onNodeWithText(IDLE).performClick()
        compose.mainClock.advanceTimeBy(100)
        compose.onNodeWithText(DONE).performClick()
        compose.mainClock.advanceTimeBy(100)
        assertEquals(
            "the label reads copied all along",
            1,
            compose.onAllNodesWithText(DONE).fetchSemanticsNodes().size,
        )
        assertEquals(listOf(HapticFeedbackType.Confirm, HapticFeedbackType.Confirm), haptics.performed)
    }

    @Test
    fun every_tap_pulses_the_label_and_the_pulse_settles() {
        setCopyButton(CountingHaptics())
        compose.onNodeWithText(IDLE).performClick()
        compose.mainClock.advanceTimeBy(PULSE_PROBE_MS)
        assertTrue("first tap: scale ${feedback.pulse}", feedback.pulse > 1f)
        compose.mainClock.advanceTimeBy(PULSE_SETTLED_MS)
        assertEquals("settled after the first tap", 1f, feedback.pulse)
        compose.onNodeWithText(DONE).performClick()
        compose.mainClock.advanceTimeBy(PULSE_PROBE_MS)
        assertTrue("second tap, label already copied: scale ${feedback.pulse}", feedback.pulse > 1f)
    }

    @Test
    fun with_animations_removed_a_tap_vibrates_and_does_not_pulse() {
        Settings.Global.putFloat(app.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 0f)
        val haptics = CountingHaptics()
        setCopyButton(haptics)
        compose.onNodeWithText(IDLE).performClick()
        compose.mainClock.advanceTimeBy(PULSE_PROBE_MS)
        assertEquals(1f, feedback.pulse)
        assertEquals("execution proof: the tap was taken", listOf(HapticFeedbackType.Confirm), haptics.performed)
    }

    private companion object {
        const val IDLE = "Copy"
        const val DONE = "Copied"

        /** Inside the rise of the pulse. */
        const val PULSE_PROBE_MS = 48L

        /** Past rise and fall, inside the "copied" countdown. */
        const val PULSE_SETTLED_MS = 600L
    }
}
