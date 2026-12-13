// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.chat.copyMessageText
import org.min.android.ui.theme.LocalMinHaptics
import org.min.android.ui.theme.MinHaptic
import org.min.android.ui.theme.MinHapticPlayer
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-724 (decision 2026-12-13): a copy is confirmed exactly once.
 * From Android 13 (API 33) the system shows its own clipboard preview, and a
 * Min snackbar on top of it is a second confirmation that the preview also
 * covers; before Android 13 the system is silent and Min says "Copied".
 *
 * Both copy paths are driven: the message action sheet ([copyMessageText])
 * and a copy button ([SecretCopyButton] through [rememberCopyFeedback]).
 * The clip and the haptic are the execution proof that the copy ran, so a
 * missing notice reads as "Min stayed silent", not as "nothing happened".
 * API 30 stands for "before 13": it is inside minSdk 29 and its Robolectric
 * image is the one already in the cache.
 */
@RunWith(RobolectricTestRunner::class)
class CopyConfirmedOnceTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()
    private val cm = app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

    private class CountingHaptics : MinHapticPlayer {
        val performed = mutableListOf<MinHaptic>()
        override fun play(event: MinHaptic) {
            performed += event
        }
    }

    private fun drainNotices() {
        while (MinNotices.takeForTest() != null) Unit
    }

    /** Copies once by each path; returns the notices said, in order. */
    private fun copyByBothPaths(): List<String> {
        drainNotices()
        val said = mutableListOf<String>()

        copyMessageText(app, "meet at the north gate")
        assertEquals("the message copy ran", "meet at the north gate", cm.primaryClip!!.getItemAt(0).text.toString())
        generateSequence { MinNotices.takeForTest() }.forEach { said += it }

        val haptics = CountingHaptics()
        compose.setContent {
            CompositionLocalProvider(LocalMinHaptics provides haptics) {
                MinTheme { SecretCopyButton(secret = "alpha beta") }
            }
        }
        compose.mainClock.autoAdvance = false
        compose.onNodeWithText(app.getString(R.string.id_copy)).performClick()
        compose.mainClock.advanceTimeBy(100)
        assertEquals("the button copy ran", "alpha beta", cm.primaryClip!!.getItemAt(0).text.toString())
        assertEquals("the copy is still felt", listOf(MinHaptic.Copy), haptics.performed)
        generateSequence { MinNotices.takeForTest() }.forEach { said += it }
        return said
    }

    @Test
    @Config(sdk = [33])
    fun copy_confirmed_once_per_android_version() {
        val said = copyByBothPaths()
        assertEquals("Android 13+: the system preview confirms the copy, Min says nothing", emptyList<String>(), said)
        assertNull(MinNotices.takeForTest())
    }

    @Test
    @Config(sdk = [30])
    fun copy_is_said_by_min_before_android_13() {
        val said = copyByBothPaths()
        assertEquals(
            "before Android 13 the system is silent: Min says it, once per copy",
            listOf(app.getString(R.string.chat_copied), app.getString(R.string.copied)),
            said,
        )
    }
}
