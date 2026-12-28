// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.media.FakeVoiceEngine
import org.min.android.media.VoiceChat
import org.min.android.media.VoiceInfo
import org.min.android.media.VoiceInfos
import org.min.android.media.VoicePlayback
import org.min.android.media.voiceKey
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-415: the voice bubble of the decisions of 2026-10-20 — no file
 * name, "1:34, 324.8 KB" under the wave, and a clip that keeps playing when
 * its bubble leaves the screen or the activity is recreated.
 */
@RunWith(RobolectricTestRunner::class)
class VoiceBubbleTest {

    @get:Rule
    val compose = createAndroidComposeRule<ComponentActivity>()

    private val engine = FakeVoiceEngine()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val playback = VoicePlayback(engineFactory = { engine }, scope = scope, tickMs = 50)
    private val bytes = ByteArray(64) { it.toByte() }
    private val chat = VoiceChat(hash = "ab".repeat(16), name = "Alexandra")

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    @After
    fun tearDown() {
        scope.cancel()
    }

    private fun known(durationMs: Long) {
        VoiceInfos.remember(VoiceInfo(voiceKey(bytes), durationMs, FloatArray(8) { it / 8f }))
    }

    /**
     * TASK-467: the chip hashes its clip on [Dispatchers.Default], which the
     * rule's idling does not track, so until the hash lands the button is the
     * Loading one (no Play node) and the duration reads 0:00. On a loaded JVM,
     * as in the full gate, `waitForIdle` returned before it; wait for the
     * settled buttons instead.
     */
    private fun awaitButtons(cd: Int = R.string.voice_play, count: Int = 1) {
        compose.waitUntil(timeoutMillis = 5_000) {
            compose.onAllNodesWithContentDescription(str(cd)).fetchSemanticsNodes().size == count
        }
    }

    private fun content(shown: () -> Boolean = { true }): @androidx.compose.runtime.Composable () -> Unit = {
        MinTheme {
            CompositionLocalProvider(LocalVoicePlayback provides playback) {
                if (shown()) {
                    VoicePlayerChip(bytes = bytes, sizeText = "324.8 KB", mine = false, chat = chat)
                }
            }
        }
    }

    @Test
    fun the_bubble_shows_duration_and_size_but_no_file_name() {
        known(94_000)
        compose.setContent(content())
        awaitButtons()
        compose.onNodeWithText("1:34, 324.8 KB").assertIsDisplayed()
        compose.onAllNodesWithText("voice_", substring = true).assertCountEquals(0)
    }

    /**
     * TASK-426: the "not heard" dot of the board `VoiceBubble` — after the
     * meta text, at rest only: a voice that plays has no dot.
     */
    @Test
    fun the_unheard_dot_shows_at_rest_only() {
        known(10_000)
        val heard = ByteArray(32) { 3 }
        VoiceInfos.remember(VoiceInfo(voiceKey(heard), 3_000, null))
        compose.setContent {
            MinTheme {
                CompositionLocalProvider(LocalVoicePlayback provides playback) {
                    androidx.compose.foundation.layout.Column {
                        VoicePlayerChip(bytes = bytes, sizeText = "1 KB", mine = true, chat = chat, unheard = true)
                        VoicePlayerChip(bytes = heard, sizeText = "2 KB", mine = true, chat = chat)
                    }
                }
            }
        }
        awaitButtons(count = 2)
        compose.onAllNodesWithContentDescription(str(R.string.voice_unheard)).assertCountEquals(1)
        compose.onNodeWithContentDescription(str(R.string.voice_unheard)).assertIsDisplayed()
        compose.onAllNodesWithContentDescription(str(R.string.voice_play))[0].performClick()
        compose.waitForIdle()
        compose.onAllNodesWithContentDescription(str(R.string.voice_unheard)).assertCountEquals(0)
    }

    /** TASK-426: the bubble reports the start of its clip once, not its pause and resume. */
    @Test
    fun the_bubble_reports_the_start_of_its_clip() {
        known(10_000)
        var starts = 0
        compose.setContent {
            MinTheme {
                CompositionLocalProvider(LocalVoicePlayback provides playback) {
                    VoicePlayerChip(bytes = bytes, sizeText = "1 KB", mine = false, chat = chat, onStart = { starts++ })
                }
            }
        }
        awaitButtons()
        compose.onNodeWithContentDescription(str(R.string.voice_play)).performClick()
        compose.waitForIdle()
        compose.onNodeWithContentDescription(str(R.string.voice_pause)).performClick()
        compose.waitForIdle()
        compose.onNodeWithContentDescription(str(R.string.voice_play)).performClick()
        compose.waitForIdle()
        assertEquals(1, starts)
    }

    @Test
    fun playback_survives_the_bubble_leaving_composition() {
        known(10_000)
        var shown by mutableStateOf(true)
        compose.setContent(content { shown })
        awaitButtons()
        compose.onNodeWithContentDescription(str(R.string.voice_play)).performClick()
        compose.waitForIdle()
        engine.position = 5_000
        shown = false
        compose.waitForIdle()
        compose.mainClock.advanceTimeBy(200)
        shown = true
        awaitButtons(R.string.voice_pause)
        assertEquals("the bubble leaving did not stop the clip", 0, engine.stops)
        compose.onNodeWithText("0:05 / 0:10").assertIsDisplayed()
        compose.onNodeWithContentDescription(str(R.string.voice_pause)).assertIsDisplayed()
    }

    @Test
    fun playback_survives_the_activity_being_recreated() {
        known(10_000)
        compose.setContent(content())
        awaitButtons()
        compose.onNodeWithContentDescription(str(R.string.voice_play)).performClick()
        compose.waitForIdle()
        engine.position = 7_000
        compose.activityRule.scenario.recreate()
        compose.activityRule.scenario.onActivity { it.setContent(content = content()) }
        awaitButtons(R.string.voice_pause)
        compose.mainClock.advanceTimeBy(200)
        compose.waitForIdle()
        assertEquals("recreating the activity did not restart the clip", 1, engine.starts)
        assertEquals(0, engine.stops)
        compose.onNodeWithText("0:07 / 0:10").assertIsDisplayed()
    }

    /** TASK-902: forwarded copies share their bytes; only the one tapped plays. */
    @Test
    fun a_forwarded_copy_of_the_playing_voice_stays_at_rest() {
        known(10_000)
        compose.setContent {
            MinTheme {
                CompositionLocalProvider(LocalVoicePlayback provides playback) {
                    androidx.compose.foundation.layout.Column {
                        VoicePlayerChip(bytes = bytes, sizeText = "1 KB", mine = false, chat = chat, messageId = "m1")
                        VoicePlayerChip(bytes = bytes, sizeText = "2 KB", mine = false, chat = chat, messageId = "m2")
                    }
                }
            }
        }
        awaitButtons(count = 2)
        compose.onAllNodesWithContentDescription(str(R.string.voice_play))[0].performClick()
        compose.waitForIdle()
        compose.onAllNodesWithContentDescription(str(R.string.voice_pause)).assertCountEquals(1)
        compose.onNodeWithText("0:10, 2 KB").assertIsDisplayed()
    }

    @Test
    fun a_second_bubble_takes_over_and_the_first_shows_play_again() {
        known(10_000)
        val other = ByteArray(32) { 7 }
        VoiceInfos.remember(VoiceInfo(voiceKey(other), 3_000, null))
        compose.setContent {
            MinTheme {
                CompositionLocalProvider(LocalVoicePlayback provides playback) {
                    androidx.compose.foundation.layout.Column {
                        VoicePlayerChip(bytes = bytes, sizeText = "1 KB", mine = false, chat = chat)
                        VoicePlayerChip(bytes = other, sizeText = "2 KB", mine = true, chat = chat)
                    }
                }
            }
        }
        awaitButtons(count = 2)
        compose.onAllNodesWithContentDescription(str(R.string.voice_play))[0].performClick()
        compose.waitForIdle()
        // The first plays; the only play button left is the second bubble's.
        compose.onAllNodesWithContentDescription(str(R.string.voice_play)).assertCountEquals(1)
        compose.onAllNodesWithContentDescription(str(R.string.voice_play))[0].performClick()
        compose.waitForIdle()
        compose.onAllNodesWithContentDescription(str(R.string.voice_pause)).assertCountEquals(1)
        compose.onAllNodesWithContentDescription(str(R.string.voice_play)).assertCountEquals(1)
        assertEquals("one clip at a time", other.toList(), engine.loaded?.toList())
        compose.onNodeWithText("0:10, 1 KB").assertIsDisplayed()
    }
}
