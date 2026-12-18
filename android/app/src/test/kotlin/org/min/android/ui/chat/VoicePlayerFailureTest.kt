// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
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
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.media.FakeVoiceEngine
import org.min.android.media.VoicePlayback
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-190: the voice chip used to swallow a failure, so ▶ turned into ⏸
 * with no sound. A clip that cannot be played says so, and the button does
 * not claim to be playing.
 *
 * TASK-415 moved the player out of the bubble; the failure now arrives from
 * the app-scoped engine (a decoder error while the clip is prepared), and the
 * second arm is a voice whose bytes never arrived.
 */
@RunWith(RobolectricTestRunner::class)
class VoicePlayerFailureTest {

    @get:Rule
    val compose = createComposeRule()

    private val engine = FakeVoiceEngine()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private val playback = VoicePlayback(engineFactory = { engine }, scope = scope, tickMs = 50)

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    @After
    fun tearDown() {
        scope.cancel()
    }

    @Test
    fun a_clip_that_fails_while_preparing_says_so_and_does_not_show_pause() {
        compose.setContent {
            MinTheme {
                CompositionLocalProvider(LocalVoicePlayback provides playback) {
                    VoicePlayerChip(bytes = ByteArray(64), sizeText = "64 B", mine = false, chat = null)
                }
            }
        }
        // TASK-467: the chip hashes its clip on Dispatchers.Default, which the rule's
        // idling does not track; until the hash lands the button is the Loading one, with
        // no Play node. Under the full suite's load `waitForIdle` returned before it.
        compose.waitUntil(timeoutMillis = 5_000) {
            compose.onAllNodesWithContentDescription(str(R.string.voice_play)).fetchSemanticsNodes().size == 1
        }
        // Control: nothing failed before the tap.
        compose.onAllNodesWithText(str(R.string.voice_failed), substring = true).assertCountEquals(0)
        compose.onNodeWithContentDescription(str(R.string.voice_play)).performClick()
        compose.waitForIdle()
        // Proof that the tap reached the engine, not a no-op.
        check(engine.starts == 1) { "the tap did not start the engine" }
        compose.runOnUiThread { engine.listener!!.onError(IllegalStateException("decoder")) }
        compose.waitForIdle()
        compose.onAllNodesWithContentDescription(str(R.string.voice_pause)).assertCountEquals(0)
        compose.onNodeWithText(str(R.string.voice_failed), substring = true).assertIsDisplayed()
    }

    @Test
    fun a_voice_whose_bytes_are_gone_says_so() {
        compose.setContent {
            MinTheme {
                CompositionLocalProvider(LocalVoicePlayback provides playback) {
                    VoicePlayerChip(bytes = null, sizeText = "64 B", mine = false, chat = null, unavailable = true)
                }
            }
        }
        compose.waitForIdle()
        compose.onAllNodesWithContentDescription(str(R.string.voice_pause)).assertCountEquals(0)
        compose.onNodeWithText(str(R.string.voice_failed), substring = true).assertIsDisplayed()
    }
}
