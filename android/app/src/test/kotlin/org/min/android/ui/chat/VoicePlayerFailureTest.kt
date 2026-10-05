// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.assertIsDisplayed
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import android.media.MediaPlayer
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowMediaPlayer

/**
 * TASK-190: the voice chip prepared its player in composition and swallowed
 * a failure, so ▶ turned into ⏸ with no sound. A clip that cannot be played
 * says so, and the button does not claim to be playing.
 *
 * Robolectric's MediaPlayer knows no media for these bytes, which is the
 * failure case of `setDataSource`. The second arm takes the other road:
 * the source is accepted, and the failure arrives later through the
 * player's error listener while `prepareAsync` runs — the case of a clip
 * whose container is recognised but whose stream does not decode.
 */
@RunWith(RobolectricTestRunner::class)
class VoicePlayerFailureTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    @Test
    fun an_unplayable_clip_says_so_and_does_not_show_pause() {
        compose.setContent {
            MinTheme { VoicePlayerChip(filename = "voice.ogg", bytes = ByteArray(64), size = "64 B") }
        }
        compose.onNodeWithContentDescription(str(R.string.voice_play)).performClick()
        compose.waitForIdle()
        compose.onAllNodesWithContentDescription(str(R.string.voice_pause)).assertCountEquals(0)
        compose.onNodeWithText(str(R.string.voice_failed), substring = true).assertIsDisplayed()
    }

    @Test
    fun a_clip_that_fails_while_preparing_says_so_and_does_not_show_pause() {
        // Every source is "known" and never finishes preparing by itself
        // (negative delay), so the error below is the only way out.
        ShadowMediaPlayer.setMediaInfoProvider { ShadowMediaPlayer.MediaInfo(1_000, -1) }
        var shadow: ShadowMediaPlayer? = null
        ShadowMediaPlayer.setCreateListener { _, created -> shadow = created }
        compose.setContent {
            MinTheme { VoicePlayerChip(filename = "voice.ogg", bytes = ByteArray(64), size = "64 B") }
        }
        compose.waitForIdle()
        // Control: the source was accepted, so the chip is not failed yet.
        compose.onAllNodesWithText(str(R.string.voice_failed), substring = true).assertCountEquals(0)
        compose.onNodeWithContentDescription(str(R.string.voice_play)).performClick()
        compose.waitForIdle()
        val player = checkNotNull(shadow) { "no MediaPlayer was created — instrument broken" }
        // Proof that the tap took the prepareAsync road, not setDataSource's.
        assertEquals(ShadowMediaPlayer.State.PREPARING, player.state)

        compose.runOnUiThread {
            player.invokeErrorListener(MediaPlayer.MEDIA_ERROR_UNKNOWN, MediaPlayer.MEDIA_ERROR_MALFORMED)
        }
        compose.waitForIdle()
        compose.onAllNodesWithContentDescription(str(R.string.voice_pause)).assertCountEquals(0)
        compose.onNodeWithText(str(R.string.voice_failed), substring = true).assertIsDisplayed()
    }
}
