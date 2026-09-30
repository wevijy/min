// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.assertIsDisplayed
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-190: the voice chip prepared its player in composition and swallowed
 * a failure, so ▶ turned into ⏸ with no sound. A clip that cannot be played
 * says so, and the button does not claim to be playing.
 *
 * Robolectric's MediaPlayer knows no media for these bytes, which is the
 * failure case.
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
}
