// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.provider.Settings
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.media.AnimatedImage
import org.min.android.media.loopingGif
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-671: a GIF in the feed plays by itself while its bubble is in the
 * composition, stops when the bubble leaves, and stays on its first frame
 * when the system asks for no animations.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class GifPlaybackTest {

    @get:Rule
    val compose = createComposeRule()

    private val drawable = AnimatedImage.decode(loopingGif(80, 60, listOf(0xD03030, 0x3050D0)))!!

    @Test
    fun a_gif_plays_by_itself_and_stops_when_its_bubble_leaves() {
        var shown by mutableStateOf(true)
        compose.setContent {
            MinTheme { if (shown) BubbleGif(drawable) }
        }
        compose.onNodeWithContentDescription("GIF animation").assertExists()
        assertTrue("plays on arrival", drawable.isRunning)
        shown = false
        compose.waitForIdle()
        assertFalse("stopped when the bubble left", drawable.isRunning)
    }

    @Test
    fun with_animations_removed_a_gif_stays_on_its_first_frame() {
        val app = RuntimeEnvironment.getApplication()
        Settings.Global.putFloat(app.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 0f)
        compose.setContent { MinTheme { BubbleGif(drawable) } }
        // Execution proof: the bubble was composed.
        compose.onNodeWithContentDescription("GIF animation").assertExists()
        assertFalse("played with animations removed", drawable.isRunning)
    }
}
