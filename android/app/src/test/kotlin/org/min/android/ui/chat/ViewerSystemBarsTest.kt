// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.view.Window
import android.view.WindowManager
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.media.ExoVideoHandle
import org.min.android.media.MediaOrigin
import org.min.android.media.OpenVideo
import org.min.android.media.PlayableVideo
import org.min.android.media.ViewerImage
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowDialog

/**
 * TASK-415, decision of 2026-10-21: the picture viewer and the video
 * player hide the system bars, as other players do, and a swipe from an
 * edge brings them back for a moment.
 *
 * The viewer is a window of its own, so the instrument is that dialog
 * window: its edge-to-edge layout flags and what its insets controller was
 * asked for. The control is a plain dialog of the same kind with no
 * immersive request: its bars read as shown, so the instrument does see
 * the difference. The pixels — bars really gone — are the emulator's.
 */
@RunWith(RobolectricTestRunner::class)
class ViewerSystemBarsTest {

    @get:Rule
    val compose = createComposeRule()

    private val image = ViewerImage(MediaOrigin("Alexandra", 0L, ""), ByteArray(1), picture = null, failed = true)

    /** The one dialog window on screen; the count is the reading's counter. */
    private fun dialogWindow(): Window {
        val shown = ShadowDialog.getShownDialogs().filter { it.isShowing }
        assertEquals("dialog windows on screen", 1, shown.size)
        return shown.single().window!!
    }

    private fun barsVisible(window: Window): Boolean {
        val root = ViewCompat.getRootWindowInsets(window.decorView)
        assertTrue("no root insets — instrument broken", root != null)
        return root!!.isVisible(WindowInsetsCompat.Type.statusBars()) ||
            root.isVisible(WindowInsetsCompat.Type.navigationBars())
    }

    @Test
    fun the_picture_viewer_hides_the_bars_and_a_swipe_brings_them_back() {
        compose.setContent { MinTheme { ImageViewerDialog(image, onClose = {}, onShare = {}, onSave = {}) } }
        compose.waitForIdle()
        val window = dialogWindow()
        assertFalse("the viewer's bars are still shown", barsVisible(window))
        assertEquals(
            WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE,
            WindowCompat.getInsetsController(window, window.decorView).systemBarsBehavior,
        )
    }

    @Test
    fun the_picture_viewer_window_is_edge_to_edge() {
        compose.setContent { MinTheme { ImageViewerDialog(image, onClose = {}, onShare = {}, onSave = {}) } }
        compose.waitForIdle()
        val attrs = dialogWindow().attributes
        assertTrue("not laid out over the whole screen", attrs.flags and WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN != 0)
        assertEquals(
            WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS,
            attrs.layoutInDisplayCutoutMode,
        )
    }

    @Test
    fun the_video_player_hides_the_bars_too() {
        val ctx = RuntimeEnvironment.getApplication()
        val video = PlayableVideo("ab".repeat(16), "video/mp4", 4_096) { _, len -> ByteArray(len) }
        val handle = ExoVideoHandle(ctx, video)
        try {
            val open = OpenVideo(video, MediaOrigin("Alexandra", 0L, ""), handle)
            compose.setContent {
                MinTheme { VideoPlayerDialog(open, onClose = {}, onUnplayable = {}, onShare = {}, onSave = {}) }
            }
            compose.waitForIdle()
            val window = dialogWindow()
            assertFalse("the player's bars are still shown", barsVisible(window))
            assertEquals(
                WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS,
                window.attributes.layoutInDisplayCutoutMode,
            )
        } finally {
            handle.release()
        }
    }

    @Test
    fun control_a_plain_dialog_keeps_its_bars() {
        compose.setContent {
            MinTheme {
                Dialog(onDismissRequest = {}, properties = DialogProperties(usePlatformDefaultWidth = false)) {
                    ImageViewerContent(image, onClose = {}, onShare = {}, onSave = {})
                }
            }
        }
        compose.waitForIdle()
        val window = dialogWindow()
        assertTrue("the instrument reads every dialog's bars as hidden", barsVisible(window))
        assertFalse(
            "the instrument reads every dialog as laid out into the cutout",
            window.attributes.layoutInDisplayCutoutMode == WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS,
        )
    }
}
