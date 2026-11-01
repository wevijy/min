// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import android.graphics.Bitmap
import org.min.android.R
import org.min.android.media.BitmapPicture
import org.min.android.media.MediaOrigin
import org.min.android.media.ViewerImage
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-445, decision of 2026-10-20: the picture viewer has "Share"
 * and "Save", with the video player's icons and labels, in its top panel.
 */
@RunWith(RobolectricTestRunner::class)
class ImageViewerShareSaveTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()
    private val image = ViewerImage(MediaOrigin("Alexandra", 0L, ""), ByteArray(16), picture = null, failed = true)

    private var shared = 0
    private var saved = 0

    private fun show() = compose.setContent {
        MinTheme { ImageViewerContent(image, onClose = {}, onShare = { shared++ }, onSave = { saved++ }) }
    }

    @Test
    fun share_is_in_the_panel_and_shares() {
        show()
        compose.onNodeWithContentDescription(app.getString(R.string.file_share)).performClick()
        assertEquals(1, shared)
        assertEquals(0, saved)
    }

    @Test
    fun save_is_in_the_panel_and_saves() {
        show()
        compose.onNodeWithContentDescription(app.getString(R.string.file_save)).performClick()
        assertEquals(1, saved)
        assertEquals(0, shared)
    }

    /**
     * Decided 2026-11-01: people know pinch and double tap; the viewer shows no
     * zoom hint over an open picture. Control: the picture's caption, drawn
     * in the same overlay, is found by the same instrument.
     */
    @Test
    fun an_open_picture_shows_no_zoom_hint() {
        val bitmap = Bitmap.createBitmap(4, 4, Bitmap.Config.ARGB_8888)
        val open = ViewerImage(
            MediaOrigin("Alexandra", 0L, "sea at dawn"),
            ByteArray(16),
            picture = BitmapPicture(bitmap, 4, 4),
            failed = false,
        )
        compose.setContent { MinTheme { ImageViewerContent(open, onClose = {}, onShare = {}, onSave = {}) } }
        compose.onAllNodesWithText("sea at dawn").assertCountEquals(1)
        compose.onAllNodesWithText("Pinch or double-tap to zoom").assertCountEquals(0)
    }

    @Test
    fun control_close_is_found_by_the_same_instrument() {
        show()
        compose.onAllNodesWithContentDescription(app.getString(R.string.viewer_close)).assertCountEquals(1)
    }
}
