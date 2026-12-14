// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.content.Intent
import android.net.Uri
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.performClick
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.media.MediaOrigin
import org.min.android.media.MediaViewer
import org.min.android.service.fileViewIntent
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-729, decision of 2026-12-14 («верни»): after TASK-710 a
 * downloaded picture file opens in the in-app viewer, and the file tile's
 * «Открыть» was gone with the tile. The viewer of a picture file now offers
 * «Открыть в другом приложении» in its top panel, the tile's own way out
 * ([FileRefActions.open], `ACTION_VIEW` of the file); an inline picture has
 * no file to hand over and no such action.
 */
@RunWith(RobolectricTestRunner::class)
class OwnPictureOpenOutsideTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()
    private val id = "ab".repeat(32)
    private val origin = MediaOrigin("You", 0L, "")
    private val tag = "chat:${ChatElement.VIEWER_OPEN_OUTSIDE.name}"

    private val opened = mutableListOf<String>()
    private val other = mutableListOf<String>()

    private fun actions() = FileRefActions(
        info = { null },
        localPreview = { null },
        localFrame = { _, _ -> null },
        download = { _, _ -> },
        pause = {},
        open = { opened += it },
        play = { other += "play $it" },
        share = { other += "share $it" },
        save = { other += "save $it" },
        upload = {},
        cancelUpload = {},
        uploadByHand = { true },
    )

    /** The viewer as the chat hosts it, with [open] put in it. */
    private fun host(open: MediaViewer.() -> Unit) {
        val viewer = MediaViewer(
            scope = CoroutineScope(Dispatchers.Unconfined),
            decode = { null },
            pauseVoice = {},
            videoFactory = { _, _ -> error("no video here") },
        )
        viewer.open()
        compose.setContent {
            MinTheme { MediaViewerHost(viewer, actions(), onSharePicture = {}, onSavePicture = {}) }
        }
    }

    @Test
    fun a_file_picture_opens_in_another_app() {
        host { openImage(ByteArray(16), origin, fileIdHex = id) }
        compose.onAllNodesWithTag(tag, useUnmergedTree = true).assertCountEquals(1)
        compose.onNodeWithContentDescription(app.getString(R.string.viewer_open_outside)).performClick()
        assertEquals("the tile's own way out, with the file's id", listOf(id), opened)
        assertEquals("share, save and play are not taken for it", emptyList<String>(), other)

        // What that way out hands the other app: the file to view, readable.
        val uri = Uri.parse("content://org.min.android.files/f/$id")
        val intent = fileViewIntent(uri, "image/jpeg")
        assertEquals(Intent.ACTION_VIEW, intent.action)
        assertEquals(uri, intent.data)
        assertEquals("image/jpeg", intent.type)
        assertTrue("read grant", intent.flags and Intent.FLAG_GRANT_READ_URI_PERMISSION != 0)
    }

    /** An inline picture has no file to hand over; control: its panel is found by the same instrument. */
    @Test
    fun an_inline_picture_has_no_open_outside() {
        host { openImage(ByteArray(16), origin) }
        compose.onAllNodesWithContentDescription(app.getString(R.string.file_share)).assertCountEquals(1)
        compose.onAllNodesWithTag(tag, useUnmergedTree = true).assertCountEquals(0)
        compose.onAllNodesWithContentDescription(app.getString(R.string.viewer_open_outside)).assertCountEquals(0)
    }
}
