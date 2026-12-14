// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import java.io.ByteArrayOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.media.isVideoFile
import org.min.android.service.FileLive
import org.min.android.service.FilePhase
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode
import uniffi.min_ffi.FileMeta
import uniffi.min_ffi.FilePreview
import uniffi.min_ffi.FilePull
import uniffi.min_ffi.FilePullState

/**
 * TASK-634: a video sent without a preview in its reference (the CLI's
 * `/file`, `FLAG_PREVIEW` unset) showed as a plain file, frame and length
 * never arriving. The bubble is a video's before the download, and the
 * frame and length come from the downloaded file.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE) // a real WebP decode for the frame
class VideoWithoutPreviewTest {

    @get:Rule
    val compose = createComposeRule()

    private fun str(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private val id = "ab".repeat(32)

    private fun meta(state: FilePullState) = FileMeta(
        name = "pc-test-40s.mp4",
        mime = "video/mp4",
        size = 26_000_000uL,
        pull = FilePull(state, 0uL),
        dropped = false,
        peerHasIt = false,
        preview = null,
        upload = null,
    )

    private fun webpFrame(): ByteArray {
        val out = ByteArrayOutputStream()
        Bitmap.createBitmap(32, 18, Bitmap.Config.ARGB_8888).compress(Bitmap.CompressFormat.WEBP_LOSSY, 50, out)
        return out.toByteArray()
    }

    @Test
    fun a_video_without_a_preview_gets_one_after_the_download() {
        var live by mutableStateOf(FileLive(FilePhase.ASK))
        val built = mutableListOf<String>()
        val played = mutableListOf<String>()
        val frame = webpFrame()
        val actions = FileRefActions(
            info = { meta(FilePullState.ASK_TO_DOWNLOAD) },
            localPreview = { built += it; FilePreview(40_000u, frame) },
            localFrame = { _, _ -> null },
            download = { _, _ -> },
            pause = {},
            open = {},
            play = { played += it },
            share = {},
            save = {},
            upload = {},
            cancelUpload = {},
            uploadByHand = { true },
        )
        compose.setContent {
            MinTheme {
                FileRefChip(
                    fileIdHex = id,
                    fallbackName = null,
                    mine = false,
                    live = live,
                    peerReceived = null,
                    peerHasIt = false,
                    liveUpload = null,
                    epoch = 0,
                    actions = actions,
                )
            }
        }
        // Before the download: a video's tile without a frame, nothing read from a file it does not have.
        compose.onNodeWithTag(VIDEO_TILE_TAG).assertIsDisplayed()
        compose.onNodeWithTag(VIDEO_FRAME_TAG, useUnmergedTree = true).assertDoesNotExist()
        assertTrue("built before the download: $built", built.isEmpty())

        live = FileLive(FilePhase.DONE)
        compose.waitForIdle()

        // After: the frame and the length the downloaded file gave, and the tile plays it.
        assertEquals(listOf(id), built)
        compose.onNodeWithTag(VIDEO_FRAME_TAG, useUnmergedTree = true).assertIsDisplayed()
        compose.onNodeWithText("0:40").assertIsDisplayed()
        compose.onNodeWithContentDescription(str(R.string.video_play)).assertHasClickAction().performClick()
        assertEquals(listOf(id), played)
    }

    @Test
    fun a_video_is_known_by_its_type_or_by_its_name() {
        assertTrue(isVideoFile("clip.bin", "video/mp4"))
        assertTrue(isVideoFile("pc-test-40s.MP4", "application/octet-stream"))
        assertTrue(isVideoFile("trip.mkv", ""))
        assertFalse(isVideoFile("notes.pdf", "application/pdf"))
        assertFalse(isVideoFile("mp4", "application/octet-stream"))
    }
}
