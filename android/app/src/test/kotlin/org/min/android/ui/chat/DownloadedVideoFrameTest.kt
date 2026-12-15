// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.toPixelMap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import java.io.ByteArrayOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.media.LocalFrame
import org.min.android.service.FileLive
import org.min.android.service.FilePhase
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode
import uniffi.min_ffi.FileMeta
import uniffi.min_ffi.FilePreview
import uniffi.min_ffi.FilePull
import uniffi.min_ffi.FilePullState

/**
 * TASK-759: a downloaded video's bubble stretched the preview that came on
 * the wire — a WebP of at most 96 px on its long edge — over a tile some
 * 500 px wide, so the user saw pixels where the photo next to it was sharp.
 * Once the video is here the tile draws a frame taken from the file, as
 * large as the tile; before the download it keeps the wire preview.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE) // a real WebP decode and a real capture
class DownloadedVideoFrameTest {

    @get:Rule
    val compose = createComposeRule()

    private val id = "ef".repeat(32)

    private companion object {
        const val FRAME_WAIT_MS = 5_000L

        /** The wire preview's colour and the local frame's, told apart in the capture. */
        val WIRE = Color.Blue
        val LOCAL = Color.Red
    }

    private fun meta(state: FilePullState) = FileMeta(
        name = "trip.mp4",
        mime = "video/mp4",
        size = 26_000_000uL,
        pull = FilePull(state, 0uL),
        dropped = false,
        peerHasIt = false,
        // What the sender's ladder puts on the wire (`VideoPreview.kt` `PREVIEW_LADDER`): 96 px at most.
        preview = FilePreview(40_000u, webp(WIRE, 96, 54)),
        upload = null,
    )

    private fun webp(color: Color, w: Int, h: Int): ByteArray {
        val out = ByteArrayOutputStream()
        Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
            .apply { eraseColor(color.toArgb()) }
            .compress(Bitmap.CompressFormat.WEBP_LOSSY, 90, out)
        return out.toByteArray()
    }

    /** The bubble of the video in [phase]; [asked] collects the edges a local frame was asked at. */
    private fun show(phase: FilePhase, state: FilePullState, asked: MutableList<Int>) {
        val actions = FileRefActions(
            info = { meta(state) },
            localFrame = { _, edgePx ->
                asked += edgePx
                val image = Bitmap.createBitmap(edgePx, edgePx * 9 / 16, Bitmap.Config.ARGB_8888)
                    .apply { eraseColor(LOCAL.toArgb()) }
                LocalFrame(image, 40_000L)
            },
            download = { _, _ -> },
            pause = {},
            open = {},
            play = {},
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
                    live = FileLive(phase),
                    peerReceived = null,
                    peerHasIt = false,
                    liveUpload = null,
                    epoch = 0,
                    actions = actions,
                )
            }
        }
    }

    /** The colour at the centre of the drawn frame. */
    private fun frameCentre(): Color {
        val map = compose.onNodeWithTag(VIDEO_FRAME_TAG, useUnmergedTree = true).captureToImage().toPixelMap()
        return map[map.width / 2, map.height / 2]
    }

    private fun Color.closeTo(other: Color) =
        listOf(red - other.red, green - other.green, blue - other.blue).all { kotlin.math.abs(it) < 0.1f }

    @Test
    fun a_downloaded_video_draws_a_frame_from_its_file_at_the_bubble_size() {
        val asked = mutableListOf<Int>()
        show(FilePhase.DONE, FilePullState.DONE, asked)
        // The frame is built off the composition thread, which waitForIdle does not wait for.
        val drawn = runCatching { compose.waitUntil(FRAME_WAIT_MS) { frameCentre().closeTo(LOCAL) } }.isSuccess
        compose.waitForIdle()

        val tileWidthPx = compose.onNodeWithTag(VIDEO_TILE_TAG, useUnmergedTree = true)
            .fetchSemanticsNode().size.width
        assertEquals("one frame asked of the file: $asked", 1, asked.size)
        assertTrue("the frame asked at ${asked.first()} px, the tile is $tileWidthPx px", asked.first() >= tileWidthPx)
        assertTrue("the tile still draws the wire preview, not the file's frame: ${frameCentre()}", drawn)
    }

    @Test
    fun a_video_not_downloaded_keeps_the_wire_preview() {
        val asked = mutableListOf<Int>()
        show(FilePhase.ASK, FilePullState.ASK_TO_DOWNLOAD, asked)
        compose.waitForIdle()

        compose.onNodeWithTag(VIDEO_FRAME_TAG, useUnmergedTree = true).assertIsDisplayed()
        assertTrue("the wire preview is not drawn: ${frameCentre()}", frameCentre().closeTo(WIRE))
        assertTrue("a frame asked of a file that is not here: $asked", asked.isEmpty())
    }
}
