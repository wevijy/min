// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.media.LocalFrame
import org.min.android.media.LocalPreviewParses
import org.min.android.media.LocalVideoPreviews
import org.min.android.media.PlayableVideo
import org.min.android.media.isVideoFile
import org.min.android.media.localFrameOf
import org.min.android.service.FileLive
import org.min.android.service.FilePhase
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode
import uniffi.min_ffi.FileMeta
import uniffi.min_ffi.FilePull
import uniffi.min_ffi.FilePullState

/**
 * TASK-634: a video sent without a preview in its reference (the CLI's
 * `/file`, `FLAG_PREVIEW` unset) showed as a plain file, frame and length
 * never arriving. The bubble is a video's before the download, and the
 * frame and length come from the downloaded file.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE) // a real bitmap for the frame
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

    @Test
    fun a_video_without_a_preview_gets_one_after_the_download() {
        var live by mutableStateOf(FileLive(FilePhase.ASK))
        val built = mutableListOf<String>()
        val played = mutableListOf<String>()
        val frame = Bitmap.createBitmap(32, 18, Bitmap.Config.ARGB_8888)
        val actions = FileRefActions(
            info = { meta(FilePullState.ASK_TO_DOWNLOAD) },
            localFrame = { fileId, _ -> built += fileId; LocalFrame(frame, 40_000L) },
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

    @Before
    fun clean() = LocalVideoPreviews.clear()

    /**
     * TASK-763: the bubble of a video that came without a preview drew its
     * length from one parse of the file (TASK-634) and its frame from
     * another (TASK-759), back to back. One show, one parse.
     */
    @Test
    fun a_video_without_preview_is_parsed_once() {
        val parses = AtomicInteger()
        // ISO BMFF: a box size, then `ftyp` — the fence lets it through to the retriever.
        val head = byteArrayOf(0, 0, 0, 0x20) + "ftypisom".toByteArray()
        val video = PlayableVideo(id, "video/mp4", VIDEO_BYTES) { offset, len ->
            ByteArray(len) { i -> head.getOrElse((offset + i).toInt()) { 0 } }
        }
        val frame = LocalFrame(Bitmap.createBitmap(64, 36, Bitmap.Config.ARGB_8888), 40_000L)
        val actions = FileRefActions(
            info = { meta(FilePullState.DONE) },
            localFrame = { fileId, edgePx -> localFrameOf(fileId, edgePx, { video }) { _, _ -> parses.incrementAndGet(); frame } },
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
                FileRefChip(id, null, false, FileLive(FilePhase.DONE), null, false, null, 0, actions)
            }
        }
        // Parses run off the composition thread, which waitForIdle does not wait for.
        compose.waitUntil(PARSE_WAIT_MS) {
            compose.onAllNodesWithTag(VIDEO_FRAME_TAG, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() &&
                compose.onAllNodesWithText("0:40").fetchSemanticsNodes().isNotEmpty() &&
                LocalPreviewParses.freePermits == 1
        }
        // A second parse queued behind the first would have its turn now.
        Thread.sleep(SETTLE_MS)
        compose.waitUntil(PARSE_WAIT_MS) { LocalPreviewParses.freePermits == 1 }
        compose.waitForIdle()

        assertEquals("parses of one video for one show", 1, parses.get())
        compose.onNodeWithTag(VIDEO_FRAME_TAG, useUnmergedTree = true).assertIsDisplayed()
        compose.onNodeWithText("0:40").assertIsDisplayed()
    }

    @Test
    fun a_video_is_known_by_its_type_or_by_its_name() {
        assertTrue(isVideoFile("clip.bin", "video/mp4"))
        assertTrue(isVideoFile("pc-test-40s.MP4", "application/octet-stream"))
        assertTrue(isVideoFile("trip.mkv", ""))
        assertFalse(isVideoFile("notes.pdf", "application/pdf"))
        assertFalse(isVideoFile("mp4", "application/octet-stream"))
    }

    private companion object {
        const val VIDEO_BYTES = 4096L
        const val PARSE_WAIT_MS = 5_000L
        const val SETTLE_MS = 300L
    }
}
