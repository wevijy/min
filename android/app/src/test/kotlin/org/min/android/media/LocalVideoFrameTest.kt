// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.media.MediaDataSource
import android.media.MediaMetadataRetriever
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.shadows.ShadowMediaMetadataRetriever
import org.robolectric.shadows.util.DataSource

/**
 * TASK-759: the frame a downloaded video's bubble draws comes from the file
 * at the bubble's size, not from the wire's ladder (96 px at most); it is
 * parsed behind the same fence as TASK-634's preview (container check, size
 * cap, deadline) and kept, so a bubble scrolled back does not parse again.
 */
@RunWith(RobolectricTestRunner::class) // MediaMetadataRetriever's shadow, android.util.LruCache
class LocalVideoFrameTest {

    /** A file of [size] bytes that starts with [head], zeros after it. */
    private fun file(head: ByteArray, size: Long = 4096) =
        PlayableVideo("ab".repeat(32), "video/mp4", size) { offset, len ->
            ByteArray(len) { i -> head.getOrElse((offset + i).toInt()) { 0 } }
        }

    /** ISO BMFF: a box size, then `ftyp`. */
    private val mp4Head = byteArrayOf(0, 0, 0, 0x20) + "ftypisom".toByteArray()

    private val image = Bitmap.createBitmap(EDGE, EDGE * 9 / 16, Bitmap.Config.ARGB_8888)
    private val frame = LocalFrame(image, CLIP_MS)

    private var retrieved = 0
    private val retrieve: (MediaDataSource, Int) -> LocalFrame? = { _, _ -> retrieved++; frame }

    @Before
    fun clean() = LocalVideoPreviews.clear()

    @After
    fun resetShadow() = ShadowMediaMetadataRetriever.reset()

    @Test
    fun the_frame_is_asked_of_the_retriever_at_the_bubble_size() {
        val source = DataSource.toDataSource("t759-clip")
        ShadowMediaMetadataRetriever.addMetadata(source, MediaMetadataRetriever.METADATA_KEY_DURATION, "$CLIP_MS")
        // A frame a second in, fitted into the bubble's width and the tallest tile it may draw.
        ShadowMediaMetadataRetriever.addScaledFrame(source, 1_000_000L, EDGE, EDGE * 2, image)
        val mmr = MediaMetadataRetriever().apply { setDataSource("t759-clip") }
        // The shadow answers only the size it was given, with a copy of its frame.
        val got = frameFrom(mmr, EDGE)?.image
        assertNotNull("the retriever was asked at another size than the bubble's", got)
        assertEquals(EDGE, got!!.width)
        // TASK-763: the length comes from the same parse.
        assertEquals(CLIP_MS, frameFrom(mmr, EDGE)?.durationMs)
    }

    @Test
    fun a_downloaded_file_that_is_no_video_gives_no_frame() {
        assertNull(localVideoFrame(file("%PDF-1.7\n%".toByteArray()), EDGE, retrieve))
        assertEquals("the retriever ran on bytes that are no video", 0, retrieved)
        // A live control for the zero: a container goes through.
        assertSame(frame, localVideoFrame(file(mp4Head), EDGE, retrieve))
        assertEquals(1, retrieved)
    }

    @Test
    fun a_file_over_the_size_limit_gives_no_frame() {
        assertNull(localVideoFrame(file(mp4Head, size = LOCAL_PREVIEW_MAX_FILE_BYTES + 1), EDGE, retrieve))
        assertEquals(0, retrieved)
    }

    @Test
    fun a_frame_is_kept_and_a_failed_one_not_built_again() = runBlocking {
        var builds = 0
        assertSame(frame, LocalVideoFrames.getOrBuild(ID, EDGE) { builds++; FrameBuild.Built(frame) })
        assertSame(frame, LocalVideoFrames.getOrBuild(ID, EDGE) { builds++; FrameBuild.Built(frame) })
        assertEquals("a kept frame was parsed again", 1, builds)

        assertNull(LocalVideoFrames.getOrBuild(OTHER, EDGE) { builds++; FrameBuild.Failed })
        assertNull(LocalVideoFrames.getOrBuild(OTHER, EDGE) { builds++; FrameBuild.Failed })
        assertEquals("a failed file was parsed again", 2, builds)
    }

    /** TASK-763 (P3 of TASK-759's acceptance): a tile of another width (a turn of the phone) gets a frame of its own width. */
    @Test
    fun a_frame_is_kept_per_width() = runBlocking {
        val wide = LocalFrame(Bitmap.createBitmap(EDGE * 2, EDGE * 9 / 8, Bitmap.Config.ARGB_8888), CLIP_MS)
        val asked = mutableListOf<Int>()
        assertSame(frame, LocalVideoFrames.getOrBuild(ID, EDGE) { asked += EDGE; FrameBuild.Built(frame) })
        assertSame(
            "a frame of another width was shown",
            wide,
            LocalVideoFrames.getOrBuild(ID, EDGE * 2) { asked += EDGE * 2; FrameBuild.Built(wide) },
        )
        assertSame(frame, LocalVideoFrames.getOrBuild(ID, EDGE) { asked += EDGE; FrameBuild.Built(frame) })
        assertEquals(listOf(EDGE, EDGE * 2), asked)
    }

    /** TASK-763 (P4 of TASK-759's acceptance): the retriever is never asked wider than [LOCAL_FRAME_MAX_EDGE_PX]. */
    @Test
    fun the_frame_is_asked_no_wider_than_the_ceiling() {
        val asked = mutableListOf<Int>()
        localVideoFrame(file(mp4Head), LOCAL_FRAME_MAX_EDGE_PX * 4, { _, edgePx -> asked += edgePx; frame })
        localVideoFrame(file(mp4Head), 0, { _, edgePx -> asked += edgePx; frame })
        assertEquals(listOf(LOCAL_FRAME_MAX_EDGE_PX, 1), asked)
    }

    @Test
    fun a_frame_that_got_no_turn_is_asked_again() = runBlocking {
        var builds = 0
        assertNull(LocalVideoFrames.getOrBuild(ID, EDGE) { builds++; FrameBuild.NotNow })
        assertSame(frame, LocalVideoFrames.getOrBuild(ID, EDGE) { builds++; FrameBuild.Built(frame) })
        assertEquals(2, builds)
    }

    @Test
    fun the_purge_drops_the_frames() = runBlocking {
        assertSame(frame, LocalVideoFrames.getOrBuild(ID, EDGE) { FrameBuild.Built(frame) })
        LocalVideoPreviews.clear() // logout, restore: the open media goes
        var builds = 0
        LocalVideoFrames.getOrBuild(ID, EDGE) { builds++; FrameBuild.Built(frame) }
        assertEquals("a frame outlived the purge", 1, builds)
        // Built across a purge: neither kept nor shown.
        val shown = LocalVideoFrames.getOrBuild(OTHER, EDGE) {
            LocalVideoPreviews.clear()
            FrameBuild.Built(frame)
        }
        assertNull(shown)
    }

    private companion object {
        /** 200 dp at 2.625 px per dp: the emulator's tile, 525 px wide. */
        const val EDGE = 525
        const val CLIP_MS = 10_000L
        val ID = "12".repeat(32)
        val OTHER = "34".repeat(32)
    }
}
