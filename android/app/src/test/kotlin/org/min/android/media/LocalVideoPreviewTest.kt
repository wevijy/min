// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import java.io.IOException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import uniffi.min_ffi.FilePreview

/**
 * TASK-634 security review: the receiver builds a video's preview from a
 * file a peer sent, without a tap. The retriever (a native media parser)
 * sees only a file that starts like a video container, not too large, and
 * reads it only until a deadline; a preview built while the open media was
 * purged (logout, identity wipe) is not kept.
 */
@RunWith(RobolectricTestRunner::class) // android.util.LruCache
class LocalVideoPreviewTest {

    private val built = FilePreview(40_000u, ByteArray(0))

    /** A file of [size] bytes that starts with [head], zeros after it. */
    private fun file(head: ByteArray, size: Long = 4096) = PlayableVideo("ab".repeat(32), "video/mp4", size) { offset, len ->
        ByteArray(len) { i -> head.getOrElse((offset + i).toInt()) { 0 } }
    }

    private fun bytes(vararg b: Int) = ByteArray(b.size) { b[it].toByte() }

    /** ISO BMFF (MP4, MOV, 3GP): a box size, then `ftyp`. */
    private val mp4Head = bytes(0, 0, 0, 0x20) + "ftypisom".toByteArray()

    /** Matroska and WebM: the EBML magic. */
    private val ebmlHead = bytes(0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81)

    private var retrieved = 0

    private val retrieve: (PlayableVideo, Int) -> FilePreview? = { _, _ -> retrieved++; built }

    @Before
    fun clean() = LocalVideoPreviews.clear()

    @Test
    fun a_file_named_mp4_whose_bytes_are_not_video_gets_no_preview() {
        val pdf = file("%PDF-1.7\n%".toByteArray())
        assertNull(localVideoPreview(pdf, CAP, retrieve))
        assertEquals("the retriever ran on bytes that are no video", 0, retrieved)
    }

    @Test
    fun the_containers_a_phone_sends_reach_the_retriever() {
        // Live controls for the zero above: the check lets real containers through.
        assertSame(built, localVideoPreview(file(mp4Head), CAP, retrieve))
        assertSame(built, localVideoPreview(file(ebmlHead), CAP, retrieve))
        assertEquals(2, retrieved)
    }

    @Test
    fun a_file_over_the_size_limit_is_not_parsed() {
        val huge = file(mp4Head, size = LOCAL_PREVIEW_MAX_FILE_BYTES + 1)
        assertNull(localVideoPreview(huge, CAP, retrieve))
        assertEquals(0, retrieved)
    }

    @Test
    fun the_retriever_cannot_read_past_its_deadline() {
        var clock = 0L
        var lateRead: Throwable? = null
        localVideoPreview(file(mp4Head), CAP, { video, _ ->
            video.fetch(0, 8) // within the deadline
            clock = LOCAL_PREVIEW_TIMEOUT_MS + 1
            lateRead = assertThrows(IOException::class.java) { video.fetch(8, 8) }
            null
        }, now = { clock })
        assertEquals(IOException::class.java, lateRead?.javaClass)
    }

    @Test
    fun a_preview_built_across_a_purge_is_not_kept() = runBlocking {
        val id = "cd".repeat(32)
        val shown = LocalVideoPreviews.getOrBuild(id) {
            LocalVideoPreviews.clear() // logout or identity wipe while the decode runs
            built
        }
        assertNull("kept across the purge", LocalVideoPreviews.get(id))
        assertNull("shown across the purge", shown)
    }

    @Test
    fun a_preview_built_without_a_purge_is_kept() = runBlocking {
        val id = "ef".repeat(32)
        assertSame(built, LocalVideoPreviews.getOrBuild(id) { built })
        assertSame(built, LocalVideoPreviews.get(id))
    }

    private companion object {
        const val CAP = 1024
    }
}
