// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.media.MediaDataSource
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * TASK-634 security review: the receiver builds a video's preview from a
 * file a peer sent, without a tap. The retriever (a native media parser)
 * sees only a file that starts like a video container and is not too
 * large; every read fails after a deadline and a watchdog releases the
 * retriever then; one parse runs at a time; a file that failed is not
 * parsed again; a preview built while the open media was purged (logout,
 * identity wipe) is not kept. TASK-763: the preview and the bubble's frame
 * are one parse now ([localVideoFrame], [LocalVideoFrames]), so the fence
 * is asserted there.
 */
@RunWith(RobolectricTestRunner::class) // android.util.LruCache, android.media.MediaDataSource
class LocalVideoPreviewTest {

    private val built = LocalFrame(null, 40_000L)

    /** A file of [size] bytes that starts with [head], zeros after it; [fetches] counts the core reads. */
    private fun file(head: ByteArray, size: Long = 4096, fetches: AtomicInteger = AtomicInteger()) =
        PlayableVideo("ab".repeat(32), "video/mp4", size) { offset, len ->
            fetches.incrementAndGet()
            ByteArray(len) { i -> head.getOrElse((offset + i).toInt()) { 0 } }
        }

    private fun bytes(vararg b: Int) = ByteArray(b.size) { b[it].toByte() }

    /** ISO BMFF (MP4, MOV, 3GP): a box size, then `ftyp`. */
    private val mp4Head = bytes(0, 0, 0, 0x20) + "ftypisom".toByteArray()

    /** Matroska and WebM: the EBML magic. */
    private val ebmlHead = bytes(0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81)

    private var retrieved = 0

    private val retrieve: (MediaDataSource, Int) -> LocalFrame? = { _, _ -> retrieved++; built }

    @Before
    fun clean() = LocalVideoPreviews.clear()

    @Test
    fun a_file_named_mp4_whose_bytes_are_not_video_gets_no_preview() {
        val pdf = file("%PDF-1.7\n%".toByteArray())
        assertNull(localVideoFrame(pdf, EDGE, retrieve))
        assertEquals("the retriever ran on bytes that are no video", 0, retrieved)
    }

    @Test
    fun the_containers_a_phone_sends_reach_the_retriever() {
        // Live controls for the zero above: the check lets real containers through.
        assertSame(built, localVideoFrame(file(mp4Head), EDGE, retrieve))
        assertSame(built, localVideoFrame(file(ebmlHead), EDGE, retrieve))
        assertEquals(2, retrieved)
    }

    @Test
    fun a_file_over_the_size_limit_is_not_parsed() {
        val huge = file(mp4Head, size = LOCAL_PREVIEW_MAX_FILE_BYTES + 1)
        assertNull(localVideoFrame(huge, EDGE, retrieve))
        assertEquals(0, retrieved)
    }

    @Test
    fun every_read_fails_past_the_deadline_even_from_a_fetched_block() {
        var clock = 0L
        val fetches = AtomicInteger()
        var lateRead: Throwable? = null
        localVideoFrame(file(mp4Head, fetches = fetches), EDGE, { src, _ ->
            val buf = ByteArray(8)
            assertEquals(8, src.readAt(0, buf, 0, 8)) // within the deadline: the block is fetched
            val fetched = fetches.get()
            clock = LOCAL_PREVIEW_TIMEOUT_MS + 1
            // The same block, already in memory: no core read, and still refused.
            lateRead = assertThrows(IOException::class.java) { src.readAt(8, buf, 0, 8) }
            assertEquals("the late read went to the core", fetched, fetches.get())
            null
        }, now = { clock })
        assertEquals(IOException::class.java, lateRead?.javaClass)
    }

    @Test
    fun the_watchdog_releases_a_retriever_that_runs_past_its_time() {
        val released = CountDownLatch(1)
        val freed = underWatchdog(WATCHDOG_MS, release = { released.countDown() }) {
            released.await(WAIT_S, TimeUnit.SECONDS) // a parse that does not end by itself
        }
        assertTrue("the watchdog did not release the retriever", freed)
    }

    @Test
    fun the_watchdog_leaves_a_parse_that_ends_in_time_alone() {
        var released = false
        assertEquals("done", underWatchdog(WAIT_S * 1000, release = { released = true }) { "done" })
        Thread.sleep(WATCHDOG_MS)
        assertFalse(released)
    }

    @Test
    fun a_file_whose_parse_failed_is_not_parsed_again_until_a_purge() = runBlocking {
        val id = "12".repeat(32)
        var builds = 0
        assertNull(LocalVideoFrames.getOrBuild(id, EDGE) { builds++; FrameBuild.Failed })
        assertNull(LocalVideoFrames.getOrBuild(id, EDGE) { builds++; FrameBuild.Failed })
        assertEquals("a failed file was parsed again", 1, builds)
        LocalVideoPreviews.clear()
        assertNull(LocalVideoFrames.getOrBuild(id, EDGE) { builds++; FrameBuild.Failed })
        assertEquals("the purge did not forget the failure", 2, builds)
    }

    @Test
    fun one_parse_at_a_time_even_one_its_waiter_gave_up_on() = runBlocking {
        val running = AtomicInteger()
        val most = AtomicInteger()
        val parse = {
            most.accumulateAndGet(running.incrementAndGet()) { a, b -> maxOf(a, b) }
            Thread.sleep(SLOW_PARSE_MS)
            running.decrementAndGet()
            built
        }
        // The first waiter gives up long before its parse ends; the second parse still waits for it.
        assertNull(LocalPreviewParses.run(timeoutMs = WATCHDOG_MS, parse = parse))
        assertSame(built, LocalPreviewParses.run(timeoutMs = WAIT_S * 1000, parse = parse))
        assertEquals("parses overlapped", 1, most.get())
    }

    @Test
    fun a_parse_that_never_returns_does_not_block_the_next_request() = runBlocking {
        val hang = CountDownLatch(1)
        var called = 0
        try {
            // Hung in the media server: it holds the permit and never returns.
            assertNull(LocalPreviewParses.run(timeoutMs = SHORT_MS, graceMs = WAIT_S * 1000) { hang.await(); built })
            val started = System.nanoTime()
            val next = withTimeoutOrNull(WAIT_S * 1000) {
                LocalPreviewParses.run(timeoutMs = SHORT_MS, graceMs = WAIT_S * 1000) { called++; built }
            }
            val tookMs = (System.nanoTime() - started) / 1_000_000
            assertNull(next)
            assertTrue("the next request waited $tookMs ms for the hung parse", tookMs < SHORT_MS * 4)
            assertEquals(0, called)
        } finally {
            hang.countDown()
            awaitParsesIdle()
        }
    }

    @Test
    fun a_hung_parse_turns_local_previews_off_until_a_purge() = runBlocking {
        val hang = CountDownLatch(1)
        var called = 0
        try {
            assertNull(LocalPreviewParses.run(timeoutMs = SHORT_MS, graceMs = SHORT_MS) { hang.await(); built })
            Thread.sleep(SHORT_MS * 4) // past its time and the grace: hung
        } finally {
            hang.countDown() // the permit comes back, the poison stays
            awaitParsesIdle()
        }
        assertNull(LocalPreviewParses.run { called++; built })
        assertEquals("the retriever ran after a hung parse", 0, called)
        LocalVideoPreviews.clear() // the purge lifts it: a live control for the zero above
        assertSame(built, LocalPreviewParses.run { called++; built })
        assertEquals(1, called)
    }

    private fun awaitParsesIdle() {
        val until = System.nanoTime() + WAIT_S * 1_000_000_000
        while (LocalPreviewParses.freePermits < LOCAL_PREVIEW_PARSES && System.nanoTime() < until) Thread.sleep(10)
        assertEquals("a parse still holds its permit", LOCAL_PREVIEW_PARSES, LocalPreviewParses.freePermits)
    }

    @Test
    fun a_preview_built_across_a_purge_is_not_kept() = runBlocking {
        val id = "cd".repeat(32)
        val shown = LocalVideoFrames.getOrBuild(id, EDGE) {
            LocalVideoPreviews.clear() // logout or identity wipe while the decode runs
            FrameBuild.Built(built)
        }
        assertNull("shown across the purge", shown)
        var builds = 0
        LocalVideoFrames.getOrBuild(id, EDGE) { builds++; FrameBuild.Built(built) }
        assertEquals("kept across the purge", 1, builds)
    }

    @Test
    fun a_preview_built_without_a_purge_is_kept() = runBlocking {
        val id = "ef".repeat(32)
        assertSame(built, LocalVideoFrames.getOrBuild(id, EDGE) { FrameBuild.Built(built) })
        assertSame(built, LocalVideoFrames.getOrBuild(id, EDGE) { error("a kept preview was parsed again") })
    }

    private companion object {
        /** The bubble's width in pixels the frame is asked at. */
        const val EDGE = 525
        const val WATCHDOG_MS = 50L
        const val SLOW_PARSE_MS = 300L
        const val WAIT_S = 5L
        const val SHORT_MS = 100L
    }
}
