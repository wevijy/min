// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-415: the full-screen image viewer and the video player, held by the
 * process like the voice player. What it must guarantee: a video never plays
 * over a voice; the decrypted picture and the video's player do not outlive
 * the app lock or the account (`resetNode`); and a decode that ends after
 * either keeps nothing.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class MediaViewerTest {

    private class FakePicture : ViewerPicture {
        override val sourceWidth = 4032
        override val sourceHeight = 3024
        var erased = false
        override fun erase() {
            erased = true
        }
    }

    private class FakeVideo(val start: VideoStart) : VideoHandle {
        override val player: androidx.media3.common.Player? = null
        var paused = false
        var released = false
        var position = start.positionMs
        var duration = 0L
        var lastSpeed = start.speed
        override fun pause() {
            paused = true
        }
        override fun release() {
            released = true
        }
        override fun positionMs(): Long = position
        override fun durationMs(): Long = duration
        override fun setSpeed(speed: Float) {
            lastSpeed = speed
        }
    }

    private val origin = MediaOrigin(sender = "Alexandra", timeMs = 1_000, caption = "Evening at the lake")
    private val video = PlayableVideo("ab".repeat(16), "video/mp4", 18_600_000) { _, _ -> ByteArray(0) }
    private val voiceEngine = FakeVoiceEngine()
    private val pictures = mutableListOf<FakePicture>()
    private val videos = mutableListOf<FakeVideo>()

    private fun TestScope.voice() =
        VoicePlayback(engineFactory = { voiceEngine }, scope = backgroundScope, tickMs = 100)

    private fun TestScope.viewer(
        voice: VoicePlayback = voice(),
        decode: suspend (ByteArray) -> ViewerPicture? = { FakePicture().also(pictures::add) },
    ) = MediaViewer(
        scope = backgroundScope,
        decode = decode,
        pauseVoice = voice::pause,
        videoFactory = { _, start -> FakeVideo(start).also(videos::add) },
    )

    @Test
    fun an_opened_image_shows_loading_then_the_picture() = runTest {
        val v = viewer()
        v.openImage(ByteArray(3_100_000), origin)
        val loading = v.image.value
        assertNotNull(loading)
        assertNull(loading!!.picture)
        assertFalse(loading.failed)
        assertEquals(3_100_000, loading.byteSize)
        runCurrent()
        assertSame(pictures.single(), v.image.value?.picture)
        assertEquals(origin, v.image.value?.origin)
    }

    @Test
    fun an_image_that_does_not_decode_is_shown_as_failed() = runTest {
        val v = viewer(decode = { null })
        v.openImage(ByteArray(4), origin)
        runCurrent()
        assertTrue(v.image.value!!.failed)
    }

    @Test
    fun closing_the_image_erases_its_pixels() = runTest {
        val v = viewer()
        v.openImage(ByteArray(4), origin)
        runCurrent()
        assertFalse("control: an open picture is intact", pictures.single().erased)
        v.closeImage()
        assertNull(v.image.value)
        assertTrue(pictures.single().erased)
    }

    @Test
    fun opening_a_video_pauses_the_voice() = runTest {
        val voice = voice()
        val v = viewer(voice = voice)
        voice.toggle(VoiceSource("k", ByteArray(4), 10_000, "Alexandra", null))
        assertTrue("control: the voice plays before the video", voice.now.value!!.playing)
        v.openVideo(video, origin)
        assertFalse("the voice kept playing under the video", voice.now.value!!.playing)
        assertFalse(voiceEngine.playing)
        assertNotNull(v.video.value)
    }

    @Test
    fun a_second_video_releases_the_first() = runTest {
        val v = viewer()
        v.openVideo(video, origin)
        v.openVideo(video, origin)
        assertTrue(videos[0].released)
        assertFalse(videos[1].released)
    }

    @Test
    fun closing_the_video_releases_its_player() = runTest {
        val v = viewer()
        v.openVideo(video, origin)
        v.closeVideo()
        assertNull(v.video.value)
        assertTrue(videos.single().released)
    }

    @Test
    fun the_background_without_the_lock_pauses_the_video_and_keeps_both() = runTest {
        val v = viewer()
        v.openImage(ByteArray(4), origin)
        runCurrent()
        v.openVideo(video, origin)
        v.background(locked = false)
        assertTrue(videos.single().paused)
        assertFalse(videos.single().released)
        assertFalse(pictures.single().erased)
        assertNotNull(v.image.value)
        assertNotNull(v.video.value)
    }

    @Test
    fun the_background_behind_the_lock_purges_both() = runTest {
        val v = viewer()
        v.openImage(ByteArray(4), origin)
        runCurrent()
        v.openVideo(video, origin)
        v.background(locked = true)
        assertTrue("the video player outlived the lock", videos.single().released)
        assertTrue("the picture outlived the lock", pictures.single().erased)
        assertNull(v.image.value)
        assertNull(v.video.value)
    }

    @Test
    fun a_decode_that_ends_after_the_purge_is_erased_not_kept() = runTest {
        val gate = CompletableDeferred<Unit>()
        val v = viewer(decode = {
            gate.await()
            FakePicture().also(pictures::add)
        })
        v.openImage(ByteArray(4), origin)
        runCurrent()
        v.purge()
        gate.complete(Unit)
        runCurrent()
        assertEquals("control: the decode did finish", 1, pictures.size)
        assertTrue("a late picture kept its pixels", pictures.single().erased)
        assertNull("a late picture reopened the viewer", v.image.value)
    }

    @Test
    fun a_second_image_erases_the_first() = runTest {
        val v = viewer()
        v.openImage(ByteArray(4), origin)
        runCurrent()
        v.openImage(ByteArray(4), origin)
        runCurrent()
        assertTrue(pictures[0].erased)
        assertFalse(pictures[1].erased)
    }

    // ── TASK-662: speed and resume ────────────────────────────────────────

    /** Open [video], let it reach [positionMs] of [durationMs], close it. */
    private fun MediaViewer.watch(positionMs: Long, durationMs: Long) {
        openVideo(this@MediaViewerTest.video, origin)
        videos.last().position = positionMs
        videos.last().duration = durationMs
        closeVideo()
    }

    @Test
    fun a_long_video_reopens_where_it_was_left() = runTest {
        val v = viewer()
        v.watch(positionMs = 40_000, durationMs = 135_000)
        v.openVideo(video, origin)
        assertEquals(40_000L, videos.last().start.positionMs)
    }

    @Test
    fun resume_position_restarts_after_the_end() = runTest {
        val v = viewer()
        v.watch(positionMs = 40_000, durationMs = 135_000)
        v.openVideo(video, origin)
        assertEquals("control: the position was kept", 40_000L, videos.last().start.positionMs)
        videos.last().position = 135_000
        videos.last().duration = 135_000
        v.closeVideo()
        v.openVideo(video, origin)
        assertEquals("a video seen to the end opened at its end", 0L, videos.last().start.positionMs)
    }

    @Test
    fun a_short_video_or_one_barely_started_opens_from_the_start() = runTest {
        val v = viewer()
        v.watch(positionMs = 30_000, durationMs = 45_000)
        v.openVideo(video, origin)
        assertEquals("a 45 s clip resumed", 0L, videos.last().start.positionMs)
        v.closeVideo()
        v.watch(positionMs = 3_000, durationMs = 135_000)
        v.openVideo(video, origin)
        assertEquals("3 s in counts as not started", 0L, videos.last().start.positionMs)
    }

    @Test
    fun the_lock_and_the_purge_forget_every_position() = runTest {
        val v = viewer()
        v.watch(positionMs = 40_000, durationMs = 135_000)
        v.background(locked = true)
        v.openVideo(video, origin)
        assertEquals("a position outlived the lock", 0L, videos.last().start.positionMs)
        v.closeVideo()
        v.watch(positionMs = 40_000, durationMs = 135_000)
        v.purge()
        v.openVideo(video, origin)
        assertEquals("a position outlived the purge", 0L, videos.last().start.positionMs)
    }

    @Test
    fun the_background_without_the_lock_keeps_the_position() = runTest {
        val v = viewer()
        v.watch(positionMs = 40_000, durationMs = 135_000)
        v.background(locked = false)
        v.openVideo(video, origin)
        assertEquals(40_000L, videos.last().start.positionMs)
    }

    @Test
    fun the_video_speed_applies_to_the_open_video_and_the_next() = runTest {
        val v = viewer()
        v.openVideo(video, origin)
        assertEquals("control: a first video plays at 1x", 1f, videos.last().lastSpeed)
        v.setVideoSpeed(1.5f)
        assertEquals(1.5f, videos.last().lastSpeed)
        assertEquals(1.5f, v.videoSpeed.value)
        v.openVideo(video, origin)
        assertEquals(1.5f, videos.last().start.speed)
    }

    // ── MinApp wires the purge where the voice's purge already is ────────

    private fun body(text: String, head: Regex): String? {
        val masked = MainSourceTree.masked(text)
        val m = head.find(masked) ?: return null
        val open = masked.indexOf('{', m.range.last)
        var depth = 0
        for (i in open until masked.length) {
            when (masked[i]) {
                '{' -> depth++
                '}' -> if (--depth == 0) return masked.substring(open, i + 1)
            }
        }
        return null
    }

    @Test
    fun reset_and_the_background_reach_the_viewer() {
        val app = MainSourceTree.file("MinApp.kt").readText()
        val reset = body(app, Regex("""\bfun\s+resetNode\s*\(\s*\)"""))
        val onStop = body(app, Regex("""\boverride\s+fun\s+onStop\s*\(\s*owner\s*:"""))
        assertTrue("resetNode not found — the probe is broken", reset != null)
        assertTrue("ON_STOP observer not found — the probe is broken", onStop != null)
        assertTrue("control: the probe reads the voice purge", reset!!.contains("purgeVoice("))
        assertTrue("resetNode keeps the viewer", reset.contains("purgeMedia("))
        assertTrue("ON_STOP does not tell the viewer", onStop!!.contains("backgroundMedia("))
    }
}
