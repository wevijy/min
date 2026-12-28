// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-415: one app-scoped voice player. Rotation and scrolling recreated the
 * old per-bubble `MediaPlayer` and started the clip over; two bubbles played
 * at once; there was no seek. The controller is what the bubbles and the
 * "now playing" bar share, so its rules are checked here, on plain JVM.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class VoicePlaybackTest {

    private val engine = FakeVoiceEngine()

    private fun TestScope.playback() =
        VoicePlayback(engineFactory = { engine }, scope = backgroundScope, tickMs = 100)

    /** TASK-426: the voices whose [VoiceSource.onStart] ran, in order. */
    private val startedFromRest = mutableListOf<String>()

    private fun voice(key: String, durationMs: Long = 10_000) = VoiceSource(
        key = key,
        bytes = key.toByteArray(),
        durationMs = durationMs,
        title = "Alexandra",
        chat = VoiceChat(hash = "ab".repeat(16), name = "Alexandra"),
        onStart = { startedFromRest += key },
    )

    private fun copy(messageId: String) = VoiceSource(
        key = "clip",
        bytes = ByteArray(4),
        durationMs = 10_000,
        title = "Alexandra",
        chat = null,
        messageId = messageId,
    )

    /** TASK-902: a forwarded copy has the same clip but is another voice of the chat. */
    @Test
    fun a_copy_of_the_playing_clip_starts_as_its_own_voice() = runTest {
        val p = playback()
        p.toggle(copy("m1"))
        p.toggle(copy("m2"))
        assertEquals("m2", p.now.value?.messageId)
        assertEquals("the tap started the copy, not a pause", true, p.now.value?.playing)
        p.seek(copy("m1"), 0.5f)
        assertEquals("m1", p.now.value?.messageId)
        assertEquals(5_000L, p.now.value?.positionMs)
        p.toggle(copy("m1"))
        assertEquals("its own second tap still pauses", false, p.now.value?.playing)
    }

    /**
     * TASK-426: the "heard" moment is a start from rest — by the button or
     * by a seek on an idle voice — not a resume, a pause or a seek inside
     * the clip that plays.
     */
    @Test
    fun on_start_runs_when_a_voice_starts_from_rest_only() = runTest {
        val p = playback()
        p.toggle(voice("a"))
        p.toggle(voice("a"))
        p.toggle(voice("a"))
        p.seek(voice("a"), 0.5f)
        assertEquals("pause, resume and seek are no new start", listOf("a"), startedFromRest)
        p.seek(voice("b"), 0.5f)
        p.toggle(voice("a"))
        assertEquals(listOf("a", "b", "a"), startedFromRest)
    }

    @Test
    fun on_start_does_not_run_when_the_clip_cannot_start() = runTest {
        val p = playback()
        engine.startFails = IllegalStateException("decoder")
        p.toggle(voice("a"))
        assertEquals(setOf("a"), p.failed.value)
        assertEquals("a voice that never played is not heard", emptyList<String>(), startedFromRest)
    }

    @Test
    fun seek_moves_the_position_of_the_playing_voice() = runTest {
        val p = playback()
        p.toggle(voice("a"))
        p.seek(voice("a"), 0.5f)
        assertEquals(listOf(5_000L), engine.seeks)
        assertEquals(5_000L, p.now.value?.positionMs)
        assertTrue(p.now.value!!.playing)
    }

    @Test
    fun seek_on_an_idle_voice_starts_it_from_there() = runTest {
        val p = playback()
        p.seek(voice("a", durationMs = 8_000), 0.25f)
        assertEquals(1, engine.starts)
        assertEquals(2_000L, engine.position)
        assertEquals("a", p.now.value?.key)
        assertEquals(2_000L, p.now.value?.positionMs)
    }

    @Test
    fun seek_on_a_paused_voice_resumes_it() = runTest {
        val p = playback()
        p.toggle(voice("a"))
        p.toggle(voice("a"))
        assertFalse(engine.playing)
        p.seek(voice("a"), 0.9f)
        assertTrue(engine.playing)
        assertEquals(9_000L, p.now.value?.positionMs)
    }

    @Test
    fun a_second_voice_stops_the_first() = runTest {
        val p = playback()
        p.toggle(voice("a"))
        p.toggle(voice("b"))
        assertEquals(2, engine.starts)
        assertEquals("the engine holds the second clip only", "b", engine.loaded?.decodeToString())
        assertEquals("b", p.now.value?.key)
    }

    @Test
    fun position_ticks_while_playing_and_freezes_on_pause() = runTest {
        val p = playback()
        p.toggle(voice("a"))
        engine.position = 1_500
        advanceTimeBy(150)
        assertEquals(1_500L, p.now.value?.positionMs)
        p.toggle(voice("a"))
        assertFalse(p.now.value!!.playing)
        engine.position = 4_000
        advanceTimeBy(500)
        runCurrent()
        assertEquals("paused: the clock does not move", 1_500L, p.now.value?.positionMs)
    }

    @Test
    fun the_engine_duration_replaces_an_unknown_one() = runTest {
        val p = playback()
        p.toggle(voice("a", durationMs = 0))
        engine.duration = 12_000
        advanceTimeBy(150)
        assertEquals(12_000L, p.now.value?.durationMs)
    }

    @Test
    fun losing_audio_focus_pauses_and_the_voice_stays_current() = runTest {
        val p = playback()
        p.toggle(voice("a"))
        engine.listener!!.onPlayingChanged(false)
        assertEquals("a", p.now.value?.key)
        assertFalse(p.now.value!!.playing)
    }

    @Test
    fun the_end_of_a_voice_clears_now_and_releases_the_engine() = runTest {
        val p = playback()
        p.toggle(voice("a"))
        engine.listener!!.onEnded()
        assertNull(p.now.value)
        assertEquals(1, engine.stops)
    }

    @Test
    fun an_engine_error_marks_the_voice_failed() = runTest {
        val p = playback()
        p.toggle(voice("a"))
        engine.listener!!.onError(IllegalStateException("decoder"))
        assertNull(p.now.value)
        assertEquals(setOf("a"), p.failed.value)
        // A new attempt clears the mark.
        p.toggle(voice("a"))
        assertEquals(emptySet<String>(), p.failed.value)
    }

    @Test
    fun purge_drops_the_voice_its_bytes_and_every_mark() = runTest {
        // TASK-415 security review: logout, restore and the DEK lock leave
        // nothing of a voice in the app-scoped player.
        val p = playback()
        p.toggle(voice("a"))
        engine.listener!!.onError(IllegalStateException("decoder"))
        p.toggle(voice("b"))
        p.purge()
        assertNull("purge keeps the current voice", p.now.value)
        assertNull("purge keeps the clip bytes in the engine", engine.loaded)
        assertEquals("purge keeps the failure marks", emptySet<String>(), p.failed.value)
    }

    // ── TASK-662: one voice speed for the whole app ─────────────────────

    @Test
    fun the_voice_speed_cycles_one_one_and_a_half_two_and_is_saved() = runTest {
        val saved = mutableListOf<Float>()
        val p = VoicePlayback(engineFactory = { engine }, scope = backgroundScope, saveSpeed = { saved += it })
        assertEquals("control: a fresh install plays at 1x", 1f, p.speed.value)
        p.toggle(voice("a"))
        p.cycleSpeed()
        assertEquals(1.5f, p.speed.value)
        assertEquals("the playing voice did not speed up", 1.5f, engine.lastSpeed)
        p.cycleSpeed()
        p.cycleSpeed()
        assertEquals(listOf(1.5f, 2f, 1f), saved)
        assertEquals(1f, engine.lastSpeed)
    }

    @Test
    fun a_new_voice_starts_at_the_chosen_speed() = runTest {
        val p = VoicePlayback(engineFactory = { engine }, scope = backgroundScope, initialSpeed = 2f)
        p.toggle(voice("a"))
        p.toggle(voice("b"))
        assertEquals(listOf(2f, 2f), engine.startSpeeds)
    }

    @Test
    fun a_saved_speed_off_the_cycle_falls_back_to_one() = runTest {
        val p = VoicePlayback(engineFactory = { engine }, scope = backgroundScope, initialSpeed = 3.7f)
        assertEquals(1f, p.speed.value)
    }

    // ── TASK-665: the next voice of the chat plays after this one ─────────

    /** How many times each voice's [VoiceSource.next] was asked. */
    private val nextAsked = mutableListOf<String>()

    private fun queued(key: String, next: VoiceSource?) = VoiceSource(
        key = key,
        bytes = key.toByteArray(),
        durationMs = 10_000,
        title = "Alexandra",
        chat = VoiceChat(hash = "ab".repeat(16), name = "Alexandra"),
        messageId = "m-$key",
        onStart = { startedFromRest += key },
        next = {
            nextAsked += key
            next
        },
    )

    @Test
    fun the_next_voice_of_the_chat_plays_after_this_one() = runTest {
        val p = playback()
        p.toggle(queued("a", next = queued("b", next = null)))
        runCurrent()
        assertEquals("the next one is loaded while this one plays", listOf("a"), nextAsked)
        engine.listener!!.onEnded()
        runCurrent()
        assertEquals("b", p.now.value?.key)
        assertEquals("m-b", p.now.value?.messageId)
        assertTrue(p.now.value!!.playing)
        assertEquals("b", engine.loaded?.decodeToString())
        assertEquals("the queued voice counts as heard", listOf("a", "b"), startedFromRest)
        engine.listener!!.onEnded()
        runCurrent()
        assertNull("control: the end of the queue ends playback", p.now.value)
    }

    @Test
    fun the_queue_moves_on_without_dropping_the_bar() = runTest {
        val p = playback()
        val seen = mutableListOf<String?>()
        backgroundScope.launch { p.now.collect { seen += it?.key } }
        runCurrent()
        p.toggle(queued("a", next = queued("b", next = null)))
        runCurrent()
        engine.listener!!.onEnded()
        runCurrent()
        assertEquals("the bar blinked out between two voices", listOf(null, "a", "b"), seen.distinct())
    }

    @Test
    fun stopping_by_hand_or_another_voice_drops_the_queue() = runTest {
        val p = playback()
        p.toggle(queued("a", next = queued("b", next = null)))
        runCurrent()
        p.stop()
        runCurrent()
        assertNull(p.now.value)
        p.toggle(queued("c", next = queued("d", next = null)))
        runCurrent()
        p.toggle(voice("x"))
        engine.listener!!.onEnded()
        runCurrent()
        assertNull("a voice started by hand inherited the old queue", p.now.value)
        assertEquals(listOf("a", "c", "x"), startedFromRest)
    }

    @Test
    fun the_mini_player_leads_to_the_row_of_the_voice_once() = runTest {
        val p = playback()
        p.requestFocus()
        assertNull("control: no voice, nowhere to lead", p.focus.value)
        p.toggle(queued("a", next = null))
        p.requestFocus()
        assertEquals("m-a", p.focus.value)
        p.focusDone("m-other")
        assertEquals("another row's done does not consume it", "m-a", p.focus.value)
        p.focusDone("m-a")
        assertNull(p.focus.value)
        p.requestFocus()
        p.purge()
        assertNull("the purge kept a row id", p.focus.value)
    }

    @Test
    fun purge_drops_the_loaded_next_voice() = runTest {
        val p = playback()
        p.toggle(queued("a", next = queued("b", next = null)))
        runCurrent()
        p.purge()
        engine.listener?.onEnded()
        runCurrent()
        assertNull(p.now.value)
        assertEquals(listOf("a"), startedFromRest)
    }

    @Test
    fun stop_clears_now() = runTest {
        val p = playback()
        p.toggle(voice("a"))
        p.stop()
        assertNull(p.now.value)
        assertFalse(engine.playing)
    }
}
