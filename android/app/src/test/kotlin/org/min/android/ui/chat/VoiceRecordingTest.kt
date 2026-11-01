// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.media.VOICE_MAX_DURATION_MS
import org.min.android.media.VOICE_RECORD_LIMIT_MS

/** TASK-415 (decided 2026-10-20): a voice note stops and goes out at 10:00. */
class VoiceRecordingTest {

    private class FakeCapture : VoiceCapture {
        var starts = 0
        var stops = 0
        var cancels = 0
        override fun start(): Result<Unit> {
            starts++
            return Result.success(Unit)
        }
        override fun stop(): Pair<String, ByteArray>? {
            stops++
            return "voice_1.ogg" to byteArrayOf(1, 2, 3)
        }
        override fun cancel() {
            cancels++
        }
    }

    private var now = 1_000L
    private val capture = FakeCapture()
    private val sent = mutableListOf<Pair<String, ByteArray>>()
    private val rec = VoiceRecording(capture, { now }, { name, bytes -> sent += name to bytes })

    private fun at(elapsedMs: Long): Long {
        now = 1_000L + elapsedMs
        return rec.tick()
    }

    @Test
    fun the_limit_is_ten_minutes_and_under_the_receivers_budget() {
        assertEquals(10 * 60 * 1000L, VOICE_RECORD_LIMIT_MS)
        assertEquals(VOICE_RECORD_LIMIT_MS, rec.limitMs)
        // A clip we record is always measured whole by the receiver.
        assertTrue(VOICE_RECORD_LIMIT_MS < VOICE_MAX_DURATION_MS)
    }

    @Test
    fun at_ten_minutes_the_recording_stops_and_goes_out() {
        assertTrue(rec.begin())
        assertEquals(1, capture.starts)

        // Control arm: at 9:59 the microphone is still on and nothing went out.
        assertEquals(599_000L, at(599_000L))
        assertTrue(rec.recording)
        assertEquals(0, capture.stops)
        assertTrue(sent.isEmpty())

        assertEquals(VOICE_RECORD_LIMIT_MS, at(600_000L))
        assertFalse(rec.recording)
        assertEquals(1, capture.stops)
        assertEquals(listOf("voice_1.ogg"), sent.map { it.first })
        assertEquals(listOf<Byte>(1, 2, 3), sent.single().second.toList())
        assertEquals(0, capture.cancels)
    }

    @Test
    fun a_late_wake_up_past_the_limit_sends_once_and_shows_ten_minutes() {
        rec.begin()
        assertEquals(VOICE_RECORD_LIMIT_MS, at(603_400L))
        assertEquals(VOICE_RECORD_LIMIT_MS, at(610_000L))
        assertEquals(1, capture.stops)
        assertEquals(1, sent.size)
    }

    @Test
    fun send_by_hand_goes_out_once_and_the_limit_then_sends_nothing() {
        rec.begin()
        at(42_000L)
        rec.finish()
        rec.finish()
        at(600_000L)
        assertEquals(1, capture.stops)
        assertEquals(1, sent.size)
        assertFalse(rec.recording)
    }

    @Test
    fun cancel_drops_the_clip_and_the_limit_then_sends_nothing() {
        rec.begin()
        at(42_000L)
        rec.cancel()
        at(600_000L)
        assertEquals(1, capture.cancels)
        assertEquals(0, capture.stops)
        assertTrue(sent.isEmpty())
    }

    @Test
    fun a_recorder_that_does_not_start_is_not_recording_and_sends_nothing() {
        val failing = object : VoiceCapture {
            var stops = 0
            override fun start(): Result<Unit> = Result.failure(IllegalStateException("mic busy"))
            override fun stop(): Pair<String, ByteArray>? {
                stops++
                return null
            }
            override fun cancel() {}
        }
        val r = VoiceRecording(failing, { now }, { name, bytes -> sent += name to bytes })
        assertFalse(r.begin())
        now += 700_000L
        assertEquals(0L, r.tick())
        assertEquals(0, failing.stops)
        assertTrue(sent.isEmpty())
    }

    /**
     * TASK-518 (3): a microphone another app holds, and a recorder that
     * stopped with an empty file, are said instead of "Preparing…" forever
     * and a dialog that closes on nothing.
     */
    @Test
    fun voice_start_failure_is_shown() {
        val busy = object : VoiceCapture {
            override fun start(): Result<Unit> = Result.failure(IllegalStateException("mic busy"))
            override fun stop(): Pair<String, ByteArray>? = null
            override fun cancel() {}
        }
        val b = VoiceRecording(busy, { now }, { name, bytes -> sent += name to bytes })
        assertFalse(b.begin())
        assertEquals(VoiceFailure.MIC_BUSY, b.failure)

        val empty = object : VoiceCapture {
            override fun start(): Result<Unit> = Result.success(Unit)
            override fun stop(): Pair<String, ByteArray>? = null
            override fun cancel() {}
        }
        val e = VoiceRecording(empty, { now }, { name, bytes -> sent += name to bytes })
        assertTrue(e.begin())
        assertEquals("control: a started recorder has no failure", null, e.failure)
        e.finish()
        assertEquals(VoiceFailure.NOTHING_RECORDED, e.failure)
        assertTrue(sent.isEmpty())
    }

    @Test
    fun seconds_left_round_up_until_the_end() {
        assertEquals(600L, secondsLeft(0L, VOICE_RECORD_LIMIT_MS))
        assertEquals(600L, secondsLeft(500L, VOICE_RECORD_LIMIT_MS))
        assertEquals(1L, secondsLeft(599_001L, VOICE_RECORD_LIMIT_MS))
        assertEquals(0L, secondsLeft(600_000L, VOICE_RECORD_LIMIT_MS))
        assertEquals(0L, secondsLeft(700_000L, VOICE_RECORD_LIMIT_MS))
    }
}
