// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-415 security review, two MEDIUM findings on the first voice commit.
 *
 * 1. The app-scoped player and the measures cache outlived logout, restore
 *    and the DEK lock: decrypted voice bytes stayed reachable from the
 *    process after the account they belong to was gone or locked.
 * 2. A received clip is decoded with no user action (zero-click): a
 *    malformed or oversized clip could hold a thread or grow the peak buffer
 *    without bound, and several bubbles decoded at once.
 */
class VoiceSecurityTest {

    @After
    fun restore() {
        VoiceInfos.analyzer = VoiceAnalyzer::analyze
        VoiceInfos.clear()
    }

    // ── Finding 2: a bounded, one-at-a-time analysis ─────────────────────

    @Test
    fun the_peak_buffer_has_a_ceiling_and_overflow_means_no_wave() {
        val collector = PeakCollector(blockFrames = 10, channels = 1, maxBlocks = 3)
        collector.add(ShortArray(30) { 1_000 })
        assertFalse(collector.overflowed)
        collector.add(ShortArray(10) { 1_000 })
        assertTrue("a fourth block is past the ceiling", collector.overflowed)
        assertNull("an oversized clip ends as the flat fallback", collector.wave(points = 4))
    }

    @Test
    fun the_decode_budget_ends_on_length_and_on_the_clock() {
        var clock = 0L
        val budget = DecodeBudget(maxFrames = 1_000, graceMs = 50, rate = 1_000, nowMs = { clock })
        assertFalse(budget.exhausted(frames = 999))
        assertTrue("past the longest voice", budget.exhausted(frames = 1_001))
        clock = 51
        assertTrue("nothing decoded within the grace", budget.exhausted(frames = 0))
    }

    /**
     * TASK-882: a 66 s voice took a Redmi Note 8 Pro over 5 s, and the fixed
     * limit left it without a wave and a length. The limit grows with the
     * audio decoded, so only a decoder that crawls is stopped.
     */
    @Test
    fun a_long_voice_on_a_slow_phone_is_measured_to_its_end() {
        var clock = 0L
        val rate = 48_000
        val budget = DecodeBudget(DecodeBudget.maxFramesAt(rate), VOICE_ANALYSIS_GRACE_MS, rate) { clock }
        for (second in 1..VOICE_RECORD_LIMIT_MS / 1000) {
            clock += 100 // ten times faster than it plays
            assertFalse("stopped at second $second of the clip", budget.exhausted(second * rate))
        }
        clock += VOICE_RECORD_LIMIT_MS
        assertTrue("a decoder that stalls is stopped", budget.exhausted(VOICE_RECORD_LIMIT_MS / 1000 * rate))
    }

    /** TASK-882: a clip given up on still tells its length, when the file names a sane one. */
    @Test
    fun the_length_a_file_names_is_taken_only_within_the_longest_voice() {
        assertEquals(66_000L, namedDurationMs(66_000_000L))
        assertEquals(0L, namedDurationMs(null))
        assertEquals(0L, namedDurationMs(-1L))
        assertEquals(0L, namedDurationMs((VOICE_MAX_DURATION_MS + 1) * 1000))
    }

    @Test
    fun the_frame_ceiling_is_the_longest_voice_at_the_clip_rate() {
        assertEquals(VOICE_MAX_DURATION_MS * 16, DecodeBudget.maxFramesAt(16_000))
    }

    @Test
    fun a_format_outside_speech_is_not_decoded() {
        assertTrue(VoiceAnalyzer.plausible(rate = 48_000, channels = 2))
        assertFalse(VoiceAnalyzer.plausible(rate = 1_000_000_000, channels = 1))
        assertFalse(VoiceAnalyzer.plausible(rate = 16_000, channels = 64))
        assertFalse(VoiceAnalyzer.plausible(rate = 0, channels = 1))
    }

    @Test
    fun clips_are_measured_one_at_a_time() = runBlocking {
        val active = AtomicInteger()
        val peak = AtomicInteger()
        VoiceInfos.analyzer = { key, _ ->
            val now = active.incrementAndGet()
            peak.accumulateAndGet(now) { a, b -> maxOf(a, b) }
            Thread.sleep(40)
            active.decrementAndGet()
            VoiceInfo(key, 1_000, null)
        }
        (0 until 4).map { i ->
            async(Dispatchers.Default) { VoiceInfos.measure("k$i", ByteArray(4) { i.toByte() }) }
        }.awaitAll()
        assertEquals("analyses overlapped", 1, peak.get())
    }

    // ── Finding 1: nothing of a voice outlives the account or the lock ───

    @Test
    fun clear_forgets_every_measure() {
        VoiceInfos.remember(VoiceInfo("a", 1_000, FloatArray(2)))
        VoiceInfos.clear()
        assertNull(VoiceInfos.cached("a"))
    }

    @Test
    fun a_measure_that_ends_after_clear_is_not_kept() = runBlocking {
        // Logout lands while a clip is being decoded: its result belongs to the
        // account that is gone.
        VoiceInfos.analyzer = { key, _ ->
            VoiceInfos.clear()
            VoiceInfo(key, 1_000, FloatArray(2))
        }
        VoiceInfos.measure("late", ByteArray(4))
        assertNull("a measure outlived clear()", VoiceInfos.cached("late"))
    }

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
    fun reset_and_the_locked_background_purge_the_voice() {
        val app = MainSourceTree.file("MinApp.kt").readText()
        val reset = body(app, Regex("""\bfun\s+resetNode\s*\(\s*\)"""))
        val onStop = body(app, Regex("""\boverride\s+fun\s+onStop\s*\(\s*owner\s*:"""))
        assertTrue("resetNode not found — the probe is broken", reset != null)
        assertTrue("ON_STOP observer not found — the probe is broken", onStop != null)
        // resetNode is the one step logout, restore and its rollback all take.
        assertTrue("resetNode keeps the voice", reset!!.contains("purgeVoice("))
        assertTrue("ON_STOP keeps the voice", onStop!!.contains("purgeVoice("))
        assertTrue("ON_STOP purges only behind the app lock", onStop.contains("isEnabled()"))
    }
}
