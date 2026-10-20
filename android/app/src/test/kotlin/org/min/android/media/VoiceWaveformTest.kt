// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-415 (wave variant A): the receiver draws the waveform from the PCM it
 * decodes itself; nothing about it travels on the wire. These are the
 * arithmetic halves of that path — the decoder itself is Android-only.
 */
class VoiceWaveformTest {

    @Test
    fun silence_then_a_loud_half_gives_empty_then_full_bars() {
        val collector = PeakCollector(blockFrames = 100, channels = 1)
        collector.add(ShortArray(1_000))
        collector.add(ShortArray(1_000) { if (it % 2 == 0) 16_000 else -16_000 })
        val wave = collector.wave(points = 10)
        assertEquals(2_000L, collector.frames)
        assertArrayEquals(
            floatArrayOf(0f, 0f, 0f, 0f, 0f, 1f, 1f, 1f, 1f, 1f),
            wave,
            1e-6f,
        )
    }

    @Test
    fun the_loudest_block_sets_the_scale() {
        val collector = PeakCollector(blockFrames = 10, channels = 1)
        collector.add(ShortArray(10) { 8_000 })
        collector.add(ShortArray(10) { 16_000 })
        assertArrayEquals(floatArrayOf(0.5f, 1f), collector.wave(points = 2), 1e-6f)
    }

    @Test
    fun stereo_counts_frames_not_samples() {
        val collector = PeakCollector(blockFrames = 50, channels = 2)
        // 100 frames of two samples; the right channel carries the peak.
        collector.add(ShortArray(200) { if (it % 2 == 1) -20_000 else 0 })
        assertEquals(100L, collector.frames)
        assertArrayEquals(floatArrayOf(1f, 1f), collector.wave(points = 2), 1e-6f)
    }

    @Test
    fun a_count_argument_limits_how_much_of_the_buffer_is_read() {
        val collector = PeakCollector(blockFrames = 4, channels = 1)
        collector.add(ShortArray(8) { if (it < 4) 1_000 else 30_000 }, count = 4)
        assertEquals(4L, collector.frames)
        assertArrayEquals(floatArrayOf(1f), collector.wave(points = 1), 1e-6f)
    }

    @Test
    fun all_silence_is_a_flat_wave_and_no_pcm_is_no_wave() {
        val silent = PeakCollector(blockFrames = 10, channels = 1)
        silent.add(ShortArray(100))
        assertArrayEquals(FloatArray(4), silent.wave(points = 4), 0f)
        assertEquals(null, PeakCollector(blockFrames = 10, channels = 1).wave(points = 4))
    }

    @Test
    fun pooling_takes_the_max_of_each_bucket_and_stretches_a_short_wave() {
        assertArrayEquals(
            floatArrayOf(0.5f, 1f),
            poolMax(floatArrayOf(0.1f, 0.5f, 1f, 0.2f), 2),
            0f,
        )
        assertArrayEquals(
            floatArrayOf(0.1f, 0.1f, 0.9f, 0.9f),
            poolMax(floatArrayOf(0.1f, 0.9f), 4),
            0f,
        )
        assertEquals(0, poolMax(floatArrayOf(0.3f), 0).size)
    }
}
