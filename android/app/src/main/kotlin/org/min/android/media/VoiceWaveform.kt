// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import kotlin.math.abs

/** How many points of a voice's wave are kept; the bubble pools them to its bar count. */
const val VOICE_WAVE_POINTS = 64

/**
 * TASK-415 (wave variant A): the loudness of a voice, gathered from the PCM
 * the receiver decodes itself — nothing about the wave travels on the wire.
 *
 * It keeps the peak of every block of [blockFrames] frames of interleaved
 * PCM-16 with [channels] channels, so a clip costs one float per block, not
 * the samples — and at most [maxBlocks] of them: the clip arrived from the
 * network and is decoded with no tap (TASK-415 security review), so a clip
 * past the ceiling stops being collected and ends without a wave.
 */
class PeakCollector(
    private val blockFrames: Int,
    private val channels: Int,
    private val maxBlocks: Int = Int.MAX_VALUE,
) {
    /** More blocks came than [maxBlocks]: the clip gets no wave. */
    var overflowed: Boolean = false
        private set
    private var peaks = FloatArray(256)
    private var blocks = 0
    private var blockPeak = 0
    private var samplesInBlock = 0
    private val samplesPerBlock = blockFrames * channels
    private var samples = 0L

    /** Frames seen so far — the length of the clip in samples per channel. */
    val frames: Long get() = samples / channels

    /** Takes the first [count] samples of [pcm]. */
    fun add(pcm: ShortArray, count: Int = pcm.size) {
        if (overflowed) return
        for (i in 0 until count.coerceAtMost(pcm.size)) {
            val level = abs(pcm[i].toInt())
            if (level > blockPeak) blockPeak = level
            if (++samplesInBlock == samplesPerBlock) closeBlock()
        }
        samples += count.coerceAtMost(pcm.size)
    }

    /**
     * The wave in [points] values in `0..1`, scaled by the loudest block;
     * all zeros for silence, `null` when no PCM came at all.
     */
    fun wave(points: Int): FloatArray? {
        if (samplesInBlock > 0) closeBlock()
        if (overflowed || blocks == 0) return null
        val pooled = poolMax(peaks.copyOf(blocks), points)
        val top = pooled.maxOrNull() ?: 0f
        if (top <= 0f) return FloatArray(points)
        return FloatArray(points) { pooled[it] / top }
    }

    private fun closeBlock() {
        if (blocks >= maxBlocks) {
            overflowed = true
            return
        }
        if (blocks == peaks.size) peaks = peaks.copyOf(peaks.size * 2)
        peaks[blocks++] = blockPeak.toFloat()
        blockPeak = 0
        samplesInBlock = 0
    }
}

/**
 * [src] in [count] buckets, each the max of the values it covers; a source
 * shorter than [count] is stretched by repeating its values.
 */
fun poolMax(src: FloatArray, count: Int): FloatArray {
    if (count <= 0 || src.isEmpty()) return FloatArray(count.coerceAtLeast(0))
    return FloatArray(count) { i ->
        val from = (i.toLong() * src.size / count).toInt()
        val to = ((i + 1L) * src.size / count).toInt().coerceAtLeast(from + 1)
        var top = src[from]
        for (j in from + 1 until to) if (src[j] > top) top = src[j]
        top
    }
}

/**
 * The longest voice the receiver measures. It bounds the zero-click analysis
 * of a received clip, whoever recorded it — a longer one plays, but shows
 * the flat fallback bar instead of its wave. Our own recorder stops earlier,
 * at [VOICE_RECORD_LIMIT_MS].
 */
const val VOICE_MAX_DURATION_MS = 15 * 60 * 1000L

/**
 * TASK-415 (decided 2026-10-20): the longest voice note one records. At this
 * mark the recording stops by itself and goes out as on «Send».
 */
const val VOICE_RECORD_LIMIT_MS = 10 * 60 * 1000L

/** How long one clip's analysis may run before it has to show decoded audio for it. */
const val VOICE_ANALYSIS_GRACE_MS = 5_000L

/**
 * TASK-882: the slowest decode still worth waiting for, in seconds of audio
 * per second. A slow phone (Redmi Note 8 Pro) decodes above it; with a fixed
 * limit instead, its voices from about a minute on had no wave.
 */
const val VOICE_ANALYSIS_MIN_SPEED = 8

/**
 * How long one analysis may run whatever it decodes: the longest voice our
 * recorder makes, at [VOICE_ANALYSIS_MIN_SPEED], and some to spare. The clips
 * are measured one at a time, so a crafted one holds back the rest no longer.
 */
const val VOICE_ANALYSIS_LIMIT_MS = 90_000L

/**
 * When the decode of a received clip stops: past [VOICE_MAX_DURATION_MS] of
 * audio, past [VOICE_ANALYSIS_LIMIT_MS] by [nowMs], or past
 * [VOICE_ANALYSIS_GRACE_MS] with audio decoded slower than
 * [VOICE_ANALYSIS_MIN_SPEED]. A malformed clip that decodes forever or claims
 * hours of audio ends as "no wave".
 */
class DecodeBudget(private val nowMs: () -> Long) {
    private val startMs = nowMs()

    val spentMs: Long get() = nowMs() - startMs

    /** [decodedMs] — how much audio has come out of the decoder. */
    fun exhausted(decodedMs: Long): Boolean =
        decodedMs > VOICE_MAX_DURATION_MS ||
            spentMs > VOICE_ANALYSIS_LIMIT_MS ||
            spentMs > VOICE_ANALYSIS_GRACE_MS + decodedMs / VOICE_ANALYSIS_MIN_SPEED
}

/** The length a file names for itself, in ms; `0` when it names none or an impossible one. */
fun namedDurationMs(durationUs: Long?): Long =
    durationUs?.div(1000)?.takeIf { it in 1..VOICE_MAX_DURATION_MS } ?: 0
