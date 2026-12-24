// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.media.MediaCodec
import android.media.MediaDataSource
import android.media.MediaExtractor
import android.media.MediaFormat
import java.nio.ByteOrder
import java.security.MessageDigest
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import timber.log.Timber

/**
 * `VOICE-NOTE-PLAINTEXT-SURVIVES-IN-CACHE`: how many bytes to hand to the buffer
 * of `MediaDataSource` when reading from position [position]. `-1` — end of stream
 * (the `MediaDataSource.readAt` contract).
 *
 * As a separate function, not the body of an anonymous class: `MediaDataSource` itself is
 * an Android class, plain JVM will not create it, while the bounds arithmetic is checked.
 * An error here is silent — the decoder simply reads nothing.
 */
internal fun voiceReadAt(
    data: ByteArray,
    position: Long,
    buffer: ByteArray,
    offset: Int,
    size: Int,
): Int {
    if (position < 0 || position >= data.size) return -1
    if (size <= 0) return 0
    val available = (data.size - position).coerceAtMost(size.toLong()).toInt()
    val n = available.coerceAtMost(buffer.size - offset)
    if (n <= 0) return 0
    System.arraycopy(data, position.toInt(), buffer, offset, n)
    return n
}

/** A media source straight from memory — the decrypted body never touches disk. */
private class ByteArrayMediaSource(private val data: ByteArray) : MediaDataSource() {
    override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int =
        voiceReadAt(data, position, buffer, offset, size)

    override fun getSize(): Long = data.size.toLong()

    override fun close() = Unit
}

/**
 * What the receiver measured of a voice note (TASK-415, wave variant A):
 * [durationMs] is `0` and [wave] is `null` when the clip did not decode. A
 * clip given up on for time keeps the length its file names, without a wave.
 */
class VoiceInfo(val key: String, val durationMs: Long, val wave: FloatArray?)

/**
 * The name of a clip by its content: the same voice from a live event and
 * from history gets one key. Kept in memory only — on disk a content hash
 * would be the fingerprint `VOICE-NOTE-PLAINTEXT-SURVIVES-IN-CACHE` removed.
 */
fun voiceKey(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes)
        .take(KEY_BYTES)
        .joinToString("") { "%02x".format(it) }

private const val KEY_BYTES = 16

/**
 * The receiver's measures of the voices seen in this process. In memory, not
 * in the store: a persisted wave needs either a store column (migration +
 * FFI) or a sealed file of its own, and a decode on first sight costs a
 * fraction of a second off the main thread.
 */
object VoiceInfos {
    private const val CAPACITY = 128
    private val cache = object : LinkedHashMap<String, VoiceInfo>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, VoiceInfo>) =
            size > CAPACITY
    }

    @Synchronized
    fun cached(key: String): VoiceInfo? = cache[key]

    @Synchronized
    fun remember(info: VoiceInfo) {
        cache[info.key] = info
    }

    internal var analyzer: (String, ByteArray) -> VoiceInfo = VoiceAnalyzer::analyze

    /** One decode at a time: every bubble on screen asks at once, zero-click. */
    private val gate = Mutex()

    /** Bumped by [clear]: a decode that started before it is not kept. */
    private var generation = 0L

    /** Forgets every measure — on logout, restore and the DEK lock. */
    @Synchronized
    fun clear() {
        cache.clear()
        generation++
    }

    @Synchronized
    private fun rememberIf(started: Long, info: VoiceInfo) {
        if (started == generation) cache[info.key] = info
    }

    /** The cached measure of [key], or one decode of [bytes] off the main thread. */
    suspend fun measure(key: String, bytes: ByteArray): VoiceInfo =
        withContext(Dispatchers.Default) {
            gate.withLock {
                cached(key) ?: run {
                    val started = synchronized(this@VoiceInfos) { generation }
                    analyzer(key, bytes).also { rememberIf(started, it) }
                }
            }
        }
}

/**
 * Decodes a voice note to PCM with the platform codec (Opus in Ogg, AAC in
 * MP4 — what `VoiceRecorder` writes) and measures its length and wave.
 */
internal object VoiceAnalyzer {
    private const val TIMEOUT_US = 10_000L

    /** Blocks of 10 ms: one wave value per block before pooling. */
    private const val BLOCKS_PER_SECOND = 100

    /** Empty polls after the last input before the decoder is given up on (~0.5 s). */
    private const val MAX_IDLE_POLLS = 50

    /** The longest voice in 10 ms blocks — the peak buffer's ceiling. */
    private const val MAX_BLOCKS = (VOICE_MAX_DURATION_MS * BLOCKS_PER_SECOND / 1000).toInt()

    private const val NANOS_PER_MS = 1_000_000L

    private val PLAUSIBLE_RATES = 8_000..192_000
    private val PLAUSIBLE_CHANNELS = 1..8

    /** A format a voice note can have; anything else is not decoded at all. */
    fun plausible(rate: Int, channels: Int): Boolean =
        rate in PLAUSIBLE_RATES && channels in PLAUSIBLE_CHANNELS

    fun analyze(key: String, bytes: ByteArray): VoiceInfo =
        runCatching { decode(key, bytes) }
            .onFailure { Timber.w(it, "voice note cannot be measured") }
            .getOrNull() ?: VoiceInfo(key, 0, null)

    private fun decode(key: String, bytes: ByteArray): VoiceInfo? {
        val extractor = MediaExtractor()
        var codec: MediaCodec? = null
        try {
            extractor.setDataSource(ByteArrayMediaSource(bytes))
            val track = (0 until extractor.trackCount).firstOrNull {
                extractor.getTrackFormat(it).getString(MediaFormat.KEY_MIME)?.startsWith("audio/") == true
            } ?: return null
            extractor.selectTrack(track)
            val format = extractor.getTrackFormat(track)
            val mime = format.getString(MediaFormat.KEY_MIME) ?: return null
            val dec = MediaCodec.createDecoderByType(mime).also { codec = it }
            dec.configure(format, null, null, 0)
            dec.start()
            return drain(key, extractor, dec, format)
        } finally {
            runCatching { codec?.stop() }
            runCatching { codec?.release() }
            extractor.release()
        }
    }

    private fun drain(key: String, extractor: MediaExtractor, dec: MediaCodec, input: MediaFormat): VoiceInfo {
        val none = VoiceInfo(key, 0, null)
        var rate = input.getInteger(MediaFormat.KEY_SAMPLE_RATE)
        var channels = input.getInteger(MediaFormat.KEY_CHANNEL_COUNT)
        if (!plausible(rate, channels)) return none
        val budget = DecodeBudget(DecodeBudget.maxFramesAt(rate), VOICE_ANALYSIS_GRACE_MS, rate) {
            System.nanoTime() / NANOS_PER_MS
        }
        val named = if (input.containsKey(MediaFormat.KEY_DURATION)) input.getLong(MediaFormat.KEY_DURATION) else null
        var collector: PeakCollector? = null
        val info = MediaCodec.BufferInfo()
        var inputDone = false
        var pcm = ShortArray(0)
        var idle = 0
        while (idle < MAX_IDLE_POLLS) {
            // A clip that claims hours of audio or decodes forever ends without a wave.
            if (budget.exhausted(collector?.frames ?: 0)) {
                Timber.w("voice given up on: decoded_ms=%d took_ms=%d", (collector?.frames ?: 0) * 1000 / rate, budget.spentMs)
                return VoiceInfo(key, namedDurationMs(named), null)
            }
            // TASK-882: every free input buffer at once, or the decoder idles
            // between packets of 20 ms while this thread waits for each.
            while (!inputDone) {
                val inIx = dec.dequeueInputBuffer(0)
                if (inIx < 0) break
                val buf = checkNotNull(dec.getInputBuffer(inIx))
                val n = extractor.readSampleData(buf, 0)
                if (n < 0) {
                    dec.queueInputBuffer(inIx, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM)
                    inputDone = true
                } else {
                    dec.queueInputBuffer(inIx, 0, n, extractor.sampleTime, 0)
                    extractor.advance()
                }
            }
            val outIx = dec.dequeueOutputBuffer(info, TIMEOUT_US)
            if (outIx == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                val out = dec.outputFormat
                rate = out.getInteger(MediaFormat.KEY_SAMPLE_RATE)
                channels = out.getInteger(MediaFormat.KEY_CHANNEL_COUNT)
                if (!plausible(rate, channels)) return none
                continue
            }
            if (outIx < 0) {
                // A decoder that never signals the end must not hold the thread.
                if (inputDone) idle++
                continue
            }
            idle = 0
            val out = checkNotNull(dec.getOutputBuffer(outIx))
            out.position(info.offset)
            out.limit(info.offset + info.size)
            val shorts = out.order(ByteOrder.nativeOrder()).asShortBuffer()
            val count = shorts.remaining()
            if (pcm.size < count) pcm = ShortArray(count)
            shorts.get(pcm, 0, count)
            val sink = collector ?: PeakCollector(
                blockFrames = (rate / BLOCKS_PER_SECOND).coerceAtLeast(1),
                channels = channels,
                maxBlocks = MAX_BLOCKS,
            ).also { collector = it }
            sink.add(pcm, count)
            dec.releaseOutputBuffer(outIx, false)
            if (sink.overflowed) return none
            if (info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0) break
        }
        val sink = collector ?: return none
        val wave = sink.wave(VOICE_WAVE_POINTS) ?: return none
        val lengthMs = sink.frames * 1000 / rate
        Timber.d("voice measured: length_ms=%d took_ms=%d", lengthMs, budget.spentMs)
        return VoiceInfo(key, lengthMs, wave)
    }
}
