// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.media.MediaDataSource
import android.media.MediaMetadataRetriever
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import timber.log.Timber

/**
 * TASK-663: the time of the frame shown over the seek bar for the thumb at
 * [fraction] of a video [durationMs] long; `null` while the length is unknown.
 *
 * The thumb's time is rounded down to a slot ([seekFrameSlotMs]), so a drag
 * asks for at most [SeekFrames.MAX_FRAMES] different frames and a small move
 * reuses the frame already decoded. The frame is never after the thumb and
 * never more than one slot before it.
 */
fun seekFrameTimeMs(fraction: Float, durationMs: Long): Long? {
    if (durationMs <= 0) return null
    val slot = seekFrameSlotMs(durationMs)
    val thumbMs = (fraction.coerceIn(0f, 1f) * durationMs).toLong().coerceAtMost(durationMs - 1)
    return thumbMs / slot * slot
}

/** The width of one slot: the length over [SeekFrames.MAX_FRAMES], at least [SeekFrames.MIN_SLOT_MS]. */
internal fun seekFrameSlotMs(durationMs: Long): Long =
    maxOf(SeekFrames.MIN_SLOT_MS, (durationMs + SeekFrames.MAX_FRAMES - 1) / SeekFrames.MAX_FRAMES)

/**
 * TASK-663: frames of one open video for the seek bar, decoded on the
 * device from the sealed file and kept in memory only.
 *
 * - The retriever reads through [fetch], the same core read by range the
 *   player uses ([SealedFileDataSource]); no plaintext copy goes to disk.
 * - The cost is bounded: at most [MAX_FRAMES] frames, each at most
 *   [FRAME_EDGE] px on its longer side — 160 × 90 × 4 B ≈ 58 kB, so ≤ 3.5 MB
 *   for a video; one decode at a time, the nearest key frame
 *   (`OPTION_CLOSEST_SYNC`), so a frame costs one key frame's decode, not
 *   the frames between. The time each decode took goes to the log
 *   (`seek frame … ms`), without the file.
 * - [release] (the video closes; the app lock and logout purge the viewer,
 *   [MediaViewer.purge]) erases every frame's pixels in place, so a frame
 *   still held by the screen shows nothing, and closes the retriever.
 *
 * [frameAt] may be called from the main thread; the work runs on its own
 * single worker.
 */
class SeekFrames(
    private val size: Long,
    private val fetch: (offset: Long, len: Int) -> ByteArray,
) {
    private val worker = Dispatchers.IO.limitedParallelism(1)
    private val scope = CoroutineScope(SupervisorJob() + worker)

    /** Keyed by the slot's time; never more than [MAX_FRAMES], so nothing is evicted. */
    private val frames = HashMap<Long, Bitmap>()
    private var released = false

    /** Touched only on [worker]. */
    private var retriever: MediaMetadataRetriever? = null
    private var source: SealedMediaDataSource? = null
    private var broken = false

    /** The frame nearest before [atMs] (a time from [seekFrameTimeMs]); `null` if the video gives none. */
    suspend fun frameAt(atMs: Long): Bitmap? {
        cached(atMs)?.let { return it }
        // A drag that moved on cancels the wait: only the newest slot is decoded.
        return withContext(worker) {
            cached(atMs) ?: decode(atMs)?.let { keep(atMs, it) }
        }
    }

    /** Erase every frame and close the retriever: the video is closed or purged. */
    fun release() {
        synchronized(this) {
            released = true
            frames.values.forEach { it.eraseColor(0) }
            frames.clear()
        }
        scope.launch {
            runCatching { retriever?.release() }
            source?.close()
            retriever = null
            source = null
        }
    }

    @Synchronized
    private fun cached(atMs: Long): Bitmap? = if (released) null else frames[atMs]

    /** Keep [frame] unless the video was released meanwhile; then it is erased instead. */
    @Synchronized
    private fun keep(atMs: Long, frame: Bitmap): Bitmap? {
        if (released || frames.size >= MAX_FRAMES) {
            frame.eraseColor(0)
            return null
        }
        frames[atMs] = frame
        return frame
    }

    private fun decode(atMs: Long): Bitmap? {
        if (broken || synchronized(this) { released }) return null
        val started = SystemClock.elapsedRealtime()
        val frame = runCatching {
            val mmr = retriever ?: open()
            mmr.getScaledFrameAtTime(atMs * 1000, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, FRAME_EDGE, FRAME_EDGE)
        }.onFailure {
            broken = true
            Timber.w(it, "seek frame decode failed")
        }.getOrNull() ?: return null
        Timber.d("seek frame %d ms", SystemClock.elapsedRealtime() - started)
        // Mutable, so release can erase it in place: recycle() would crash a draw still holding it.
        return if (frame.isMutable) {
            frame
        } else {
            frame.copy(Bitmap.Config.ARGB_8888, true).also { frame.recycle() }
        }
    }

    private fun open(): MediaMetadataRetriever {
        val src = SealedMediaDataSource(size, fetch)
        source = src
        return MediaMetadataRetriever().also {
            retriever = it
            it.setDataSource(src)
        }
    }

    companion object {
        /** Frames per video: the epic's 50–100, the lower half (memory over smoothness). */
        const val MAX_FRAMES = 60

        /** A short clip gets no more than one frame a second: key frames are rarely closer. */
        const val MIN_SLOT_MS = 1_000L

        /** The longer side of a decoded frame, px; the preview on screen is smaller. */
        const val FRAME_EDGE = 160
    }
}

/**
 * The sealed file as the retriever reads it, a block at a time from the
 * core ([BlockReader]); nothing is written. The retriever may read from a
 * thread of its own, so reads are serialised.
 */
internal class SealedMediaDataSource(
    private val length: Long,
    fetch: (offset: Long, len: Int) -> ByteArray,
) : MediaDataSource() {
    private val blocks = BlockReader(length, SealedFileDataSource.BLOCK_LEN, fetch)

    @Synchronized
    override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
        if (size == 0) return 0
        if (position >= length) return END_OF_STREAM
        val n = blocks.read(position, size, buffer, offset)
        return if (n == 0) END_OF_STREAM else n
    }

    override fun getSize(): Long = length

    @Synchronized
    override fun close() {
        blocks.release()
    }

    private companion object {
        const val END_OF_STREAM = -1
    }
}
