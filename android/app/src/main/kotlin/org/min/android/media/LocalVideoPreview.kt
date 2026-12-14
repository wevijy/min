// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.media.MediaDataSource
import android.media.MediaMetadataRetriever
import android.os.SystemClock
import android.util.LruCache
import java.io.IOException
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.withTimeoutOrNull
import timber.log.Timber
import uniffi.min_ffi.FilePreview

/*
 * TASK-634: the receiver builds the preview of a video a peer sent without
 * one (the CLI's `/file`), from the downloaded file and without a tap. The
 * file is untrusted, so the parse is fenced in (security review 2026-12-09):
 *
 * - only a file of at most [LOCAL_PREVIEW_MAX_FILE_BYTES] that starts like a
 *   container a phone sends ([isVideoContainer]) reaches the retriever;
 * - every read fails after [LOCAL_PREVIEW_TIMEOUT_MS] ([DeadlineDataSource]),
 *   and a watchdog releases the retriever then ([underWatchdog]);
 * - one parse at a time ([LocalPreviewParses]); a file that failed is not
 *   parsed again in this process ([LocalVideoPreviews]);
 * - a parse that never returns poisons local previews until the next purge:
 *   the feed keeps working, the bubbles just have no frames (fails closed).
 *
 * Why no process of our own. The parse does not run in the app:
 * `MediaMetadataRetriever` is a client of the `media.player` service — its
 * native constructor calls `getService()` (`waitForService("media.player")`)
 * and `service->createMetadataRetriever()`, and `setDataSource` hands the
 * source over as an `IDataSource` (AOSP `frameworks/av/media/libmedia/
 * mediametadataretriever.cpp`, read 2026-12-09). Since Android 7.0 the
 * extractors run in their own least-privileged process restricted by SELinux
 * and seccomp, and read the data through Binder calls rather than holding
 * it (source.android.com, "Media framework hardening"). What runs here is
 * [MediaDataSource.readAt] answering those calls, which is why the deadline
 * sits there.
 *
 * What the watchdog can and cannot do. Java `release()` takes `sLock` and
 * clears the native pointer, while `getFrameAtTime` holds its own strong
 * reference (`sp<MediaMetadataRetriever> retriever = getRetriever(...)`)
 * and takes no `sLock` (AOSP `frameworks/base/media/jni/
 * android_media_MediaMetadataRetriever.cpp`, read 2026-12-09). In libmedia
 * `getFrameAtTime` holds the object's `mLock`, which `disconnect` takes too.
 * So a release does not cut a call in flight: it makes every later call
 * fail ("No retriever available"), and the remote retriever is let go when
 * the call in flight returns. A parse that spins without reading is bounded
 * only on our side, by the caller no longer waiting ([LocalPreviewParses]).
 */

/** The largest downloaded file the receiver parses for a preview. */
internal const val LOCAL_PREVIEW_MAX_FILE_BYTES = 1L shl 30

/** How long one parse may take: reads fail after it, the retriever is released, the bubble stops waiting. */
internal const val LOCAL_PREVIEW_TIMEOUT_MS = 5_000L

/** Parses of downloaded files at a time. */
internal const val LOCAL_PREVIEW_PARSES = 1

/**
 * How long past [LOCAL_PREVIEW_TIMEOUT_MS] (when the watchdog has released
 * the retriever) a parse may still run before it counts as hung.
 */
internal const val LOCAL_PREVIEW_HUNG_GRACE_MS = 10_000L

/**
 * TASK-759: the widest frame a bubble asks for; 200 dp at the densest
 * screens (xxxhdpi, 4 px per dp) is 800.
 */
internal const val LOCAL_FRAME_MAX_EDGE_PX = 1024

/**
 * TASK-759: the memory the kept frames take: a 16:9 frame 525 px wide
 * (the emulator's tile) is about 0.6 MiB, so a screen of video bubbles
 * and the ones just scrolled past.
 */
private const val LOCAL_FRAMES_MAX_BYTES = 16 * 1024 * 1024

/** Videos whose built preview is kept: a long chat's worth. */
private const val LOCAL_PREVIEWS_MAX = 64

/**
 * TASK-634: previews built on this device, by file id, for the life of the
 * process: a bubble scrolled back into view does not decode the video
 * again. About 1 KB each. A file whose build gave nothing (not a video,
 * broken, timed out) is remembered too and not parsed again. Logout and
 * restore clear both with the rest of the open media.
 */
object LocalVideoPreviews {
    private val cache = LruCache<String, FilePreview>(LOCAL_PREVIEWS_MAX)

    /** Files whose build gave nothing. Guarded by this. */
    private val failed = HashSet<String>()

    /** Counts the purges, so a build that spans one is dropped. Guarded by this. */
    private var generation = 0L

    fun get(fileIdHex: String): FilePreview? = cache.get(fileIdHex)

    @Synchronized
    fun clear() {
        generation++
        cache.evictAll()
        failed.clear()
        LocalVideoFrames.clear()
        LocalPreviewParses.reset()
    }

    /**
     * The kept preview of [fileIdHex], or the one [build] gives, kept; a
     * file whose build gave nothing gets `null` without another build. A
     * purge ([clear]) while [build] runs means the account it was built for
     * is gone: what it gave is neither kept nor shown.
     */
    suspend fun getOrBuild(fileIdHex: String, build: suspend () -> FilePreview?): FilePreview? {
        get(fileIdHex)?.let { return it }
        val started = synchronized(this) {
            if (fileIdHex in failed) return null
            generation
        }
        val preview = build()
        synchronized(this) {
            if (generation != started) return null
            if (preview == null) failed += fileIdHex else cache.put(fileIdHex, preview)
        }
        return preview
    }
}

/** TASK-759: what building a bubble's frame gave. */
sealed interface FrameBuild {
    /** The frame; it is kept. */
    data class Built(val frame: Bitmap) : FrameBuild

    /** The file gave none (no video, broken, timed out): not parsed again. */
    data object Failed : FrameBuild

    /** No parse ran (another held the turn, parses are off): asked again next time. */
    data object NotNow : FrameBuild
}

/**
 * TASK-759: the frames downloaded videos' bubbles draw, by file and width,
 * for the life of the process, within [LOCAL_FRAMES_MAX_BYTES]: a bubble
 * scrolled back into view does not parse the video again. A file whose
 * build failed is remembered and not parsed again. The purge
 * ([LocalVideoPreviews.clear]) drops them with the previews.
 */
object LocalVideoFrames {
    private val cache = object : LruCache<String, Bitmap>(LOCAL_FRAMES_MAX_BYTES) {
        override fun sizeOf(key: String, value: Bitmap) = value.allocationByteCount
    }

    /** Files whose build failed. Guarded by this. */
    private val failed = HashSet<String>()

    /** Counts the purges, so a build that spans one is dropped. Guarded by this. */
    private var generation = 0L

    @Synchronized
    internal fun clear() {
        generation++
        cache.evictAll()
        failed.clear()
    }

    /**
     * The kept frame of [fileIdHex] at [edgePx], or the one [build] gives,
     * kept. A purge while [build] runs means the account it was built for
     * is gone: what it gave is neither kept nor shown.
     */
    suspend fun getOrBuild(fileIdHex: String, edgePx: Int, build: suspend () -> FrameBuild): Bitmap? {
        val key = "$fileIdHex@$edgePx"
        cache.get(key)?.let { return it }
        val started = synchronized(this) {
            if (fileIdHex in failed) return null
            generation
        }
        val result = build()
        synchronized(this) {
            if (generation != started) return null
            when (result) {
                is FrameBuild.Built -> cache.put(key, result.frame)
                FrameBuild.Failed -> failed += fileIdHex
                FrameBuild.NotNow -> Unit
            }
        }
        return (result as? FrameBuild.Built)?.frame
    }
}

/**
 * TASK-634: one parse at a time ([LOCAL_PREVIEW_PARSES]). The permit is
 * held until the parse itself ends, not its waiter: a parse the bubble
 * stopped waiting for after [LOCAL_PREVIEW_TIMEOUT_MS] still holds the next
 * one back, so parses that run on do not pile up. A request that gets no
 * permit within its time gets no preview, and leaves nothing waiting.
 *
 * A parse still running [LOCAL_PREVIEW_HUNG_GRACE_MS] after its time is
 * hung in the media server: its permit may never come back. It poisons
 * local previews until [reset] (the purge, [LocalVideoPreviews.clear]):
 * nothing more is parsed, and the bubbles show the tile without a frame.
 */
internal object LocalPreviewParses {
    private val permits = Semaphore(LOCAL_PREVIEW_PARSES)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile
    private var poisoned = false

    /** Permits free now; a test waits on it for a parse to end. */
    internal val freePermits: Int get() = permits.availablePermits

    /** The purge lifts the poison; a parse still hung poisons again when its time is up. */
    fun reset() {
        poisoned = false
    }

    /** [parse]'s answer, or `null` when it failed, did not end in [timeoutMs], got no permit, or parses are poisoned. */
    suspend fun <T : Any> run(
        timeoutMs: Long = LOCAL_PREVIEW_TIMEOUT_MS,
        graceMs: Long = LOCAL_PREVIEW_HUNG_GRACE_MS,
        parse: () -> T?,
    ): T? {
        if (poisoned) return null
        // A timeout may land right after the permit is taken: the flag, not the result, says whether it was.
        var acquired = false
        withTimeoutOrNull(timeoutMs) {
            permits.acquire()
            acquired = true
        }
        if (!acquired) return null
        if (poisoned) {
            permits.release()
            return null
        }
        val job = scope.async {
            try {
                runCatching(parse).onFailure { Timber.w(it, "local video preview failed") }.getOrNull()
            } finally {
                permits.release()
            }
        }
        val hung = scope.launch {
            delay(timeoutMs + graceMs)
            poisoned = true
            Timber.w("local video preview parse hung; frames off until the next purge")
        }
        job.invokeOnCompletion { hung.cancel() }
        return withTimeoutOrNull(timeoutMs) { job.await() }
    }
}

/**
 * TASK-634: the preview of a downloaded file, by [retrieve]. The file came
 * from a peer and is parsed without a tap, so [retrieve] gets only a file
 * that is not empty, at most [LOCAL_PREVIEW_MAX_FILE_BYTES], and starts like
 * a container a phone sends ([isVideoContainer]): an extension or a type
 * saying "video" is not enough. It reads through a [DeadlineDataSource].
 */
internal fun localVideoPreview(
    video: PlayableVideo,
    capBytes: Int,
    retrieve: (MediaDataSource, Int) -> FilePreview? = ::retrieveUnderWatchdog,
    now: () -> Long = SystemClock::elapsedRealtime,
): FilePreview? = fencedSource(video, now)?.use { retrieve(it, capBytes) }

/**
 * TASK-759: the frame a downloaded video's bubble draws, [edgePx] wide
 * (at most [LOCAL_FRAME_MAX_EDGE_PX]), behind the same fence as
 * [localVideoPreview]: the file is as untrusted here as there.
 */
internal fun localVideoFrame(
    video: PlayableVideo,
    edgePx: Int,
    retrieve: (MediaDataSource, Int) -> Bitmap? = ::retrieveFrameUnderWatchdog,
    now: () -> Long = SystemClock::elapsedRealtime,
): Bitmap? = fencedSource(video, now)?.use { retrieve(it, edgePx.coerceIn(1, LOCAL_FRAME_MAX_EDGE_PX)) }

/**
 * The file as the retriever may read it: not empty, at most
 * [LOCAL_PREVIEW_MAX_FILE_BYTES], starting like a container a phone sends,
 * every read failing after [LOCAL_PREVIEW_TIMEOUT_MS]; `null` otherwise.
 */
private fun fencedSource(video: PlayableVideo, now: () -> Long): DeadlineDataSource? {
    if (video.size <= 0 || video.size > LOCAL_PREVIEW_MAX_FILE_BYTES) return null
    val head = video.fetch(0, minOf(video.size, CONTAINER_HEAD_BYTES.toLong()).toInt())
    if (!isVideoContainer(head)) return null
    val deadline = now() + LOCAL_PREVIEW_TIMEOUT_MS
    return DeadlineDataSource(SealedMediaDataSource(video.size, video.fetch), deadline, now)
}

/** The retriever over [source], released by the watchdog at the deadline. */
private fun retrieveUnderWatchdog(source: MediaDataSource, capBytes: Int): FilePreview? =
    underRetriever(source) { previewFrom(it, capBytes) }

/** TASK-759: the same for the bubble's frame. */
private fun retrieveFrameUnderWatchdog(source: MediaDataSource, edgePx: Int): Bitmap? =
    underRetriever(source) { frameFrom(it, edgePx) }

private fun <T> underRetriever(source: MediaDataSource, read: (MediaMetadataRetriever) -> T): T {
    val mmr = MediaMetadataRetriever()
    try {
        return underWatchdog(LOCAL_PREVIEW_TIMEOUT_MS, release = mmr::release) {
            mmr.setDataSource(source)
            read(mmr)
        }
    } finally {
        mmr.release()
    }
}

/**
 * TASK-634: [block], with [release] called from another thread if it has
 * not ended in [timeoutMs].
 */
internal fun <T> underWatchdog(timeoutMs: Long, release: () -> Unit, block: () -> T): T {
    val dog = watchdog.schedule(
        { runCatching(release).onFailure { Timber.w(it, "video preview watchdog release failed") } },
        timeoutMs,
        TimeUnit.MILLISECONDS,
    )
    try {
        return block()
    } finally {
        dog.cancel(false)
    }
}

private val watchdog: ScheduledExecutorService by lazy {
    Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "video-preview-watchdog").apply { isDaemon = true } }
}

/**
 * TASK-634: a source whose every read fails after [deadline] ([now]), the
 * reads of an already fetched block too: the retriever cannot keep reading
 * a file past its time.
 */
internal class DeadlineDataSource(
    private val inner: MediaDataSource,
    private val deadline: Long,
    private val now: () -> Long,
) : MediaDataSource() {
    override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
        if (now() > deadline) throw IOException("video preview read past its deadline")
        return inner.readAt(position, buffer, offset, size)
    }

    override fun getSize(): Long = inner.size

    override fun close() = inner.close()
}

/**
 * TASK-634: [head] starts a container a phone sends a video in: ISO BMFF
 * (MP4, M4V, MOV, 3GP) with its `ftyp` box first, or EBML (WebM, MKV).
 * Together they hold every extension of [isVideoFile].
 */
internal fun isVideoContainer(head: ByteArray): Boolean =
    head.startsWithAt(FTYP_OFFSET, FTYP) || head.startsWithAt(0, EBML_MAGIC)

private fun ByteArray.startsWithAt(at: Int, magic: ByteArray): Boolean =
    size >= at + magic.size && magic.indices.all { this[at + it] == magic[it] }

/** The first box of an ISO BMFF file is `ftyp`; its type follows the 4-byte size. */
private const val FTYP_OFFSET = 4

/** `ftyp`, as bytes. */
private val FTYP = byteArrayOf(0x66, 0x74, 0x79, 0x70)

/** The EBML header ID that opens a Matroska or WebM file. */
private val EBML_MAGIC = byteArrayOf(0x1A, 0x45, 0xDF.toByte(), 0xA3.toByte())

/** Bytes read to tell the container: the `ftyp` type ends at 8. */
private const val CONTAINER_HEAD_BYTES = 8
