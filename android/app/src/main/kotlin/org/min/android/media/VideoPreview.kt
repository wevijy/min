// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.content.Context
import android.graphics.Bitmap
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.util.LruCache
import androidx.core.graphics.scale
import timber.log.Timber
import uniffi.min_ffi.FilePreview
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.Locale

/**
 * TASK-335: what a video's bubble shows before the download — one frame,
 * a few dozen pixels on a side, and the length. It rides inside the file
 * reference, so the image is squeezed under the wire's cap ([capBytes],
 * `NodeApi.filePreviewMaxBytes()`), aiming at [PREVIEW_TARGET_BYTES].
 *
 * Lossy WebP; Android's encoder keeps a floor of ≈570 B at any size (see
 * [encodeAvatar]), which is why the target is not lower. The sizes the
 * device gives are logged: they are the measurement, not this KDoc.
 *
 * @return `null` when the video gives neither a frame nor a length.
 */
fun videoPreview(ctx: Context, uri: Uri, capBytes: Int): FilePreview? =
    videoPreview(capBytes) { setDataSource(ctx, uri) }

/**
 * TASK-634: the same preview for a video this device downloaded without
 * one: a sender that attaches none (the CLI's `/file`) leaves the bubble
 * to build it here. The retriever reads the sealed file by range
 * ([SealedMediaDataSource]), as the seek-bar frames do; nothing is written.
 */
fun videoPreview(video: PlayableVideo, capBytes: Int): FilePreview? =
    SealedMediaDataSource(video.size, video.fetch).use { src -> videoPreview(capBytes) { setDataSource(src) } }

/**
 * TASK-634: the preview of a downloaded file, by [retrieve] ([videoPreview]
 * on the device). The file came from a peer and is parsed without a tap, so
 * the retriever (a native media parser) gets only a file that is not empty,
 * at most [LOCAL_PREVIEW_MAX_FILE_BYTES], and starts like a container a
 * phone sends ([isVideoContainer]); an extension or a type saying "video"
 * is not enough. Its reads fail after [LOCAL_PREVIEW_TIMEOUT_MS] ([now]),
 * which ends a parse that runs on.
 */
internal fun localVideoPreview(
    video: PlayableVideo,
    capBytes: Int,
    retrieve: (PlayableVideo, Int) -> FilePreview? = ::videoPreview,
    now: () -> Long = SystemClock::elapsedRealtime,
): FilePreview? {
    if (video.size <= 0 || video.size > LOCAL_PREVIEW_MAX_FILE_BYTES) return null
    val head = video.fetch(0, minOf(video.size, CONTAINER_HEAD_BYTES.toLong()).toInt())
    if (!isVideoContainer(head)) return null
    val deadline = now() + LOCAL_PREVIEW_TIMEOUT_MS
    val bounded = PlayableVideo(video.fileIdHex, video.mime, video.size) { offset, len ->
        if (now() > deadline) throw IOException("video preview read past its deadline")
        video.fetch(offset, len)
    }
    return retrieve(bounded, capBytes)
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

private fun videoPreview(capBytes: Int, open: MediaMetadataRetriever.() -> Unit): FilePreview? {
    val (durationMs, frame) = MediaMetadataRetriever().use { mmr ->
        mmr.open()
        val duration = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull() ?: 0L
        val atUs = minOf(FRAME_AT_MS, duration / 2) * 1000
        duration to mmr.getScaledFrameAtTime(
            atUs, MediaMetadataRetriever.OPTION_CLOSEST_SYNC, FRAME_DECODE_EDGE, FRAME_DECODE_EDGE,
        )
    }
    val image = frame?.let { encodePreview(it, capBytes) } ?: ByteArray(0)
    if (durationMs <= 0 && image.isEmpty()) return null
    return FilePreview(durationMs.coerceIn(0, UInt.MAX_VALUE.toLong()).toUInt(), image)
}

/** The first rung of [PREVIEW_LADDER] under the target; else the smallest under the cap. */
private fun encodePreview(frame: Bitmap, capBytes: Int): ByteArray? {
    var smallest: ByteArray? = null
    for ((edge, quality) in PREVIEW_LADDER) {
        val bytes = webp(scaleToEdge(frame, edge), quality)
        Timber.d("video preview webp %d px q%d -> %d B (cap %d)", edge, quality, bytes.size, capBytes)
        if (bytes.size <= minOf(capBytes, PREVIEW_TARGET_BYTES)) return bytes
        if (bytes.size <= capBytes && (smallest == null || bytes.size < smallest.size)) smallest = bytes
    }
    return smallest
}

private fun scaleToEdge(src: Bitmap, edge: Int): Bitmap {
    val longest = maxOf(src.width, src.height)
    if (longest <= edge) return src
    val w = maxOf(1, src.width * edge / longest)
    val h = maxOf(1, src.height * edge / longest)
    return src.scale(w, h)
}

private fun webp(bitmap: Bitmap, quality: Int): ByteArray {
    val out = ByteArrayOutputStream()
    val format = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        Bitmap.CompressFormat.WEBP_LOSSY
    } else {
        @Suppress("DEPRECATION")
        Bitmap.CompressFormat.WEBP
    }
    bitmap.compress(format, quality, out)
    return out.toByteArray()
}

/**
 * TASK-634: previews built on this device ([videoPreview] of a downloaded
 * file), by file id, for the life of the process: a bubble scrolled back
 * into view does not decode the video again. About 1 KB each; logout and
 * restore clear them with the rest of the open media.
 */
object LocalVideoPreviews {
    private val cache = LruCache<String, FilePreview>(LOCAL_PREVIEWS_MAX)

    /** Counts the purges, so a build that spans one is dropped. Guarded by this. */
    private var generation = 0L

    fun get(fileIdHex: String): FilePreview? = cache.get(fileIdHex)

    @Synchronized
    fun clear() {
        generation++
        cache.evictAll()
    }

    /**
     * The kept preview of [fileIdHex], or the one [build] gives, kept. A
     * purge ([clear]) while [build] runs means the account it was built for
     * is gone: the preview is neither kept nor shown.
     */
    suspend fun getOrBuild(fileIdHex: String, build: suspend () -> FilePreview?): FilePreview? {
        get(fileIdHex)?.let { return it }
        val started = synchronized(this) { generation }
        val preview = build() ?: return null
        synchronized(this) {
            if (generation != started) return null
            cache.put(fileIdHex, preview)
        }
        return preview
    }
}

/** The largest downloaded file the receiver parses for a preview. */
internal const val LOCAL_PREVIEW_MAX_FILE_BYTES = 1L shl 30

/** How long the retriever may read a downloaded file for its preview. */
internal const val LOCAL_PREVIEW_TIMEOUT_MS = 5_000L

/** Videos whose built preview is kept: a long chat's worth. */
private const val LOCAL_PREVIEWS_MAX = 64

/**
 * TASK-634: a video by its type, or by the extension of its name where a
 * sender named no video type (`application/octet-stream`, nothing).
 */
fun isVideoFile(name: String, mime: String): Boolean =
    mime.startsWith(VIDEO_MIME_PREFIX) ||
        name.substringAfterLast('.', missingDelimiterValue = "").lowercase(Locale.ROOT) in VIDEO_EXTENSIONS

private const val VIDEO_MIME_PREFIX = "video/"

/** The containers the CLI names a video by (`min-cli` `mime_for`). */
private val VIDEO_EXTENSIONS = setOf("mp4", "m4v", "webm", "mkv", "mov", "3gp")

/** "0:07", "12:34", "1:02:03" — a video's length in the bubble and the player. */
fun durationText(ms: Long): String {
    val secs = maxOf(0L, ms) / 1000
    val h = secs / 3600
    val m = (secs % 3600) / 60
    val s = secs % 60
    return if (h > 0) {
        String.format(Locale.ROOT, "%d:%02d:%02d", h, m, s)
    } else {
        String.format(Locale.ROOT, "%d:%02d", m, s)
    }
}

/** About 1 KB: the task's target for the preview inside the reference. */
private const val PREVIEW_TARGET_BYTES = 1024

/** The frame is taken a second in, or halfway through a shorter clip. */
private const val FRAME_AT_MS = 1000L

/** The retriever decodes the frame at most this large; the ladder shrinks it further. */
private const val FRAME_DECODE_EDGE = 160

/** Longest edge in pixels and WebP quality, tried in order. */
private val PREVIEW_LADDER = listOf(96 to 40, 80 to 30, 64 to 25, 48 to 20, 32 to 10)
