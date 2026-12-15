// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.content.Context
import android.graphics.Bitmap
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import androidx.core.graphics.scale
import timber.log.Timber
import uniffi.min_ffi.FilePreview
import java.io.ByteArrayOutputStream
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
    MediaMetadataRetriever().use { mmr ->
        mmr.setDataSource(ctx, uri)
        previewFrom(mmr, capBytes)
    }

/** The preview from [mmr], its source already set: the length, and a frame a second in. */
internal fun previewFrom(mmr: MediaMetadataRetriever, capBytes: Int): FilePreview? {
    val durationMs = durationOf(mmr)
    val frame = mmr.getScaledFrameAtTime(
        frameAtUs(durationMs), MediaMetadataRetriever.OPTION_CLOSEST_SYNC, FRAME_DECODE_EDGE, FRAME_DECODE_EDGE,
    )
    val image = frame?.let { encodePreview(it, capBytes) } ?: ByteArray(0)
    if (durationMs <= 0 && image.isEmpty()) return null
    return FilePreview(durationMs.coerceIn(0, UInt.MAX_VALUE.toLong()).toUInt(), image)
}

/**
 * TASK-759: the frame a downloaded video's bubble draws, from [mmr], its
 * source already set: the same moment as the wire preview's, fitted into
 * [edgePx] wide and the tallest tile the bubble draws, and not squeezed
 * under any cap — it never leaves this device. TASK-763: with the length,
 * read in the same parse; `null` when the video gives neither.
 */
internal fun frameFrom(mmr: MediaMetadataRetriever, edgePx: Int): LocalFrame? {
    val durationMs = durationOf(mmr)
    val image = mmr.getScaledFrameAtTime(
        frameAtUs(durationMs), MediaMetadataRetriever.OPTION_CLOSEST_SYNC, edgePx, edgePx * FRAME_MAX_HEIGHT_PER_WIDTH,
    )
    if (durationMs <= 0 && image == null) return null
    return LocalFrame(image, maxOf(0L, durationMs))
}

private fun durationOf(mmr: MediaMetadataRetriever): Long =
    mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull() ?: 0L

/** A second in, or halfway through a shorter clip. */
private fun frameAtUs(durationMs: Long): Long = minOf(FRAME_AT_MS, durationMs / 2) * 1000

/**
 * TASK-708: what a picture sent as a file shows before the download — the
 * same small frame a video carries, so the peer sees a photo, not a bare
 * name. [open] is called twice: once for the bounds, once for the frame.
 *
 * @return `null` when the bytes do not decode as an image.
 */
fun imagePreview(open: () -> java.io.InputStream?, capBytes: Int): FilePreview? {
    val bounds = android.graphics.BitmapFactory.Options().apply { inJustDecodeBounds = true }
    open()?.use { android.graphics.BitmapFactory.decodeStream(it, null, bounds) }
    if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
    val opts = android.graphics.BitmapFactory.Options().apply {
        inSampleSize = ImageAttachment.sampleSizeFor(bounds.outWidth, bounds.outHeight, FRAME_DECODE_EDGE)
    }
    val frame = open()?.use { android.graphics.BitmapFactory.decodeStream(it, null, opts) } ?: return null
    val image = encodePreview(frame, capBytes) ?: return null
    return FilePreview(0u, image)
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

/**
 * TASK-759: a bubble's video tile is at most twice as tall as it is wide
 * (`FileRefChip` `PREVIEW_ASPECT_MIN`), so a frame fitted into that box
 * covers the tile of a portrait video too.
 */
private const val FRAME_MAX_HEIGHT_PER_WIDTH = 2

/** The retriever decodes the frame at most this large; the ladder shrinks it further. */
private const val FRAME_DECODE_EDGE = 160

/** Longest edge in pixels and WebP quality, tried in order. */
private val PREVIEW_LADDER = listOf(96 to 40, 80 to 30, 64 to 25, 48 to 20, 32 to 10)
