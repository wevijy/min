// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.Rect
import androidx.core.graphics.createBitmap
import androidx.core.graphics.scale
import timber.log.Timber
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.MessageDigest

/**
 * TASK-402: the full profile photo, the sharp one that replaces the blurred
 * micro-avatar once it arrives. Both are cut from ONE square the person picked
 * on the crop screen, so the swap reads as focusing, not as another picture.
 *
 * **Budget (decision 2026-12-17):** 256 px square, JPEG or WebP at
 * q75, whichever is smaller; ceiling [FULL_PHOTO_MAX_BYTES]. A picture over
 * the ceiling first loses quality, then side, down to 192 px ([fullPhotoLadder]).
 * The sizes are the Android encoder's own (see [encodeAvatar] for why a host
 * number does not count); the device measurement is in the task file.
 */
const val FULL_PHOTO_SIDE = 256

/** The smallest side the ladder goes down to. */
const val FULL_PHOTO_MIN_SIDE = 192

/** The ceiling of the full photo: one sealed chunk, a few seconds over BLE. */
const val FULL_PHOTO_MAX_BYTES = 16 * 1024

/** Bytes of the photo's version hash, as `min:photo` will carry it. */
const val FULL_PHOTO_HASH_BYTES = 16

/** Qualities tried at each side, best first. */
private val FULL_PHOTO_QUALITIES = intArrayOf(ImageAttachment.QUALITY, 65, 55, 45)

/** Sides tried, largest first; the last is [FULL_PHOTO_MIN_SIDE]. */
private val FULL_PHOTO_SIDES = intArrayOf(FULL_PHOTO_SIDE, 224, FULL_PHOTO_MIN_SIDE)

/** The longest side the crop screen decodes a picked picture to. */
const val CROP_SOURCE_MAX_EDGE = 2048

/** One rung of the ladder: a side and a quality. */
data class PhotoRung(val side: Int, val quality: Int)

/**
 * The rungs in the order they are tried: every quality at the full side,
 * then the next side down. The first rung under the ceiling wins.
 */
fun fullPhotoLadder(): List<PhotoRung> =
    FULL_PHOTO_SIDES.flatMap { side -> FULL_PHOTO_QUALITIES.map { PhotoRung(side, it) } }

/** One encoding of a rung: the format's extension and its bytes. */
class PhotoBytes(val type: String, val bytes: ByteArray)

/** The full photo: its bytes, format, the rung it took and its version hash. */
class FullPhoto(val type: String, val bytes: ByteArray, val rung: PhotoRung) {
    /** The first [FULL_PHOTO_HASH_BYTES] of SHA-256 over [bytes]: the version `min:photo` names. */
    val hash: ByteArray get() = fullPhotoHash(bytes)
}

/** The version hash of full-photo [bytes]. */
fun fullPhotoHash(bytes: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").digest(bytes).copyOf(FULL_PHOTO_HASH_BYTES)

/**
 * The ceiling rule apart from the codec: walk [ladder] and take the first
 * rung whose smaller encoding ([encode]) is at most [capBytes]; `null` when
 * none is, even at the smallest side and quality.
 */
fun firstFit(
    ladder: List<PhotoRung>,
    capBytes: Int,
    encode: (PhotoRung) -> List<PhotoBytes>,
): FullPhoto? {
    for (rung in ladder) {
        val best = encode(rung).minByOrNull { it.bytes.size } ?: continue
        if (best.bytes.size <= capBytes) return FullPhoto(best.type, best.bytes, rung)
    }
    return null
}

/**
 * The full photo of [square] (any square bitmap) under [capBytes]; `null`
 * when even the last rung is over it. Off the main thread.
 */
fun encodeFullPhoto(square: Bitmap, capBytes: Int = FULL_PHOTO_MAX_BYTES): FullPhoto? {
    var scaledSide = 0
    var scaled: Bitmap? = null
    val photo = firstFit(fullPhotoLadder(), capBytes) { rung ->
        if (rung.side != scaledSide) {
            scaled = smoothScale(square, rung.side)
            scaledSide = rung.side
        }
        val frame = scaled ?: return@firstFit emptyList()
        val out = listOfNotNull(
            compress(frame, ImageAttachment.webpFormat(), rung.quality)?.let { PhotoBytes("webp", it) },
            compress(frame, Bitmap.CompressFormat.JPEG, rung.quality)?.let { PhotoBytes("jpg", it) },
        )
        // The measurement stays in production, as in [encodeAvatar]: the
        // device's numbers, not the host's.
        Timber.d(
            "full photo %d px q%d -> %s",
            rung.side, rung.quality, out.joinToString { "${it.type} ${it.bytes.size} B" },
        )
        out
    }
    return photo
}

private fun compress(frame: Bitmap, format: Bitmap.CompressFormat, quality: Int): ByteArray? {
    val out = ByteArrayOutputStream()
    return if (frame.compress(format, quality, out)) out.toByteArray() else null
}

/** [square] scaled to [side], halving first so the last step samples enough pixels. */
internal fun smoothScale(square: Bitmap, side: Int): Bitmap {
    var current = square
    while (current.width / 2 >= side) {
        current = current.scale(current.width / 2, current.height / 2)
    }
    return if (current.width == side) current else current.scale(side, side)
}

/**
 * The picked picture for the crop screen: decoded no larger than
 * [CROP_SOURCE_MAX_EDGE] on its long side (a 108 MP gallery picture is not
 * decoded whole), read no further than [maxSourceBytes]. `null` when it does
 * not read as an image or is longer than that.
 */
fun decodeForCrop(source: InputStream, maxSourceBytes: Int = ImageAttachment.MAX_SOURCE_BYTES): Bitmap? {
    val bytes = source.readAtMost(maxSourceBytes) ?: return null
    return ImageAttachment.decodeInbound(bytes, CROP_SOURCE_MAX_EDGE)
}

/**
 * The square the person framed: [source] turned by [quarterTurns] × 90°
 * clockwise, then the square at [left], [top] of side [side] in the turned
 * picture's pixels, drawn at its own resolution (at most [CROP_SOURCE_MAX_EDGE]).
 */
fun cutSquare(source: Bitmap, quarterTurns: Int, left: Float, top: Float, side: Float): Bitmap {
    val turns = Math.floorMod(quarterTurns, 4)
    val turned = if (turns == 0) {
        source
    } else {
        Bitmap.createBitmap(source, 0, 0, source.width, source.height, Matrix().apply { postRotate(90f * turns) }, true)
    }
    val out = side.toInt().coerceIn(1, minOf(turned.width, turned.height))
    val square = createBitmap(out, out)
    val src = Rect(left.toInt(), top.toInt(), (left + side).toInt(), (top + side).toInt())
    Canvas(square).drawBitmap(turned, src, Rect(0, 0, out, out), Paint(Paint.FILTER_BITMAP_FLAG))
    return square
}
