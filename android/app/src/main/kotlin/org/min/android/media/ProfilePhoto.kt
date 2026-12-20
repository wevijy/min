// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.graphics.BitmapFactory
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
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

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

/**
 * TASK-830: the side of the large photo, the one a contact opens full
 * screen. Cut from the same square as the full photo; a smaller square
 * keeps its own side, it is never blown up.
 */
const val LARGE_PHOTO_SIDE = 1024

/**
 * TASK-830: the ceiling of the large photo, the core's
 * `MAX_LARGE_PHOTO_BYTES` (decision 2026-12-20: 1 MB). The first rung,
 * 1024 px at q75, fits it even on noise (647 150 B on the device); the
 * rungs below stay as a guard against a codec that does worse.
 */
const val LARGE_PHOTO_MAX_BYTES = 1_000_000

/** TASK-830: the sides the large photo's ladder tries, largest first. */
private val LARGE_PHOTO_SIDES = intArrayOf(LARGE_PHOTO_SIDE, 768)

/** One rung of the ladder: a side and a quality. */
data class PhotoRung(val side: Int, val quality: Int)

/**
 * The rungs in the order they are tried: every quality at the full side,
 * then the next side down. The first rung under the ceiling wins.
 */
fun fullPhotoLadder(): List<PhotoRung> =
    FULL_PHOTO_SIDES.flatMap { side -> FULL_PHOTO_QUALITIES.map { PhotoRung(side, it) } }

/**
 * TASK-830: the large photo's rungs for a square of [squareSide]: every
 * quality at each side, a side never over the square's own.
 */
fun largePhotoLadder(squareSide: Int): List<PhotoRung> =
    LARGE_PHOTO_SIDES.map { min(it, squareSide) }.distinct()
        .flatMap { side -> FULL_PHOTO_QUALITIES.map { PhotoRung(side, it) } }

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
fun encodeFullPhoto(square: Bitmap, capBytes: Int = FULL_PHOTO_MAX_BYTES): FullPhoto? =
    encodeOnLadder(square, fullPhotoLadder(), capBytes, "full")

/**
 * TASK-830: the large photo of [square] under [capBytes], the same square
 * the full photo is cut from; `null` when even the last rung is over it.
 * Off the main thread.
 */
fun encodeLargePhoto(square: Bitmap, capBytes: Int = LARGE_PHOTO_MAX_BYTES): FullPhoto? =
    encodeOnLadder(square, largePhotoLadder(square.width), capBytes, "large")

private fun encodeOnLadder(square: Bitmap, ladder: List<PhotoRung>, capBytes: Int, label: String): FullPhoto? {
    var scaledSide = 0
    var scaled: Bitmap? = null
    val photo = firstFit(ladder, capBytes) { rung ->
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
            "%s photo %d px q%d -> %s",
            label, rung.side, rung.quality, out.joinToString { "${it.type} ${it.bytes.size} B" },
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
 * The picked picture for the crop screen: no larger than
 * [CROP_SOURCE_MAX_EDGE] on its long side (a 108 MP gallery picture is not
 * decoded whole), read no further than [maxSourceBytes]. `null` when it does
 * not read as an image or is longer than that.
 *
 * TASK-830: the short side keeps [LARGE_PHOTO_SIDE] when the picture has
 * it, so the large photo is not blown up from a smaller square. A power of
 * two alone could not: a 4640×3472 camera shot sampled under 2048 came out
 * 1160×868. So the decoder samples down only while the short side keeps
 * that side ([cropSampleSize]), and an exact scale brings the long side to
 * the ceiling.
 */
fun decodeForCrop(source: InputStream, maxSourceBytes: Int = ImageAttachment.MAX_SOURCE_BYTES): Bitmap? {
    val bytes = source.readAtMost(maxSourceBytes) ?: return null
    if (bytes.isEmpty()) return null
    val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
    BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
    if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
    val opts = BitmapFactory.Options().apply { inSampleSize = cropSampleSize(bounds.outWidth, bounds.outHeight) }
    val decoded = BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts) ?: return null
    val (w, h) = cropFitSize(decoded.width, decoded.height)
    if (w == decoded.width && h == decoded.height) return decoded
    return decoded.scale(w, h).also { if (it !== decoded) decoded.recycle() }
}

/**
 * TASK-830: the decoder's power-of-two sample for the crop source of
 * [width]×[height]: halved while the long side is over twice
 * [CROP_SOURCE_MAX_EDGE] (the allocation bound), or over it and the short
 * side would still keep [LARGE_PHOTO_SIDE] after one more halving.
 */
internal fun cropSampleSize(width: Int, height: Int): Int {
    val long = max(width, height)
    val short = min(width, height)
    var sample = 1
    while (long / sample > 2 * CROP_SOURCE_MAX_EDGE ||
        (long / sample > CROP_SOURCE_MAX_EDGE && short / (sample * 2) >= LARGE_PHOTO_SIDE)
    ) {
        sample *= 2
    }
    return sample
}

/** TASK-830: [width]×[height] scaled exactly so the long side is at most [CROP_SOURCE_MAX_EDGE]. */
internal fun cropFitSize(width: Int, height: Int): Pair<Int, Int> {
    val long = max(width, height)
    if (long <= CROP_SOURCE_MAX_EDGE) return width to height
    val k = CROP_SOURCE_MAX_EDGE.toFloat() / long
    return max(1, (width * k).roundToInt()) to max(1, (height * k).roundToInt())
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
