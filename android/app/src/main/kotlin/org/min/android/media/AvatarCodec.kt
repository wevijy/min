// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.graphics.Canvas
import timber.log.Timber
import java.io.ByteArrayOutputStream
import java.io.InputStream

/**
 * MSGR-PROFILE (unit 16): compress the chosen photo into a micro-avatar that
 * fits into ONE opportunistic packet.
 *
 * The cap comes from Rust (`NodeApi.avatarMaxBytes()` → `min_lxmf::
 * MAX_AVATAR_BYTES`), not written here as a number: it is derived from the packet geometry
 * (MTU 500 − headers − envelope − LXMF header), and a copy of the number on the other
 * side of the FFI would drift from it silently.
 *
 * **Format: PNG, and this is a measurement, not taste.** The first revision compressed to
 * WebP per a host measurement (PIL: 16×16 ≈ 74–114 B). On the device it turned out differently:
 * the Android encoder keeps a floor of ≈ 570 B for WebP at any size and
 * quality (16×16 q20 → 566 B) and ≈ 790 B for JPEG — so they do not fit under the cap at all.
 * PNG on the same frames: 16×16 RGB565 → 193 B,
 * 32×32 → 309 B. Hence the truecolour ladder below and the opaque RGB_565 copy (without alpha
 * the PNG is ~15 B shorter).
 *
 * **TASK-400: the ladder always ends in a fit.** Those sizes were taken on a smooth frame;
 * on a detailed photo even 12×12 truecolour stays above the cap (raw scanlines alone are
 * 12·(1+12·3) = 444 B, and deflate cannot always halve them), and the user was told to
 * pick another picture. After the truecolour rungs come 16-colour palette rungs
 * ([IndexedPng]), the last of which is sized from the cap so that its worst case fits:
 * at 208 B that is 11×11, ≤ 205 B for ANY pixels (arithmetic in [IndexedPng]). The first
 * rung that fits wins: truecolour over palette, the larger side over the smaller.
 *
 * Device measurement (emulator `min_test`, API 35, 2026-10-19): three camera photos
 * (3300×4598, 4640×3472 ×2) miss every truecolour rung (12×12 → 252–301 B) and land on
 * the 12×12 palette rung (194–207 B); 512×512 noise lands there too (188 B).
 */
private val TRUECOLOR_SIDES = intArrayOf(24, 20, 16, 12)

/** Palette rungs tried with deflate before the guaranteed one. */
private val INDEXED_SIDES = intArrayOf(24, 20, 16, 12)

/** Outcome of [encodeAvatar]. */
sealed interface AvatarEncoding {
    /** PNG bytes ≤ the cap. */
    class Fits(val bytes: ByteArray) : AvatarEncoding

    /** The source is not an image `BitmapFactory` can read. */
    data object Unreadable : AvatarEncoding

    /**
     * Only if the cap is below the worst case of a 1×1 palette PNG; not at 208 B.
     * TASK-492 (4): or the source is past an attachment's ceiling.
     */
    data object TooBig : AvatarEncoding
}

/**
 * TASK-492 (4): the picked [source], read no further than [maxSourceBytes]
 * (an attachment's ceiling); a longer one is [AvatarEncoding.TooBig].
 */
fun encodeAvatar(
    source: InputStream,
    capBytes: Int,
    maxSourceBytes: Int = ImageAttachment.MAX_SOURCE_BYTES,
): AvatarEncoding {
    val bytes = source.readAtMost(maxSourceBytes) ?: return AvatarEncoding.TooBig
    return encodePng(bytes, capBytes)
}

/**
 * Decode the snapshot bytes and compress to PNG ≤ [capBytes]: the best rung that fits,
 * truecolour first, then a 16-colour palette (see the file KDoc for the guarantee).
 */
fun encodeAvatar(source: ByteArray, capBytes: Int): AvatarEncoding = encodePng(source, capBytes)

// One body for both entry points, named apart so that `BlockingKdfPolicyTest`
// sees only the callers' `encodeAvatar(` sites.
private fun encodePng(source: ByteArray, capBytes: Int): AvatarEncoding {
    // `INBOUND-IMAGE-DECODE-NO-PIXEL-CAP`: a gallery snapshot can be 108 MP,
    // but a 24×24 frame is needed — decoding the full sheet is pointless and dangerous.
    val decoded = ImageAttachment.decodeInbound(source) ?: return AvatarEncoding.Unreadable
    return encodeSquarePng(centerCrop(decoded), capBytes)
}

/**
 * TASK-402: the micro-avatar of a [square] the crop screen cut, by the same
 * ladder as [encodeAvatar]: the bytes on the wire keep their form, only the
 * framing is the person's instead of the centre.
 */
fun encodeAvatarSquare(square: Bitmap, capBytes: Int): AvatarEncoding = encodeSquarePng(square, capBytes)

private fun encodeSquarePng(square: Bitmap, capBytes: Int): AvatarEncoding {
    for (side in TRUECOLOR_SIDES) {
        val out = ByteArrayOutputStream()
        // PNG ignores quality — only the side length controls the size.
        opaqueScaled(square, side).compress(Bitmap.CompressFormat.PNG, 100, out)
        val bytes = out.toByteArray()
        // The measurement stays in production: the Android encoder gives ITS OWN sizes (see the
        // KDoc), and without this line "photo did not fit" is indistinguishable from "the codec
        // did not work". Timber, not android.util.Log — the project convention
        // (lint rule LogNotTimber).
        Timber.d("avatar png %dx%d -> %d B (cap %d)", side, side, bytes.size, capBytes)
        if (bytes.size <= capBytes) return AvatarEncoding.Fits(bytes)
    }
    val guaranteed = IndexedPng.largestGuaranteedSide(capBytes, INDEXED_SIDES.first())
    if (guaranteed == 0) return AvatarEncoding.TooBig
    for (side in INDEXED_SIDES.filter { it > guaranteed } + guaranteed) {
        val opaque = opaqueScaled(square, side)
        val pixels = IntArray(side * side)
        opaque.getPixels(pixels, 0, side, 0, 0, side, side)
        val bytes = IndexedPng.encode(pixels, side)
        Timber.d("avatar png8 %dx%d -> %d B (cap %d)", side, side, bytes.size, capBytes)
        if (bytes.size <= capBytes) return AvatarEncoding.Fits(bytes)
    }
    // Unreachable: the last rung's worst case is ≤ capBytes by construction.
    return AvatarEncoding.TooBig
}

/** [square] scaled to [side] and flattened onto an opaque RGB_565 frame. */
private fun opaqueScaled(square: Bitmap, side: Int): Bitmap {
    // Halve first: one bilinear step from ~1000 px to 12 px samples a handful of source
    // pixels and keeps their noise, which deflate cannot squeeze.
    var current = square
    while (current.width / 2 >= side) {
        current = Bitmap.createScaledBitmap(current, current.width / 2, current.height / 2, true)
    }
    val scaled = Bitmap.createScaledBitmap(current, side, side, true)
    val opaque = Bitmap.createBitmap(side, side, Bitmap.Config.RGB_565)
    Canvas(opaque).drawBitmap(scaled, 0f, 0f, null)
    return opaque
}

/** A square at the center — the round avatar would crop the edges anyway. */
private fun centerCrop(src: Bitmap): Bitmap {
    val side = minOf(src.width, src.height)
    if (side <= 0) return src
    val x = (src.width - side) / 2
    val y = (src.height - side) / 2
    return Bitmap.createBitmap(src, x, y, side, side)
}
