// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.graphics.Canvas
import timber.log.Timber
import java.io.ByteArrayOutputStream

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
 * 32×32 → 309 B. Hence the ladder below and the opaque RGB_565 copy (without alpha
 * the PNG is ~15 B shorter).
 */
private val AVATAR_SIDES = intArrayOf(24, 20, 16, 12)

/**
 * Decode the snapshot bytes and compress to PNG ≤ [capBytes].
 *
 * @return the avatar bytes, or `null` if even 12×12 did not fit (then it is more honest
 *   not to show the photo than to send a truncated image).
 */
fun encodeAvatar(source: ByteArray, capBytes: Int): ByteArray? {
    // `INBOUND-IMAGE-DECODE-NO-PIXEL-CAP`: a gallery snapshot can be 108 MP,
    // but a 24×24 frame is needed — decoding the full sheet is pointless and dangerous.
    val decoded = ImageAttachment.decodeInbound(source) ?: return null
    val square = centerCrop(decoded)
    for (side in AVATAR_SIDES) {
        val scaled = Bitmap.createScaledBitmap(square, side, side, true)
        val opaque = Bitmap.createBitmap(side, side, Bitmap.Config.RGB_565)
        Canvas(opaque).drawBitmap(scaled, 0f, 0f, null)
        val out = ByteArrayOutputStream()
        // PNG ignores quality — only the side length controls the size.
        opaque.compress(Bitmap.CompressFormat.PNG, 100, out)
        val bytes = out.toByteArray()
        // The measurement stays in production: the Android encoder gives ITS OWN sizes (see the
        // KDoc), and without this line "photo did not fit" is indistinguishable from "the codec
        // did not work". Timber, not android.util.Log — the project convention
        // (lint rule LogNotTimber).
        Timber.d("avatar png %dx%d -> %d B (cap %d)", side, side, bytes.size, capBytes)
        if (bytes.size <= capBytes) return bytes
    }
    return null
}

/** A square at the center — the round avatar would crop the edges anyway. */
private fun centerCrop(src: Bitmap): Bitmap {
    val side = minOf(src.width, src.height)
    if (side <= 0) return src
    val x = (src.width - side) / 2
    val y = (src.height - side) / 2
    return Bitmap.createBitmap(src, x, y, side, side)
}
