// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.ImageDecoder
import android.graphics.drawable.AnimatedImageDrawable
import timber.log.Timber
import java.nio.ByteBuffer

/**
 * TASK-671: a GIF that moves, as in Telegram. `BitmapFactory`, which the
 * rest of [ImageAttachment] uses, gives the first frame only; the platform's
 * `ImageDecoder` (API 28, minSdk is 29) gives an [AnimatedImageDrawable] for
 * an animated GIF or WebP and a still for everything else.
 *
 * The decoder reads the bytes from memory (`ByteBuffer`): the decrypted
 * picture is never written to disk unsealed. The drawable keeps the bytes
 * and a frame or two, not the whole animation; whoever holds it holds that
 * memory, so only a bubble in the composition does.
 */
object AnimatedImage {

    /** Edge the send path probes at: enough to tell an animation, cheap to decode. */
    private const val PROBE_EDGE = 64

    /**
     * An animation that loops forever, sampled so that no frame is longer
     * than [maxEdge] — the header of an untrusted picture names any size it
     * likes. `null` — a still, or not a picture at all.
     */
    fun decode(bytes: ByteArray, maxEdge: Int = ImageAttachment.MAX_INBOUND_EDGE): AnimatedImageDrawable? =
        decodeSampled(bytes) { w, h -> ImageAttachment.inboundSampleSize(w, h, maxEdge) }?.drawable

    /** Whether [bytes] are an animation of more than one frame. */
    fun isAnimated(bytes: ByteArray): Boolean = decode(bytes, PROBE_EDGE) != null

    /**
     * The full-screen viewer's picture: an animation within the viewer's
     * pixel ceiling, else the still of [ImageAttachment.decodeForViewer].
     */
    fun decodeForViewer(bytes: ByteArray): ViewerPicture? =
        decodeSampled(bytes) { w, h -> ImageAttachment.viewerSampleSize(w, h) }
            ?.let { AnimatedPicture(it.drawable, it.width, it.height) }
            ?: ImageAttachment.decodeForViewer(bytes)

    private class Decoded(val drawable: AnimatedImageDrawable, val width: Int, val height: Int)

    private class HeaderTooLarge(width: Int, height: Int) :
        IllegalStateException("header names a ${width}x$height screen")

    private fun ceilDiv(value: Int, divisor: Int): Int = (value + divisor - 1) / divisor

    private fun decodeSampled(bytes: ByteArray, sampleSize: (Int, Int) -> Int): Decoded? {
        if (!mayAnimate(bytes)) return null
        var width = 0
        var height = 0
        var sample = 1
        val drawable = runCatching {
            ImageDecoder.decodeDrawable(ImageDecoder.createSource(ByteBuffer.wrap(bytes))) { decoder, info, _ ->
                width = info.size.width
                height = info.size.height
                // The header is all an untrusted picture has said so far:
                // a screen past the ceiling is refused before any frame is
                // allocated, and the caller falls back to the still decoders.
                if (width.toLong() * height > ImageAttachment.MAX_ANIMATION_PIXELS) {
                    throw HeaderTooLarge(width, height)
                }
                sample = sampleSize(width, height)
                decoder.setTargetSampleSize(sample)
            }
        }.onFailure { if (it is HeaderTooLarge) Timber.w("animation refused: %s", it.message) }
            .getOrNull() as? AnimatedImageDrawable ?: return null
        // The decoder is trusted to honour the sample only as far as it is checked.
        if (drawable.intrinsicWidth > ceilDiv(width, sample) || drawable.intrinsicHeight > ceilDiv(height, sample)) {
            Timber.w("animation refused: %dx%d decoded from %dx%d at 1/%d",
                drawable.intrinsicWidth, drawable.intrinsicHeight, width, height, sample)
            return null
        }
        // Telegram loops every GIF, whatever count its file names.
        drawable.repeatCount = AnimatedImageDrawable.REPEAT_INFINITE
        return Decoded(drawable, width, height)
    }

    /**
     * Only a GIF or a WebP can animate here: the decoder is not run for
     * every JPEG in the feed just to learn it is a still.
     */
    private fun mayAnimate(bytes: ByteArray): Boolean =
        ImageAttachment.typeOf(bytes).let { it == "gif" || it == "webp" }
}
