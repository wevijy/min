// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.min.android.ui.chat.packetsFor
import org.junit.Test

/**
 * MEDIA-IMAGE-RECOMPRESS: pure arithmetic of recompression.
 *
 * **Coverage limits matter more than the tests.** Only what is computed without Android is
 * checked here: the choice of `inSampleSize`, format detection by
 * signature, and the conversion of bytes into packets. The recompression path itself
 * ([ImageAttachment.recompress]) relies on `BitmapFactory` and
 * `Bitmap.compress`, which do not exist in plain JVM ("stub!"), so it is **not covered
 * by these tests at all** — neither the size of the result nor which codec
 * will win.
 *
 * This is not sloppiness but an honest boundary: Android's encoder numbers come only from
 * the device. Precedent in the tree: [encodeAvatar], where a host measurement promised
 * WebP 74–114 B, while the phone gave a floor of ≈570 B. So WebP-vs-JPEG in prod is
 * decided by an on-site measurement (encode both, take the smaller), not by a test here.
 */
class ImageAttachmentTest {

    // ── inSampleSize ─────────────────────────────────────────────────────

    @Test
    fun sample_size_is_one_when_already_small() {
        assertEquals(1, ImageAttachment.sampleSizeFor(800, 600, 1024))
        assertEquals(1, ImageAttachment.sampleSizeFor(1024, 768, 1024))
    }

    @Test
    fun sample_size_halves_until_next_step_would_undershoot() {
        // 4032 -> 2016 -> 1008 < 1024, so we stop at 2016 (sample 2).
        // Undershoot here is worse than overshoot: there is no way to bring the frame up any more.
        assertEquals(2, ImageAttachment.sampleSizeFor(4032, 3024, 1024))
        // 8192 divides down to EXACTLY 1024 (sample 8) — dividing by 2 still
        // satisfies `>= maxEdge`, and the stop happens right at the ceiling.
        // The expectation "4" in the first revision of the test was an arithmetic error
        // by the author, not of the behaviour: the test caught me, not the code.
        assertEquals(8, ImageAttachment.sampleSizeFor(8192, 6144, 1024))
    }

    @Test
    fun sample_size_uses_long_edge() {
        // Portrait frame: the height decides, not the width.
        assertEquals(ImageAttachment.sampleSizeFor(3024, 4032, 1024), 2)
    }

    @Test
    fun sample_size_never_below_one() {
        assertTrue(ImageAttachment.sampleSizeFor(1, 1, 1024) >= 1)
    }

    // ── INBOUND-IMAGE-DECODE-NO-PIXEL-CAP ────────────────────────────────

    @Test
    fun inbound_sample_size_guarantees_the_frame_fits_under_the_cap() {
        // It GUARANTEES the bound — unlike `sampleSizeFor`, which
        // stops while the frame is still not below the ceiling. We enumerate the headers,
        // including a deliberately crafted one; the count examined = 6.
        val headers = listOf(
            1 to 1,
            1024 to 768,
            4032 to 3024,
            8192 to 6144,
            40_000 to 40_000, // a 208-byte PNG can declare such a size too
            Int.MAX_VALUE to 1,
        )
        var considered = 0
        for ((w, h) in headers) {
            considered++
            val sample = ImageAttachment.inboundSampleSize(w, h, ImageAttachment.MAX_INBOUND_EDGE)
            assertTrue("sample должен быть степенью двойки: $sample", sample > 0 && sample and (sample - 1) == 0)
            val longEdge = maxOf(w, h) / sample
            assertTrue(
                "кадр ${w}x$h при sample=$sample даёт длинную сторону $longEdge > потолка",
                longEdge <= ImageAttachment.MAX_INBOUND_EDGE,
            )
        }
        assertEquals(6, considered)
    }

    @Test
    fun inbound_sample_size_does_not_shrink_what_already_fits() {
        assertEquals(1, ImageAttachment.inboundSampleSize(1024, 768, 1024))
        assertEquals(1, ImageAttachment.inboundSampleSize(16, 16, 1024))
        // 1025 no longer fits — exactly one step down.
        assertEquals(2, ImageAttachment.inboundSampleSize(1025, 10, 1024))
    }

    @Test
    fun inbound_cap_bounds_the_allocation_of_a_crafted_header() {
        // A crafted 40000×40000 header promised the decoder 1.6 gigapixels
        // (6.4 GB in ARGB_8888). After the ceiling — no more than 4 MiB.
        val sample = ImageAttachment.inboundSampleSize(40_000, 40_000, ImageAttachment.MAX_INBOUND_EDGE)
        val pixels = (40_000L / sample) * (40_000L / sample)
        assertTrue("пикселей после даунсэмпла: $pixels", pixels <= 1024L * 1024L)
    }

    // ── Format by signature ──────────────────────────────────────────────

    @Test
    fun type_of_detects_png_and_webp_and_falls_back_to_jpg() {
        val png = byteArrayOf(0x89.toByte(), 'P'.code.toByte(), 'N'.code.toByte(), 'G'.code.toByte(), 0, 0, 0, 0)
        val webp = "RIFF".toByteArray() + byteArrayOf(0, 0, 0, 0) + "WEBP".toByteArray()
        val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte())
        assertEquals("png", ImageAttachment.typeOf(png))
        assertEquals("webp", ImageAttachment.typeOf(webp))
        assertEquals("jpg", ImageAttachment.typeOf(jpeg))
    }

    @Test
    fun type_of_short_input_does_not_throw() {
        // A truncated file must not break the choice of extension.
        assertEquals("jpg", ImageAttachment.typeOf(ByteArray(0)))
        assertEquals("jpg", ImageAttachment.typeOf(byteArrayOf(0x89.toByte())))
    }

    // ── Conversion to packets (dialog text) ────────────────────────────────

    @Test
    fun packets_round_up_never_to_zero() {
        assertEquals(1, packetsFor(1))
        assertEquals(1, packetsFor(414))
        assertEquals(2, packetsFor(415))
    }

    @Test
    fun packets_show_the_gap_that_justifies_the_dialog() {
        // Exactly the gap the person is asked about:
        // a camera snapshot versus the recompressed one.
        assertTrue(packetsFor(4_000_000) > 9_000)
        assertTrue(packetsFor(70_000) < 200)
    }
}
