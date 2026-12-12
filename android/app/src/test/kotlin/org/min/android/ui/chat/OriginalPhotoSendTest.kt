// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.media.ImageAttachment
import org.min.android.media.imagePreview
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

/**
 * TASK-708: "Send original" for a camera photo of megabytes ended in a bare
 * "failed" mark. The node refuses a picture over the inline cap before the
 * queue (`attach_refusal`, `INLINE_ATTACHMENT_OVER_CAP`) with a `Failed`
 * receipt, and the chat turns that receipt into the mark and nothing else.
 * Now such a picture goes by reference through the file path; only what the
 * file path refuses too is refused, in words.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class OriginalPhotoSendTest {

    /** This device's file send limit, as `FileLimitsStore.refusesSend` judges it. */
    private fun limit(bytes: Long): (Long) -> Boolean = { it > bytes }

    private val noFileLimit = limit(Long.MAX_VALUE)

    @Test
    fun an_original_photo_is_sent_or_refused_visibly() {
        // Phone photos: 2–8 MB, typically 3–6 MB; and one byte past the cap.
        val sizes = listOf(ImageAttachment.MAX_INLINE_BYTES + 1L, 2 * MB, 3 * MB, 6 * MB, 8 * MB)
        var checked = 0
        for (size in sizes) {
            assertEquals(
                "an original of $size B to a peer goes by reference",
                ImageRoute.FILE,
                imageRoute(size, isSaved = false, isOriginal = true, refusesFile = noFileLimit),
            )
            assertEquals(
                "an original of $size B over the file limit is refused in words",
                ImageRoute.REFUSED,
                imageRoute(size, isSaved = false, isOriginal = true, refusesFile = limit(size - 1)),
            )
            checked++
        }
        assertEquals(sizes.size, checked)
    }

    /** Live control: a shrunk photo keeps the inline path, up to the cap itself. */
    @Test
    fun a_shrunk_photo_still_goes_inline() {
        for (size in listOf(30 * 1024L, 200 * 1024L, ImageAttachment.MAX_INLINE_BYTES.toLong())) {
            for (isOriginal in listOf(false, true)) {
                assertEquals("a picture of $size B", ImageRoute.INLINE, imageRoute(size, false, isOriginal, noFileLimit))
                // The file limit never touches a picture that goes inline.
                assertEquals(ImageRoute.INLINE, imageRoute(size, false, isOriginal, limit(0)))
            }
        }
    }

    /** A note in Saved never reaches the wire; the store's larger cap holds it. */
    @Test
    fun an_original_into_saved_stays_inline() {
        assertEquals(ImageRoute.INLINE, imageRoute(3 * MB, isSaved = true, isOriginal = true, refusesFile = limit(0)))
    }

    /** Two copies of one number drift silently: the cap is the LXMF parse cap of one `bin`. */
    @Test
    fun the_inline_cap_is_the_lxmf_parse_cap() {
        val rust = java.io.File("../../crates/min-lxmf/src/consts.rs").readText()
        assertTrue(
            "MAX_INLINE_ATTACHMENT_BYTES no longer is the bin parse cap",
            "pub const MAX_INLINE_ATTACHMENT_BYTES: usize = MAX_BIN_OR_STR_BYTES as usize;" in rust,
        )
        val value = rust.substringAfter("pub(crate) const MAX_BIN_OR_STR_BYTES: u32 = ")
            .substringBefore(";").replace("_", "").trim().toInt()
        assertEquals(value, ImageAttachment.MAX_INLINE_BYTES)
    }

    /**
     * Review of 91f87675: the file path sends the picked file itself, EXIF
     * and GPS included (`a_jpeg_imported_as_a_file_keeps_its_exif_gps` in
     * min-ffi), so a route chosen by size alone would send the original for a
     * shrunk choice over the cap. The shrunk choice goes as its own bytes
     * whatever their size.
     */
    @Test
    fun a_shrunk_choice_never_sends_the_original_file() {
        for (size in listOf(ImageAttachment.MAX_INLINE_BYTES + 1L, 3 * MB)) {
            assertEquals(
                "a shrunk choice of $size B goes as its own bytes, never as the picked file",
                ImageRoute.INLINE,
                imageRoute(size, isSaved = false, isOriginal = false, refusesFile = noFileLimit),
            )
        }
    }

    /**
     * How close a shrunk photo comes to the cap on the worst content: noise
     * at the full edge. A measurement of the host encoder, printed; the
     * device's encoder may differ, which is why the route above does not
     * lean on it.
     */
    @Test
    fun a_noise_photo_shrinks_under_the_cap_on_the_host() {
        val rnd = java.util.Random(708)
        val edge = 2048
        val pixels = IntArray(edge * edge) { rnd.nextInt() or (0xFF shl 24) }
        val noise = Bitmap.createBitmap(pixels, edge, edge, Bitmap.Config.ARGB_8888)
        val source = ByteArrayOutputStream().also { noise.compress(Bitmap.CompressFormat.JPEG, 95, it) }.toByteArray()
        val shrunk = ImageAttachment.recompress(source)
        assertNotNull("premise: the noise photo decodes", shrunk)
        assertTrue("premise: it was shrunk", shrunk!!.recompressed)
        println("TASK-708 noise: source ${source.size} B, shrunk ${shrunk.type} ${shrunk.bytes.size} B")
        assertTrue("shrunk ${shrunk.bytes.size} B", shrunk.bytes.size <= ImageAttachment.MAX_INLINE_BYTES)
    }

    /** The peer sees a photo before the download: the reference carries a frame under the cap. */
    @Test
    fun a_photo_sent_as_a_file_carries_a_preview_frame() {
        val photo = Bitmap.createBitmap(1600, 1200, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.rgb(40, 120, 200)) }
        val jpeg = ByteArrayOutputStream().also { photo.compress(Bitmap.CompressFormat.JPEG, 90, it) }.toByteArray()
        val preview = imagePreview({ ByteArrayInputStream(jpeg) }, PREVIEW_CAP)
        assertNotNull("a JPEG gives a preview", preview)
        val image = preview!!.image
        assertTrue("preview ${image.size} B within 1..$PREVIEW_CAP", image.size in 1..PREVIEW_CAP)
        val frame = BitmapFactory.decodeByteArray(image, 0, image.size)
        assertNotNull("the preview decodes", frame)
        assertTrue("a frame of ${frame.width}x${frame.height}", frame.width in 1..160 && frame.height in 1..160)
        assertEquals(0u, preview.durationMs)
        assertNull("not an image ⇒ no preview", imagePreview({ ByteArrayInputStream(ByteArray(64)) }, PREVIEW_CAP))
    }

    private companion object {
        const val MB = 1_000_000L

        /** `min_lxmf::MAX_FILE_REF_PREVIEW_BYTES`. */
        const val PREVIEW_CAP = 2048
    }
}
