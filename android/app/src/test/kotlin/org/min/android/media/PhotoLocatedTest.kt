// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.graphics.Color
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.service.FileSendSource
import org.min.android.service.fileSendSource
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayOutputStream

/**
 * Review of `1883bbff` (TASK-715/716, fail closed): where the reading of a
 * photo stops short, it must not say "no metadata here".
 *
 * - [PhotoLocation.located] says "Android already removed the place" only
 *   when every part was read: a clip that does not parse, a GPS in an MPF
 *   image, an XMP in a format it does not read all count as located.
 * - A HEIF is told by any of its brands, as [HeifMetadata] reads it, so
 *   "File" does not send one with an unlisted major brand uncleaned.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PhotoLocatedTest {

    private val bitmap = Bitmap.createBitmap(64, 48, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.rgb(200, 80, 20)) }

    private fun encode(format: Bitmap.CompressFormat, b: Bitmap = bitmap) =
        ByteArrayOutputStream().also { b.compress(format, 90, it) }.toByteArray()

    /**
     * [TestExif.app1] with the GPS blanked the way the photo picker does it
     * (measured on the emulator 2026-12-14): the references and the
     * rationals zeroed in place, the GPS IFD and its pointer left.
     */
    private fun redacted(): ByteArray = TestExif.app1().also { s ->
        val tiff = 10
        s[tiff + 78] = 0 // GPSLatitudeRef 'N'
        s[tiff + 102] = 0 // GPSLongitudeRef 'E'
        s.fill(0, tiff + 122, tiff + 170)
    }

    @Test
    fun where_the_place_is_not_read_it_counts_as_there() {
        val plain = encode(Bitmap.CompressFormat.JPEG)
        val picked = TestExif.insert(plain, redacted())
        val clip = TestContainer.motionClip()
        val gain = TestExif.insert(encode(Bitmap.CompressFormat.JPEG, Bitmap.createBitmap(16, 12, Bitmap.Config.ARGB_8888)), TestExif.app1())
        val exif = redacted()
        val mpfAt = 2 + exif.size
        fun primaryWith(mpf: ByteArray) = plain.copyOfRange(0, 2) + exif + mpf + plain.copyOfRange(2, plain.size)
        val draft = primaryWith(TestContainer.mpf(0, 0, 0))
        val hdr = primaryWith(TestContainer.mpf(draft.size, draft.size - (mpfAt + 8), gain.size)) + gain
        val png = encode(Bitmap.CompressFormat.PNG).let { p ->
            p.copyOfRange(0, 33) +
                TestMetadata.pngChunk("iTXt", TestContainer.bytes("XML:com.adobe.xmp\u0000\u0000\u0000\u0000\u0000") + TestMetadata.xmpText().toByteArray()) +
                p.copyOfRange(33, p.size)
        }
        val verdicts = listOf(
            Triple("live control, the picker blanked the GPS and nothing else", picked, false),
            Triple("a place in the XMP", TestExif.insert(picked, TestContainer.xmp(TestContainer.XMP_LOCATION_ATTRIBUTES)), true),
            Triple("a motion clip with its place", picked + clip, true),
            Triple("a clip that does not parse", picked + clip.copyOf().also { it[24] = 0x7F }, true),
            Triple("a GPS in the Ultra HDR gain map", hdr, true),
            Triple("a PNG whose XMP names the place", png, true),
        ).map { (name, bytes, expected) -> "$name: ${PhotoLocation.located(bytes) == expected}" }
        assertEquals(verdicts.map { it.substringBefore(':') + ": true" }, verdicts)
    }

    @Test
    fun a_heif_is_told_by_any_of_its_brands() {
        // The fixture's ftyp: major brand "heic", compatible "mif1", "heic", "miaf".
        val heic = TestMetadata.heic.copyOf().also { TestContainer.bytes("abcd").copyInto(it, 8) }
        assertTrue("premise: the HEIF reader takes it by its compatible brand", HeifMetadata.clean(heic) is PhotoLocation.Clean.Cleaned)
        assertEquals("told as HEIF", PhotoMetadata.Format.HEIF, PhotoMetadata.formatOf(heic))
        val sent = runBlocking { fileSendSource(true) { heic.inputStream() } }
        assertTrue("\"File\" cleans it, not as picked: $sent", sent is FileSendSource.Cleaned)
        val video = TestContainer.motionClip()
        assertEquals("live control: an MP4 is not a HEIF", null, PhotoMetadata.formatOf(video))
    }
}
