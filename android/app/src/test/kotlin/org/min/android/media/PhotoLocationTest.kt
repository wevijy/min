// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.graphics.Color
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayOutputStream

/** TASK-713: [PhotoLocation.strip] on the shapes a picked file comes in. */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PhotoLocationTest {

    private val bitmap = Bitmap.createBitmap(64, 48, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.rgb(200, 80, 20)) }

    private fun plainJpeg() = ByteArrayOutputStream().also { bitmap.compress(Bitmap.CompressFormat.JPEG, 90, it) }.toByteArray()

    private fun app1(payload: ByteArray): ByteArray {
        val len = payload.size + 2
        return byteArrayOf(0xFF.toByte(), 0xE1.toByte(), (len shr 8).toByte(), len.toByte()) + payload
    }

    @Test
    fun a_big_endian_exif_loses_its_location() {
        val source = TestExif.photo(bitmap, bigEndian = true)
        TestExif.assertHasLocation(source)
        TestExif.assertNoLocationSamePixels(source, PhotoLocation.strip(source), TestExif.app1(true).size, bigEndian = true)
    }

    @Test
    fun the_location_is_cut_in_place() {
        val source = TestExif.photo(bitmap)
        val out = PhotoLocation.strip(source)
        assertEquals("the segment keeps its length", source.size, out.size)
        val segmentEnd = 2 + TestExif.app1().size
        assertArrayEquals(source.copyOfRange(segmentEnd, source.size), out.copyOfRange(segmentEnd, out.size))
    }

    @Test
    fun a_photo_without_a_location_is_handed_back_as_is() {
        val jpeg = plainJpeg()
        assertSame(jpeg, PhotoLocation.strip(jpeg))
        val png = ByteArrayOutputStream().also { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }.toByteArray()
        assertSame("not a JPEG", png, PhotoLocation.strip(png))
        val empty = ByteArray(0)
        assertSame(empty, PhotoLocation.strip(empty))
    }

    /** What is not understood is not sent: an Exif whose GPS pointer leads nowhere goes whole. */
    @Test
    fun a_broken_exif_with_a_gps_pointer_is_dropped_whole() {
        val segment = TestExif.app1()
        // The GPS IFD pointer value (TIFF offset 8 + 2 + 2*12 + 8 = 42, after
        // the 4-byte marker/length and the 6-byte "Exif\0\0") pointed past the end.
        val at = 4 + 6 + 42
        segment[at] = 0xF0.toByte()
        segment[at + 1] = 0xFF.toByte()
        val source = TestExif.insert(plainJpeg(), segment)
        val out = PhotoLocation.strip(source)
        assertArrayEquals("only the Exif segment went", plainJpeg(), out)
    }

    private fun segment(marker: Int, payload: ByteArray): ByteArray {
        val len = payload.size + 2
        return byteArrayOf(0xFF.toByte(), marker.toByte(), (len shr 8).toByte(), len.toByte()) + payload
    }

    /**
     * Every XMP goes, whatever it says: the place has many spellings (here a
     * lower-case one and an IPTC location in an Extended XMP chunk), and a
     * clean-looking packet may point into a trailer that is cut.
     */
    @Test
    fun every_xmp_segment_is_dropped() {
        val lowerCase = app1(
            "http://ns.adobe.com/xap/1.0/\u0000<x:xmpmeta exif:gpslatitude=\"55,45.35N\"/>".toByteArray(),
        )
        val extended = app1(
            (
                "http://ns.adobe.com/xmp/extension/\u0000" + "0".repeat(32) + "\u0000\u0000\u0001\u0000" +
                    "\u0000\u0000\u0000\u0000<Iptc4xmpExt:LocationShown City=\"Moscow\"/>"
                ).toByteArray(Charsets.ISO_8859_1),
        )
        val clean = app1("http://ns.adobe.com/xap/1.0/\u0000<x:xmpmeta xmp:Rating=\"5\"/>".toByteArray())
        val plain = plainJpeg()
        for ((name, xmp) in listOf("lower-case" to lowerCase, "extended" to extended, "clean" to clean)) {
            assertArrayEquals(
                "$name XMP dropped, the image byte for byte",
                plain,
                PhotoLocation.strip(TestExif.insert(plain, xmp)),
            )
        }
        val all = TestExif.insert(TestExif.insert(TestExif.insert(plain, clean), extended), lowerCase)
        assertArrayEquals("all three at once", plain, PhotoLocation.strip(all))
    }

    /** A box of an MP4: size, type, body. */
    private fun box(type: ByteArray, body: ByteArray): ByteArray {
        val size = 8 + body.size
        return byteArrayOf((size shr 24).toByte(), (size shr 16).toByte(), (size shr 8).toByte(), size.toByte()) +
            type + body
    }

    /** A motion photo's video after the JPEG, with its own location atom (`©xyz`). */
    private val motionVideo: ByteArray = run {
        val xyz = byteArrayOf(0xA9.toByte()) + "xyz".toByteArray()
        box("ftyp".toByteArray(), "mp42isom".toByteArray()) +
            box("moov".toByteArray(), box("udta".toByteArray(), box(xyz, "+55.7558+037.6173/".toByteArray())))
    }

    @Test
    fun a_motion_photo_leaves_without_its_video() {
        val plain = plainJpeg()
        assertArrayEquals(
            "nothing after EOI, the image byte for byte",
            plain,
            PhotoLocation.strip(plain + motionVideo),
        )
        val photo = TestExif.photo(bitmap)
        val out = PhotoLocation.strip(photo + motionVideo)
        assertEquals("the trailer went", photo.size, out.size)
        assertFalse("the video's location atom is gone", TestExif.indexOf(out, motionVideo) >= 0)
        TestExif.assertNoLocationSamePixels(photo, out, TestExif.app1().size)
    }

    /**
     * MPF (an Ultra HDR gain map, burst frames): the APP2 index and the
     * secondary JPEG after the primary, which carries its own Exif GPS.
     */
    @Test
    fun an_mpf_segment_and_its_secondary_image_are_dropped() {
        val plain = plainJpeg()
        val mpf = segment(0xE2, "MPF\u0000".toByteArray() + byteArrayOf(0x49, 0x49, 0x2A, 0x00, 0x08, 0, 0, 0))
        val secondary = TestExif.photo(Bitmap.createBitmap(16, 16, Bitmap.Config.ARGB_8888))
        TestExif.assertHasLocation(secondary)
        val out = PhotoLocation.strip(TestExif.insert(plain, mpf) + secondary)
        assertArrayEquals("neither the index nor the secondary image, the primary byte for byte", plain, out)
        assertFalse(TestExif.indexOf(out, TestExif.rationals(TestExif.LATITUDE, false)) >= 0)
    }

    /** Fill bytes before a marker do not hide a segment behind them. */
    @Test
    fun fill_bytes_do_not_hide_the_location() {
        val plain = plainJpeg()
        val source = plain.copyOfRange(0, 2) + byteArrayOf(0xFF.toByte(), 0xFF.toByte()) +
            TestExif.app1() + plain.copyOfRange(2, plain.size)
        val out = PhotoLocation.strip(source)
        assertFalse(TestExif.hasLatLong(TestExif.exif(out)))
        assertFalse(TestExif.indexOf(out, TestExif.rationals(TestExif.LATITUDE, false)) >= 0)
        assertTrue(out.size == source.size)
    }
}
