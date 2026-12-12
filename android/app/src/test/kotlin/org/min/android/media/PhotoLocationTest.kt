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

    @Test
    fun an_xmp_with_coordinates_is_dropped_and_one_without_is_kept() {
        val withGps = app1(
            (
                "http://ns.adobe.com/xap/1.0/\u0000<x:xmpmeta><rdf:Description exif:GPSLatitude=\"55,45.35N\" " +
                    "exif:GPSLongitude=\"37,37.28E\"/></x:xmpmeta>"
                ).toByteArray(Charsets.UTF_8),
        )
        val clean = "http://ns.adobe.com/xap/1.0/\u0000<x:xmpmeta><rdf:Description xmp:Rating=\"5\"/></x:xmpmeta>"
        val withoutGps = app1(clean.toByteArray(Charsets.UTF_8))
        val plain = plainJpeg()
        assertArrayEquals(plain, PhotoLocation.strip(TestExif.insert(plain, withGps)))
        val kept = TestExif.insert(plain, withoutGps)
        assertSame(kept, PhotoLocation.strip(kept))
    }

    /** A motion photo carries its video after the end of the JPEG; it goes along untouched. */
    @Test
    fun what_follows_the_image_is_kept() {
        val trailer = ByteArray(4096) { (it * 31).toByte() }
        val source = TestExif.photo(bitmap) + trailer
        val out = PhotoLocation.strip(source)
        assertFalse(TestExif.hasLatLong(TestExif.exif(out)))
        assertArrayEquals(trailer, out.copyOfRange(out.size - trailer.size, out.size))
        assertEquals(source.size, out.size)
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
