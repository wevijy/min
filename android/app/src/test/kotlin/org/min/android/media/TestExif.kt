// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.media.ExifInterface
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * TASK-713: a camera JPEG with a location, built by hand. The APP1 Exif
 * segment carries IFD0 {Make, Orientation, GPS IFD pointer 0x8825} and the
 * GPS IFD {version, latitude, longitude}; the coordinates are rationals
 * stored outside the IFD, as a camera writes them.
 *
 * The reader that checks the result is the platform's
 * [android.media.ExifInterface], not the stripper's own parser.
 */
internal object TestExif {
    const val MAKE = "Phone"
    const val ORIENTATION = ExifInterface.ORIENTATION_ROTATE_90

    /** 55°45'21.12" N, 37°37'17.17" E as numerators/denominators. */
    val LATITUDE = longArrayOf(55, 1, 45, 1, 2112, 100)
    val LONGITUDE = longArrayOf(37, 1, 37, 1, 1717, 100)

    private const val ASCII = 2
    private const val SHORT = 3
    private const val LONG = 4
    private const val RATIONAL = 5
    private const val BYTE = 1

    /** The rationals of [values] as they sit in the TIFF, to look for them raw. */
    fun rationals(values: LongArray, bigEndian: Boolean): ByteArray {
        val b = ByteBuffer.allocate(values.size * 4).order(order(bigEndian))
        values.forEach { b.putInt(it.toInt()) }
        return b.array()
    }

    private fun order(bigEndian: Boolean) = if (bigEndian) ByteOrder.BIG_ENDIAN else ByteOrder.LITTLE_ENDIAN

    /** The APP1 segment, marker and length included. */
    fun app1(bigEndian: Boolean = false): ByteArray {
        val tiff = ByteBuffer.allocate(170).order(order(bigEndian))
        tiff.put(if (bigEndian) byteArrayOf(0x4D, 0x4D) else byteArrayOf(0x49, 0x49))
        tiff.putShort(42).putInt(8)
        // IFD0 at 8: three entries, next IFD none; ends at 50.
        tiff.putShort(3)
        entry(tiff, 0x010F, ASCII, 6) { it.putInt(50) }
        entry(tiff, 0x0112, SHORT, 1) { it.putShort(ORIENTATION.toShort()).putShort(0) }
        entry(tiff, 0x8825, LONG, 1) { it.putInt(56) }
        tiff.putInt(0)
        // Make at 50.
        tiff.put("$MAKE\u0000".toByteArray(Charsets.US_ASCII))
        // GPS IFD at 56: five entries; ends at 122.
        tiff.putShort(5)
        entry(tiff, 0x0000, BYTE, 4) { it.put(byteArrayOf(2, 2, 0, 0)) }
        entry(tiff, 0x0001, ASCII, 2) { it.put(byteArrayOf('N'.code.toByte(), 0, 0, 0)) }
        entry(tiff, 0x0002, RATIONAL, 3) { it.putInt(122) }
        entry(tiff, 0x0003, ASCII, 2) { it.put(byteArrayOf('E'.code.toByte(), 0, 0, 0)) }
        entry(tiff, 0x0004, RATIONAL, 3) { it.putInt(146) }
        tiff.putInt(0)
        tiff.put(rationals(LATITUDE, bigEndian))
        tiff.put(rationals(LONGITUDE, bigEndian))
        check(tiff.position() == 170)

        val payload = "Exif\u0000\u0000".toByteArray(Charsets.US_ASCII) + tiff.array()
        val len = payload.size + 2
        return byteArrayOf(0xFF.toByte(), 0xE1.toByte(), (len shr 8).toByte(), len.toByte()) + payload
    }

    private fun entry(b: ByteBuffer, tag: Int, type: Int, count: Int, value: (ByteBuffer) -> Unit) {
        b.putShort(tag.toShort()).putShort(type.toShort()).putInt(count)
        val at = b.position()
        value(b)
        check(b.position() == at + 4)
    }

    /** [segment] put right after the SOI of [jpeg]. */
    fun insert(jpeg: ByteArray, segment: ByteArray): ByteArray =
        jpeg.copyOfRange(0, 2) + segment + jpeg.copyOfRange(2, jpeg.size)

    /** A JPEG of [bitmap] with the location segment ([app1]). */
    fun photo(bitmap: Bitmap, quality: Int = 90, bigEndian: Boolean = false): ByteArray {
        val plain = ByteArrayOutputStream().also { bitmap.compress(Bitmap.CompressFormat.JPEG, quality, it) }.toByteArray()
        return insert(plain, app1(bigEndian))
    }

    fun exif(bytes: ByteArray) = ExifInterface(ByteArrayInputStream(bytes))

    /** Whether [exif] reads a latitude and a longitude. */
    fun hasLatLong(exif: ExifInterface): Boolean = exif.getLatLong(FloatArray(2))

    /** Live control: the reader below sees the location in [source]. */
    fun assertHasLocation(source: ByteArray) {
        val exif = exif(source)
        assertTrue("premise: the source has a location", hasLatLong(exif))
        assertNotNull(exif.getAttribute(ExifInterface.TAG_GPS_LATITUDE))
    }

    /**
     * [sent] has no location, keeps the rest of the metadata, and its image
     * data is [source]'s byte for byte: everything after the location
     * segment ([segmentSize] bytes after the SOI) is the same, and so are
     * the decoded pixels.
     */
    fun assertNoLocationSamePixels(source: ByteArray, sent: ByteArray, segmentSize: Int, bigEndian: Boolean = false) {
        val exif = exif(sent)
        assertFalse("a latitude/longitude is still readable", hasLatLong(exif))
        for (tag in listOf(
            ExifInterface.TAG_GPS_LATITUDE,
            ExifInterface.TAG_GPS_LONGITUDE,
            ExifInterface.TAG_GPS_LATITUDE_REF,
            ExifInterface.TAG_GPS_VERSION_ID,
        )) {
            assertNull("$tag is still there", exif.getAttribute(tag))
        }
        for (raw in listOf(rationals(LATITUDE, bigEndian), rationals(LONGITUDE, bigEndian))) {
            assertFalse("the coordinates are still in the bytes", indexOf(sent, raw) >= 0)
        }
        assertEquals("the rest of the metadata stays", MAKE, exif.getAttribute(ExifInterface.TAG_MAKE))
        assertEquals(ORIENTATION, exif.getAttributeInt(ExifInterface.TAG_ORIENTATION, 0))

        val tail = source.copyOfRange(2 + segmentSize, source.size)
        assertArrayEquals(
            "the image data after the metadata is the same bytes",
            tail,
            sent.copyOfRange(sent.size - tail.size, sent.size),
        )
        assertArrayEquals("SOI", source.copyOfRange(0, 2), sent.copyOfRange(0, 2))
        val before = BitmapFactory.decodeByteArray(source, 0, source.size)
        val after = BitmapFactory.decodeByteArray(sent, 0, sent.size)
        assertNotNull(before)
        assertNotNull("the sent bytes decode", after)
        assertArrayEquals("the same pixels", pixels(before!!), pixels(after!!))
    }

    /**
     * TASK-715: [sent] has no metadata the platform reader finds — no
     * location, no camera — but keeps the orientation; its image data after
     * the metadata segment ([segmentSize] bytes after the SOI) is [source]'s
     * byte for byte, and so are the decoded pixels.
     */
    fun assertNoMetadataSamePixels(source: ByteArray, sent: ByteArray, segmentSize: Int) {
        val exif = exif(sent)
        assertFalse("a latitude/longitude is still readable", hasLatLong(exif))
        for (tag in listOf(ExifInterface.TAG_GPS_LATITUDE, ExifInterface.TAG_MAKE)) {
            assertNull("$tag is still there", exif.getAttribute(tag))
        }
        for (raw in listOf(rationals(LATITUDE, false), rationals(LONGITUDE, false))) {
            assertFalse("the coordinates are still in the bytes", indexOf(sent, raw) >= 0)
        }
        assertEquals("the orientation stays", ORIENTATION, exif.getAttributeInt(ExifInterface.TAG_ORIENTATION, 0))
        val tail = source.copyOfRange(2 + segmentSize, source.size)
        assertArrayEquals(
            "the image data after the metadata is the same bytes",
            tail,
            sent.copyOfRange(sent.size - tail.size, sent.size),
        )
        val before = BitmapFactory.decodeByteArray(source, 0, source.size)
        val after = BitmapFactory.decodeByteArray(sent, 0, sent.size)
        assertNotNull(before)
        assertNotNull("the sent bytes decode", after)
        assertArrayEquals("the same pixels", pixels(before!!), pixels(after!!))
    }

    private fun pixels(b: Bitmap) = IntArray(b.width * b.height).also { b.getPixels(it, 0, b.width, 0, 0, b.width, b.height) }

    fun indexOf(haystack: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }
}
