// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayOutputStream

/**
 * TASK-714: the lossless clean ([PhotoLocation.clean]) of a motion photo and
 * of an Ultra HDR JPEG keeps the clip and the gain map where their pointers
 * say, without a location in any part; what it cannot clean it refuses.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PhotoCleanTest {

    private val bitmap = Bitmap.createBitmap(64, 48, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.rgb(200, 80, 20)) }
    private val gainBitmap = Bitmap.createBitmap(16, 12, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.rgb(90, 90, 90)) }

    private fun plainJpeg(b: Bitmap = bitmap) =
        ByteArrayOutputStream().also { b.compress(Bitmap.CompressFormat.JPEG, 90, it) }.toByteArray()

    private fun clean(source: ByteArray): ByteArray {
        val result = PhotoLocation.clean(source)
        assertTrue("cleaned, not refused: $result", result is PhotoLocation.Clean.Cleaned)
        return (result as PhotoLocation.Clean.Cleaned).bytes
    }

    /** No planted location in any part of [out], raw. */
    private fun assertNoLocationBytes(out: ByteArray) {
        val raw = listOf(
            "Exif latitude" to TestExif.rationals(TestExif.LATITUDE, false),
            "Exif longitude" to TestExif.rationals(TestExif.LONGITUDE, false),
            "XMP latitude" to TestContainer.bytes(TestContainer.XMP_LATITUDE),
            "XMP longitude" to TestContainer.bytes(TestContainer.XMP_LONGITUDE),
            "XMP property" to TestContainer.bytes("GPS"),
            "city" to TestContainer.bytes(TestContainer.CITY),
            "ISO 6709" to TestContainer.bytes(TestContainer.ISO6709),
        )
        for ((name, needle) in raw) assertFalse("$name is still in the bytes", TestExif.indexOf(out, needle) >= 0)
    }

    private fun assertNoExifLocation(jpeg: ByteArray, what: String) {
        val exif = TestExif.exif(jpeg)
        assertFalse("$what: a latitude/longitude is still readable", TestExif.hasLatLong(exif))
        assertEquals("$what: the rest of the metadata stays", TestExif.MAKE, exif.getAttribute(android.media.ExifInterface.TAG_MAKE))
    }

    private fun pixels(jpeg: ByteArray): IntArray {
        val b = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.size)
        assertNotNull("decodes", b)
        return IntArray(b.width * b.height).also { b.getPixels(it, 0, b.width, 0, 0, b.width, b.height) }
    }

    private fun count(haystack: ByteArray, needle: String): Int {
        val n = TestContainer.bytes(needle)
        var c = 0
        var from = 0
        while (true) {
            val i = TestExif.indexOf(haystack.copyOfRange(from, haystack.size), n)
            if (i < 0) return c
            c++
            from += i + 1
        }
    }

    /**
     * A Google motion photo: the primary JPEG (Exif GPS, XMP with the
     * location in attribute and element form next to `GCamera:MicroVideo*`
     * and `Container:Directory`), then the MP4 clip with its own location.
     */
    @Test
    fun a_motion_photo_keeps_its_video_after_the_strip() {
        val clip = TestContainer.motionClip()
        val xmp = TestContainer.motionXmp(clip.size)
        val primary = TestExif.insert(TestExif.insert(plainJpeg(), xmp), TestExif.app1())
        val source = primary + clip
        TestExif.assertHasLocation(source)
        for (needle in listOf(TestContainer.XMP_LATITUDE, TestContainer.CITY, TestContainer.ISO6709)) {
            assertEquals("premise: $needle planted", true, count(source, needle) > 0)
        }

        val out = clean(source)

        assertEquals("every length kept", source.size, out.size)
        assertNoExifLocation(out, "primary")
        assertNoLocationBytes(out)
        val video = out.copyOfRange(out.size - clip.size, out.size)
        assertArrayEquals(
            "the clip is where MicroVideoOffset/Item:Length say, the same but for its location boxes",
            TestContainer.motionClip(scrubbed = true),
            video,
        )
        for (pointer in listOf(
            "GCamera:MicroVideoOffset=\"${clip.size}\"",
            "Item:Semantic=\"MotionPhoto\" Item:Length=\"${clip.size}\"",
            "GCamera:MotionPhoto=\"1\"",
            "<Container:Directory>",
        )) {
            assertEquals("$pointer kept in the XMP", 1, count(out, pointer))
        }
        val metadataEnd = 2 + TestExif.app1().size + xmp.size
        assertArrayEquals(
            "the primary image data byte for byte",
            source.copyOfRange(metadataEnd, primary.size),
            out.copyOfRange(metadataEnd, primary.size),
        )
        assertArrayEquals("the same pixels", pixels(source), pixels(out))
    }

    /**
     * An Ultra HDR JPEG: the primary (Exif GPS, XMP `hdrgm` + directory with
     * a location, MPF APP2), then the gain map JPEG with its own Exif GPS
     * and XMP location.
     */
    @Test
    fun an_ultra_hdr_keeps_its_gain_map_after_the_strip() {
        val gainXmp = TestContainer.xmp(
            TestContainer.XMP_LOCATION_ATTRIBUTES + "    hdrgm:Version=\"1.0\"\n    hdrgm:GainMapMax=\"2.0\"\n",
        )
        val gain = TestExif.insert(TestExif.insert(plainJpeg(gainBitmap), gainXmp), TestExif.app1())
        TestExif.assertHasLocation(gain)
        val xmp = TestContainer.xmp(
            TestContainer.XMP_LOCATION_ATTRIBUTES + "    hdrgm:Version=\"1.0\"\n",
            TestContainer.XMP_LOCATION_ELEMENTS + TestContainer.directory("image/jpeg", "GainMap", gain.size),
        )
        val plain = plainJpeg()
        val exif = TestExif.app1()
        val mpfAt = 2 + exif.size + xmp.size
        fun primaryWith(mpf: ByteArray) =
            plain.copyOfRange(0, 2) + exif + xmp + mpf + plain.copyOfRange(2, plain.size)
        val draft = primaryWith(TestContainer.mpf(0, 0, 0))
        val primary = primaryWith(TestContainer.mpf(draft.size, draft.size - (mpfAt + 8), gain.size))
        val source = primary + gain
        TestExif.assertHasLocation(source)
        val (at, size) = TestContainer.mpfSecondImage(source, mpfAt)
        assertEquals("premise: MPF points at the gain map", primary.size, at)
        assertEquals(gain.size, size)

        val out = clean(source)

        assertEquals("every length kept", source.size, out.size)
        assertNoExifLocation(out, "primary")
        assertNoLocationBytes(out)
        val (outAt, outSize) = TestContainer.mpfSecondImage(out, mpfAt)
        val outGain = out.copyOfRange(outAt, outAt + outSize)
        assertEquals("the gain map starts where MPF says", 0xD8, outGain[1].toInt() and 0xFF)
        assertNoExifLocation(outGain, "gain map")
        val gainMetadataEnd = 2 + TestExif.app1().size + gainXmp.size
        assertArrayEquals(
            "the gain map's image data byte for byte",
            gain.copyOfRange(gainMetadataEnd, gain.size),
            outGain.copyOfRange(gainMetadataEnd, outGain.size),
        )
        assertArrayEquals("the gain map's pixels", pixels(gain), pixels(outGain))
        assertEquals("hdrgm kept in both XMP", 2, count(out, "hdrgm:Version=\"1.0\""))
        assertEquals("the directory kept", 1, count(out, "Item:Semantic=\"GainMap\" Item:Length=\"${gain.size}\""))
        assertArrayEquals("the primary's pixels", pixels(source), pixels(out))
    }

    private fun refused(name: String, source: ByteArray, reason: PhotoLocation.Reason) {
        assertEquals("$name: refused, not handed back", PhotoLocation.Clean.Refused(reason), PhotoLocation.clean(source))
    }

    /** What the clean cannot read, or what still reads a location after it, never leaves. */
    @Test
    fun an_unscrubbable_original_never_leaves_as_is() {
        val photo = TestExif.photo(bitmap)
        TestExif.assertHasLocation(photo)
        assertTrue("live control: a plain located photo cleans", PhotoLocation.clean(photo) is PhotoLocation.Clean.Cleaned)

        refused("empty", ByteArray(0), PhotoLocation.Reason.NOT_JPEG)
        val png = ByteArrayOutputStream().also { bitmap.compress(Bitmap.CompressFormat.PNG, 100, it) }.toByteArray()
        refused("PNG (TASK-717)", png, PhotoLocation.Reason.NOT_JPEG)
        val webp = ByteArrayOutputStream().also { bitmap.compress(Bitmap.CompressFormat.WEBP_LOSSLESS, 100, it) }.toByteArray()
        refused("WebP (TASK-717)", webp, PhotoLocation.Reason.NOT_JPEG)
        val heif = TestContainer.box("ftyp", TestContainer.bytes("heic\u0000\u0000\u0000\u0000mif1heic"))
        refused("HEIF brand (TASK-717)", heif, PhotoLocation.Reason.NOT_JPEG)
        refused("truncated before EOI", photo.copyOfRange(0, photo.size - 10), PhotoLocation.Reason.UNREADABLE)
        refused("a trailer that is neither MPF nor MP4", photo + TestExif.app1(), PhotoLocation.Reason.TRAILER)

        // The Exif GPS pointer leads past the segment (TASK-713's broken case).
        val broken = TestExif.app1()
        broken[4 + 6 + 42] = 0xF0.toByte()
        broken[4 + 6 + 43] = 0xFF.toByte()
        refused("an Exif GPS pointer that leads nowhere", TestExif.insert(plainJpeg(), broken), PhotoLocation.Reason.UNREADABLE)

        // Extended XMP: a chunk of a larger packet, split anywhere; one with a location is not cleaned.
        val extended = TestContainer.segment(
            0xE1,
            TestContainer.bytes(
                "http://ns.adobe.com/xmp/extension/\u0000" + "0".repeat(32) + "\u0000\u0000\u0000@" +
                    "\u0000\u0000\u0000\u0000" + "<rdf:Description exif:GPSLatitude=\"55,45.352N\"/>".padEnd(64),
            ),
        )
        refused("a location in Extended XMP", TestExif.insert(plainJpeg(), extended), PhotoLocation.Reason.EXTENDED_XMP)
        val unterminated = TestContainer.xmp("    exif:GPSLatitude=\"55")
        refused("an XMP that does not parse", TestExif.insert(plainJpeg(), unterminated), PhotoLocation.Reason.UNREADABLE)

        val clip = TestContainer.motionClip()
        // moov (right after the 24-byte ftyp) claims more than the file has.
        val badClip = clip.copyOf().also { it[24] = 0x7F }
        refused("a clip whose boxes do not add up", photo + badClip, PhotoLocation.Reason.TRAILER)
        refused(
            "the clip is not what the XMP points at",
            TestExif.insert(plainJpeg(), TestContainer.motionXmp(clip.size + 1)) + clip,
            PhotoLocation.Reason.TRAILER,
        )

        // The last word is the platform reader's: a GPS IFD hung off IFD1
        // instead of IFD0 is not where the scrubber looks, but it reads.
        val hidden = TestExif.insert(plainJpeg(), TestContainer.exifWithGpsInIfd1())
        TestExif.assertHasLocation(hidden)
        refused("a location the platform reader still finds", hidden, PhotoLocation.Reason.STILL_LOCATED)
    }
}
