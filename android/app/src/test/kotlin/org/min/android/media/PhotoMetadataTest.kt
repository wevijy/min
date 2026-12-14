// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.media.ExifInterface
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode
import java.io.ByteArrayOutputStream

/**
 * TASK-715 (decision 2026-12-14): "Remove metadata" takes out all of it
 * — Exif (camera, serial number, time, author, place), XMP, IPTC, comments,
 * text chunks — from JPEG, PNG, WebP and HEIC, and keeps what the picture
 * needs: the orientation, the colour profile, and what holds a motion photo's
 * video and an Ultra HDR gain map. Pixels, and the kept fields, the same.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PhotoMetadataTest {

    private val bitmap = Bitmap.createBitmap(64, 48, Bitmap.Config.ARGB_8888).apply {
        eraseColor(Color.rgb(200, 80, 20))
        setPixel(3, 5, Color.rgb(10, 200, 30))
    }

    private fun encode(format: Bitmap.CompressFormat, b: Bitmap = bitmap) =
        ByteArrayOutputStream().also { b.compress(format, 90, it) }.toByteArray()

    private fun cleaned(source: ByteArray): ByteArray {
        val result = PhotoMetadata.clean(source)
        assertTrue("cleaned, not refused: $result", result is PhotoLocation.Clean.Cleaned)
        return (result as PhotoLocation.Clean.Cleaned).bytes
    }

    private fun pixels(bytes: ByteArray): IntArray {
        val b = BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
        assertNotNull("decodes", b)
        return IntArray(b.width * b.height).also { b.getPixels(it, 0, b.width, 0, 0, b.width, b.height) }
    }

    private fun count(haystack: ByteArray, needle: String): Int {
        val n = TestContainer.bytes(needle)
        return (0..haystack.size - n.size).count { i -> n.indices.all { haystack[i + it] == n[it] } }
    }

    /** No planted metadata in [out], raw or by the platform reader; the orientation kept; the same pixels as [source]. */
    private fun assertBare(source: ByteArray, out: ByteArray, orientation: Int = TestMetadata.ORIENTATION) {
        assertTrue("premise: planted", TestMetadata.found(source).isNotEmpty())
        assertEquals("metadata left in the bytes", emptyList<String>(), TestMetadata.found(out))
        val exif = TestExif.exif(out)
        for (tag in listOf(ExifInterface.TAG_MAKE, ExifInterface.TAG_MODEL, ExifInterface.TAG_DATETIME, ExifInterface.TAG_GPS_LATITUDE)) {
            assertNull("$tag still read", exif.getAttribute(tag))
        }
        assertEquals("the orientation stays", orientation, exif.getAttributeInt(ExifInterface.TAG_ORIENTATION, 0))
        assertArrayEquals("the same pixels", pixels(source), pixels(out))
    }

    /** Each case judged on its own, so a red run names every one that fails. */
    private fun verdicts(cases: List<Pair<String, () -> Unit>>) {
        val out = cases.map { (name, check) ->
            try {
                check()
                "$name ok"
            } catch (e: AssertionError) {
                "$name: ${e.message}"
            }
        }
        assertEquals(cases.map { "${it.first} ok" }, out)
    }

    @Test
    fun every_format_leaves_without_metadata() {
        verdicts(
            listOf(
                "JPEG photo" to ::jpegPhoto,
                "JPEG motion photo" to ::jpegMotionPhoto,
                "JPEG Ultra HDR" to ::jpegUltraHdr,
                "PNG" to ::png,
                "WebP" to ::webp,
                "HEIC" to ::heic,
            ),
        )
    }

    /** A plain camera JPEG: its XMP holds nothing structural, so no XMP is left at all. */
    private fun jpegPhoto() {
        val xmp = TestContainer.xmp(
            TestContainer.XMP_LOCATION_ATTRIBUTES + TestMetadata.XMP_TELLING_ATTRIBUTES,
            TestContainer.XMP_LOCATION_ELEMENTS + TestMetadata.XMP_TELLING_CHILDREN,
        )
        val source = TestMetadata.jpeg(encode(Bitmap.CompressFormat.JPEG), xmp)

        val out = cleaned(source)

        assertEquals("every length kept", source.size, out.size)
        assertBare(source, out)
        for (gone in listOf("http://ns.adobe.com/xap/1.0/", "x:xmpmeta", "Photoshop 3.0")) assertEquals("$gone gone", 0, count(out, gone))
        assertEquals("the colour profile kept", 1, count(out, String(TestMetadata.icc(), Charsets.ISO_8859_1)))
    }

    /** Exif, XMP (with the motion photo's structure), ICC, IPTC, COM; a clip that names its camera and place. */
    private fun jpegMotionPhoto() {
        val clip = TestContainer.motionClip(camera = true)
        val xmp = TestContainer.xmp(
            TestContainer.XMP_LOCATION_ATTRIBUTES + TestMetadata.XMP_TELLING_ATTRIBUTES +
                "    GCamera:MotionPhoto=\"1\"\n    GCamera:MotionPhotoVersion=\"1\"\n" +
                "    GCamera:MicroVideo=\"1\"\n    GCamera:MicroVideoOffset=\"${clip.size}\"\n",
            TestContainer.XMP_LOCATION_ELEMENTS + TestMetadata.XMP_TELLING_CHILDREN +
                TestContainer.directory("video/mp4", "MotionPhoto", clip.size),
        )
        val primary = TestMetadata.jpeg(encode(Bitmap.CompressFormat.JPEG), xmp)
        val source = primary + clip

        val out = cleaned(source)

        assertEquals("every length kept", source.size, out.size)
        assertBare(source, out)
        for (kept in listOf(
            "GCamera:MicroVideoOffset=\"${clip.size}\"",
            "GCamera:MotionPhoto=\"1\"",
            "Item:Semantic=\"MotionPhoto\" Item:Length=\"${clip.size}\"",
            "<Container:Directory>",
        )) {
            assertEquals("$kept kept in the XMP", 1, count(out, kept))
        }
        val icc = TestMetadata.icc()
        assertEquals("the colour profile kept", 1, count(out, String(icc, Charsets.ISO_8859_1)))
        val outClip = out.copyOfRange(out.size - clip.size, out.size)
        val mdat = 64 + 8
        assertArrayEquals("the clip's samples in place", clip.copyOfRange(clip.size - mdat, clip.size), outClip.copyOfRange(clip.size - mdat, clip.size))
        assertEquals("the clip's creation time zeroed", 0, count(outClip, "\u007Fÿ\u0000\u0000"))
    }

    /** An Ultra HDR JPEG whose primary also has IPTC and a comment: the gain map and `hdrgm` stay. */
    private fun jpegUltraHdr() {
        val gainPlain = encode(Bitmap.CompressFormat.JPEG, Bitmap.createBitmap(16, 12, Bitmap.Config.ARGB_8888).apply { eraseColor(Color.GRAY) })
        val (hdr, mpfAt) = TestContainer.ultraHdr(encode(Bitmap.CompressFormat.JPEG), gainPlain)
        // Put right after the primary's SOI: the MPF header and the gain map move together,
        // and MPF counts its offsets from its own header, so they stay valid.
        val source = TestExif.insert(hdr, TestMetadata.iptc() + TestMetadata.comment())
        val at = mpfAt + TestMetadata.iptc().size + TestMetadata.comment().size
        val (gainAt, gainSize) = TestContainer.mpfSecondImage(source, at)
        assertEquals("premise: MPF points at the gain map", 0xD8, source[gainAt + 1].toInt() and 0xFF)

        val out = cleaned(source)

        assertEquals("every length kept", source.size, out.size)
        assertEquals("metadata left in the bytes", emptyList<String>(), TestMetadata.found(out))
        for (raw in listOf(TestExif.rationals(TestExif.LATITUDE, false), TestContainer.bytes(TestExif.MAKE + "\u0000"))) {
            assertEquals("the primary's and the gain map's Exif gone", -1, TestExif.indexOf(out, raw))
        }
        assertEquals("hdrgm kept in both XMP", 2, count(out, "hdrgm:Version=\"1.0\""))
        assertEquals("the directory kept", 1, count(out, "Item:Semantic=\"GainMap\" Item:Length=\"$gainSize\""))
        val gain = out.copyOfRange(gainAt, gainAt + gainSize)
        assertArrayEquals("the gain map's pixels", pixels(source.copyOfRange(gainAt, gainAt + gainSize)), pixels(gain))
        assertArrayEquals("the primary's pixels", pixels(source), pixels(out))
        assertEquals("orientation 90 kept", TestExif.ORIENTATION, TestExif.exif(out).getAttributeInt(ExifInterface.TAG_ORIENTATION, 0))
    }

    private fun png() {
        val source = TestMetadata.png(encode(Bitmap.CompressFormat.PNG), TestMetadata.xmpText())

        val out = cleaned(source)

        assertBare(source, out)
        assertEquals("the colour profile kept", 1, count(out, String(TestMetadata.iccp(), Charsets.ISO_8859_1)))
        for (chunk in listOf("tEXt", "zTXt", "iTXt", "tIME")) assertEquals("$chunk gone", 0, count(out, chunk))
    }

    private fun webp() {
        val plain = encode(Bitmap.CompressFormat.WEBP_LOSSLESS)
        val source = TestMetadata.webp(plain, bitmap.width, bitmap.height, TestMetadata.xmpText())

        val out = cleaned(source)

        assertBare(source, out)
        assertEquals("the colour profile kept", 1, count(out, String(TestMetadata.webpChunk("ICCP", TestMetadata.PROFILE), Charsets.ISO_8859_1)))
        assertEquals("no XMP chunk", 0, count(out, "XMP "))
        assertEquals("the RIFF size matches", out.size - 8, (0..3).sumOf { (out[4 + it].toInt() and 0xFF) shl (8 * it) })
        assertEquals("VP8X flags: ICC and EXIF (the orientation), no XMP", 0x20 or 0x08, out[20].toInt() and (0x20 or 0x08 or 0x04))
    }

    /**
     * A real encoder's HEIC: the Exif and XMP items are blanked in place; the
     * rest of the file — `ftyp`, `meta` with `irot`, the image item in
     * `mdat` — byte for byte. Robolectric decodes no HEIC, so the image is
     * judged by its bytes; the Exif left is read by the minimal reader.
     */
    private fun heic() {
        val source = TestMetadata.heic
        val out = cleaned(source)

        assertEquals("every length kept", source.size, out.size)
        assertTrue("premise: planted", TestMetadata.found(source).isNotEmpty())
        assertEquals("metadata left in the bytes", emptyList<String>(), TestMetadata.found(out))
        val mdat = TestExif.indexOf(source, TestContainer.bytes("mdat")) - 4
        assertArrayEquals("ftyp and meta byte for byte", source.copyOfRange(0, mdat), out.copyOfRange(0, mdat))
        // iloc version 0, offset/length/base 4 bytes each: item 1 (the image) is the first entry.
        val iloc = TestExif.indexOf(source, TestContainer.bytes("iloc")) + 4
        assertEquals("premise: iloc v0 with 4-byte fields", 0x4440, ((source[iloc + 4].toInt() and 0xFF) shl 8) or (source[iloc + 5].toInt() and 0xFF))
        fun u32(at: Int) = (0..3).fold(0) { v, i -> (v shl 8) or (source[at + i].toInt() and 0xFF) }
        val entry = iloc + 8
        val start = u32(entry + 4) + u32(entry + 10)
        val length = u32(entry + 14)
        assertArrayEquals("the image item byte for byte", source.copyOfRange(start, start + length), out.copyOfRange(start, start + length))
        val tiff = TestExif.indexOf(out, byteArrayOf(0x4D, 0x4D, 0, 42))
        assertTrue("an Exif TIFF is left", tiff > 0)
        assertEquals("the Exif keeps the orientation", TestMetadata.ORIENTATION, MinimalExif.orientation(out, tiff, out.size))
        assertEquals("and nothing else: one entry", 1, ((out[tiff + 8].toInt() and 0xFF) shl 8) or (out[tiff + 9].toInt() and 0xFF))
    }

    /**
     * TASK-750 AC#2 (decided 2026-12-14): on the real encoder's HEIC with GPS
     * and camera metadata, the XMP item is left as a block of zeros of its
     * own length, at its own place: no byte of it remains, and no item moves
     * (HEIC is blanked in place, `iloc` untouched). The file reads again:
     * a second pass finds nothing left to do. The XMP item is the third
     * `iloc` entry (item 3, `mime` `application/rdf+xml` in `iinf`).
     */
    @Test
    fun a_located_heic_keeps_only_a_zeroed_xmp_block_of_its_length() {
        val source = TestMetadata.heic
        val out = cleaned(source)
        val iloc = TestExif.indexOf(source, TestContainer.bytes("iloc")) + 4
        fun u16(at: Int) = ((source[at].toInt() and 0xFF) shl 8) or (source[at + 1].toInt() and 0xFF)
        fun u32(at: Int) = (0..3).fold(0) { v, i -> (v shl 8) or (source[at + i].toInt() and 0xFF) }
        assertEquals("premise: iloc v0 with 4-byte fields", 0x4440, u16(iloc + 4))
        assertEquals("premise: three items", 3, u16(iloc + 6))
        val xmpEntry = iloc + 8 + 2 * 18
        assertEquals("premise: the third entry is item 3, the XMP", 3, u16(xmpEntry))
        val start = u32(xmpEntry + 4) + u32(xmpEntry + 10)
        val length = u32(xmpEntry + 14)
        val xmp = source.copyOfRange(start, start + length).toString(Charsets.ISO_8859_1)
        assertTrue("premise: the item is the XMP with the location: $xmp", "x:xmpmeta" in xmp && "GPSLatitude" in xmp)

        assertEquals("the file keeps its length", source.size, out.size)
        assertArrayEquals("the iloc is untouched", source.copyOfRange(iloc, iloc + 8 + 3 * 18), out.copyOfRange(iloc, iloc + 8 + 3 * 18))
        val block = out.copyOfRange(start, start + length)
        assertEquals("the XMP block is zeros of its length", List(length) { 0.toByte() }, block.toList())
        assertEquals("no metadata signature left", emptyList<String>(), TestMetadata.found(out))
        assertTrue("it reads again, nothing left to do", PhotoMetadata.clean(out).let { it is PhotoLocation.Clean.Cleaned && it.bytes.contentEquals(out) })
    }

    /** Fail closed for HEIC: a box or an item it does not read is refused, not handed back. */
    @Test
    fun a_heic_that_does_not_read_is_refused() {
        val source = TestMetadata.heic
        assertTrue("live control: the fixture cleans", PhotoMetadata.clean(source) is PhotoLocation.Clean.Cleaned)
        val refused = PhotoLocation.Clean.Refused(PhotoLocation.Reason.UNREADABLE)
        assertEquals("an unknown top-level box", refused, PhotoMetadata.clean(source + TestContainer.box("moov", ByteArray(8))))
        val protectedExif = source.copyOf().also {
            val type = TestExif.indexOf(it, TestContainer.bytes("Exif\u0000"))
            it[type - 1] = 1 // item_protection_index of the Exif item's infe
        }
        assertEquals("a protected Exif item", refused, PhotoMetadata.clean(protectedExif))
        assertEquals("truncated", refused, PhotoMetadata.clean(source.copyOfRange(0, source.size - 40)))
    }
}
