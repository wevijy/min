// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64
import java.util.zip.CRC32
import java.util.zip.Deflater

/**
 * TASK-715 (decision 2026-12-14): photo metadata of every kind the clean
 * must take out, and the fields it must keep, planted by hand so each can be
 * looked for raw in the result.
 *
 * - [tiff]: Exif IFD0 {Make, Model, Orientation, Software, DateTime,
 *   Artist, Exif IFD, GPS IFD}, Exif IFD {DateTimeOriginal,
 *   BodySerialNumber}, GPS IFD {latitude, longitude} (TIFF 6.0, Exif 2.32);
 * - JPEG: [exif] APP1, [iptc] APP13 (Photoshop 3.0, IPTC IIM 2:120), [comment]
 *   COM, [icc] APP2, [xmp] with creator, creation date and camera blob;
 * - PNG: `eXIf`, `tEXt`, `zTXt`, `iTXt` (XMP), `tIME`, `iCCP` ([png]);
 * - WebP: `VP8X`, `ICCP`, `EXIF`, `XMP ` ([webp]);
 * - HEIC: [heic], made by a real encoder.
 */
internal object TestMetadata {
    const val MAKE = "PhoneMake"
    const val MODEL = "ModelX"
    const val SOFTWARE = "AppSoftware"
    const val ARTIST = "ArtistName"
    const val TIME = "2026:12:14 10:00:00"
    const val SERIAL = "SER123456"
    const val COMMENT = "CommentText"
    const val CAPTION = "IptcCaption"
    const val CREATOR = "CreatorName"
    const val XMP_TIME = "2026-12-14T10:00:00"
    const val ORIENTATION = 6

    /** Everything planted that must not leave, as text. */
    val NEEDLES = listOf(
        MAKE, MODEL, SOFTWARE, ARTIST, "2026:12:14", "2026-12-14", SERIAL, COMMENT, CAPTION, CREATOR,
        TestContainer.XMP_LATITUDE, TestContainer.CITY, TestContainer.ISO6709,
    )

    /** What of [NEEDLES] is in [bytes], and whether the Exif latitude is there raw. */
    fun found(bytes: ByteArray): List<String> =
        NEEDLES.filter { TestExif.indexOf(bytes, TestContainer.bytes(it)) >= 0 } +
            listOf(true, false).filter { TestExif.indexOf(bytes, TestExif.rationals(TestExif.LATITUDE, it)) >= 0 }
                .map { "latitude (${if (it) "MM" else "II"})" }

    // --- TIFF ---

    private class Entry(val tag: Int, val type: Int, val count: Int, val value: (ByteBuffer, IntArray) -> Unit, val size: Int)

    private fun ascii(tag: Int, s: String): Entry {
        val v = (s + "\u0000").toByteArray(Charsets.US_ASCII)
        return Entry(tag, 2, v.size, { b, _ -> b.put(v) }, v.size)
    }

    private fun rational(tag: Int, values: LongArray) =
        Entry(tag, 5, values.size / 2, { b, _ -> values.forEach { b.putInt(it.toInt()) } }, values.size * 4)

    private fun short(tag: Int, v: Int) = Entry(tag, 3, 1, { b, _ -> b.putShort(v.toShort()).putShort(0) }, 4)

    private fun pointer(tag: Int, ifd: Int) = Entry(tag, 4, 1, { b, at -> b.putInt(at[ifd]) }, 4)

    /** The TIFF of [tiff]'s doc, little- or big-endian. */
    fun tiff(bigEndian: Boolean = false): ByteArray {
        val ifds = listOf(
            listOf(
                ascii(0x010F, MAKE), ascii(0x0110, MODEL), short(0x0112, ORIENTATION), ascii(0x0131, SOFTWARE),
                ascii(0x0132, TIME), ascii(0x013B, ARTIST), pointer(0x8769, 1), pointer(0x8825, 2),
            ),
            listOf(ascii(0x9003, TIME), ascii(0xA431, SERIAL)),
            listOf(
                ascii(0x0001, "N"), rational(0x0002, TestExif.LATITUDE),
                ascii(0x0003, "E"), rational(0x0004, TestExif.LONGITUDE),
            ),
        )
        fun outOfLine(e: Entry) = if (e.size > 4) e.size + (e.size and 1) else 0
        val at = IntArray(ifds.size)
        var pos = 8
        ifds.forEachIndexed { i, entries ->
            at[i] = pos
            pos += 2 + 12 * entries.size + 4 + entries.sumOf { outOfLine(it) }
        }
        val b = ByteBuffer.allocate(pos).order(if (bigEndian) ByteOrder.BIG_ENDIAN else ByteOrder.LITTLE_ENDIAN)
        b.put(if (bigEndian) byteArrayOf(0x4D, 0x4D) else byteArrayOf(0x49, 0x49)).putShort(42).putInt(8)
        ifds.forEachIndexed { i, entries ->
            var data = at[i] + 2 + 12 * entries.size + 4
            b.position(at[i])
            b.putShort(entries.size.toShort())
            for (e in entries) {
                b.putShort(e.tag.toShort()).putShort(e.type.toShort()).putInt(e.count)
                if (e.size <= 4) {
                    val start = b.position()
                    e.value(b, at)
                    while (b.position() < start + 4) b.put(0)
                } else {
                    b.putInt(data)
                    val back = b.position()
                    b.position(data)
                    e.value(b, at)
                    data += outOfLine(e)
                    b.position(back)
                }
            }
            b.putInt(0)
        }
        return b.array()
    }

    // --- JPEG segments ---

    fun exif(bigEndian: Boolean = false) = TestContainer.segment(0xE1, TestContainer.bytes("Exif\u0000\u0000") + tiff(bigEndian))

    fun comment() = TestContainer.segment(0xFE, TestContainer.bytes(COMMENT))

    /** APP13: Photoshop 3.0, one 8BIM IPTC resource (0x0404) with the caption 2:120. */
    fun iptc(): ByteArray {
        val caption = TestContainer.bytes(CAPTION)
        val iim = byteArrayOf(0x1C, 2, 120, 0, caption.size.toByte()) + caption
        val padded = if (iim.size % 2 == 1) iim + 0 else iim
        val resource = TestContainer.bytes("8BIM") + byteArrayOf(0x04, 0x04, 0, 0) + TestContainer.int32(iim.size) + padded
        return TestContainer.segment(0xED, TestContainer.bytes("Photoshop 3.0\u0000") + resource)
    }

    /** A colour profile's bytes: a plausible 132-byte ICC header with no tags. */
    val PROFILE: ByteArray = ByteBuffer.allocate(132).apply {
        putInt(132).put(TestContainer.bytes("none")).putInt(0x0430_0000)
        put(TestContainer.bytes("mntrRGB XYZ ")).put(ByteArray(12)).put(TestContainer.bytes("acsp"))
        position(128)
        putInt(0)
    }.array()

    fun icc() = TestContainer.segment(0xE2, TestContainer.bytes("ICC_PROFILE\u0000") + byteArrayOf(1, 1) + PROFILE)

    /** XMP attributes and children that are camera, time and author, next to any structure. */
    const val XMP_TELLING_ATTRIBUTES =
        "    xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\"\n    xmlns:dc=\"http://purl.org/dc/elements/1.1/\"\n" +
            "    xmp:CreateDate=\"$XMP_TIME\"\n    xmp:CreatorTool=\"$SOFTWARE\"\n    GCamera:HdrPlusMakernote=\"$SERIAL\"\n"
    const val XMP_TELLING_CHILDREN = "   <dc:creator><rdf:Seq><rdf:li>$CREATOR</rdf:li></rdf:Seq></dc:creator>\n"

    /** [plain] with every JPEG metadata segment of this object after its SOI, the XMP being [xmp]. */
    fun jpeg(plain: ByteArray, xmp: ByteArray): ByteArray =
        plain.copyOfRange(0, 2) + exif() + xmp + icc() + iptc() + comment() + plain.copyOfRange(2, plain.size)

    // --- PNG ---

    fun pngChunk(type: String, data: ByteArray): ByteArray {
        val t = TestContainer.bytes(type)
        val crc = CRC32().apply {
            update(t)
            update(data)
        }.value
        return TestContainer.int32(data.size) + t + data + TestContainer.int32(crc.toInt())
    }

    private fun deflate(b: ByteArray): ByteArray {
        val d = Deflater().apply {
            setInput(b)
            finish()
        }
        val out = ByteArrayOutputStream()
        val buf = ByteArray(1024)
        while (!d.finished()) out.write(buf, 0, d.deflate(buf))
        return out.toByteArray()
    }

    fun iccp() = pngChunk("iCCP", TestContainer.bytes("icc\u0000\u0000") + deflate(PROFILE))

    /** [plain] (a PNG) with every PNG metadata chunk of this object right after its IHDR; [xmp] is the XMP text. */
    fun png(plain: ByteArray, xmp: String): ByteArray {
        val ihdrEnd = 8 + 25
        val chunks = iccp() +
            pngChunk("eXIf", tiff(bigEndian = true)) +
            pngChunk("tEXt", TestContainer.bytes("Author\u0000$ARTIST")) +
            pngChunk("zTXt", TestContainer.bytes("Comment\u0000\u0000") + deflate(TestContainer.bytes(COMMENT))) +
            pngChunk("iTXt", TestContainer.bytes("XML:com.adobe.xmp\u0000\u0000\u0000\u0000\u0000") + xmp.toByteArray(Charsets.UTF_8)) +
            pngChunk("tIME", byteArrayOf(0x07, 0xEA.toByte(), 12, 14, 10, 0, 0))
        return plain.copyOfRange(0, ihdrEnd) + chunks + plain.copyOfRange(ihdrEnd, plain.size)
    }

    // --- WebP ---

    private fun le32(v: Int) = byteArrayOf(v.toByte(), (v shr 8).toByte(), (v shr 16).toByte(), (v shr 24).toByte())

    fun webpChunk(type: String, data: ByteArray): ByteArray =
        TestContainer.bytes(type) + le32(data.size) + data + (if (data.size % 2 == 1) byteArrayOf(0) else ByteArray(0))

    /**
     * The WebP [plain] ([width] x [height]) rebuilt extended: `VP8X` (its
     * flags plus ICC, EXIF, XMP), `ICCP`, the image chunks of [plain]
     * (`ALPH`, `VP8 `, `VP8L`), `EXIF`, `XMP `.
     */
    fun webp(plain: ByteArray, width: Int, height: Int, xmp: String): ByteArray {
        val image = ByteArrayOutputStream()
        var flags = 0x20 or 0x08 or 0x04
        var pos = 12
        while (pos + 8 <= plain.size) {
            val type = String(plain, pos, 4, Charsets.ISO_8859_1)
            val size = (0..3).sumOf { (plain[pos + 4 + it].toInt() and 0xFF) shl (8 * it) }
            val end = pos + 8 + size + (size and 1)
            if (type == "VP8X") flags = flags or (plain[pos + 8].toInt() and 0xFF)
            if (type in listOf("ALPH", "VP8 ", "VP8L")) image.write(plain, pos, end - pos)
            pos = end
        }
        val canvas = byteArrayOf(
            (width - 1).toByte(), ((width - 1) shr 8).toByte(), ((width - 1) shr 16).toByte(),
            (height - 1).toByte(), ((height - 1) shr 8).toByte(), ((height - 1) shr 16).toByte(),
        )
        val body = TestContainer.bytes("WEBP") +
            webpChunk("VP8X", byteArrayOf(flags.toByte(), 0, 0, 0) + canvas) +
            webpChunk("ICCP", PROFILE) +
            image.toByteArray() +
            webpChunk("EXIF", tiff()) +
            webpChunk("XMP ", xmp.toByteArray(Charsets.UTF_8))
        return TestContainer.bytes("RIFF") + le32(body.size) + body
    }

    /** An XMP packet with a location, a creator and a creation date. */
    fun xmpText(): String =
        "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">" +
            "<rdf:Description rdf:about=\"\" xmlns:exif=\"http://ns.adobe.com/exif/1.0/\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\"" +
            " xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\" exif:GPSLatitude=\"${TestContainer.XMP_LATITUDE}\" xmp:CreateDate=\"$XMP_TIME\">" +
            "<dc:creator><rdf:Seq><rdf:li>$CREATOR</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>"

    // --- HEIC ---

    /**
     * A 64x48 HEIC made by a real encoder: Pillow 13.0 wrote a JPEG with the
     * Exif of [tiff]'s doc (Orientation 6, GPS) and the XMP of [xmpText], and
     * `heif-enc` (libheif 1.23.7, `-q 50`) turned it into HEIC, carrying the
     * Exif and the XMP over as items (`Exif`, `mime` `application/rdf+xml`)
     * in `mdat`, with `iloc` version 0.
     */
    val heic: ByteArray
        get() = Base64.getDecoder().decode(HEIC)

    private const val HEIC =
        "AAAAHGZ0eXBoZWljAAAAAG1pZjFoZWljbWlhZgAAAg9tZXRhAAAAAAAAACFoZGxyAAAAAAAAAABwaWN0AAAAAAAAAAAAAAAAAAAA" +
        "AEZpbG9jAAAAAERAAAMAAQAAAAACMwABAAAAAAAAAB0AAgAAAAACUAABAAAAAAAAAVIAAwAAAAADogABAAAAAAAAAbYAAABiaWlu" +
        "ZgAAAAAAAwAAABVpbmZlAgAAAAABAABodmMxAAAAABVpbmZlAgAAAQACAABFeGlmAAAAACppbmZlAgAAAQADAABtaW1lAGFwcGxp" +
        "Y2F0aW9uL3JkZit4bWwAAAAAAA5waXRtAAAAAAABAAABBGlwcnAAAADjaXBjbwAAAHNodmNDAQNwAAAAkAAAAAAAHvAA/P34+AAA" +
        "DwNgAAEAGEABDAH//wNwAAADAJAAAAMAAAMAHroCQGEAAQAnQgEBA3AAAAMAkAAAAwAAAwAeoCCBBZbq5Ka5sCAAAAMDIAAAAwAh" +
        "YgABAAZEAcFzwIkAAAATY29scm5jbHgAAQANAAaAAAAAFGlzcGUAAAAAAAAAQAAAAEAAAAAoY2xhcAAAAEAAAAABAAAAMAAAAAEA" +
        "AAAAAAAAAv////AAAAACAAAAEHBpeGkAAAAAAwgICAAAAAlpcm90AwAAABlpcG1hAAAAAAAAAAEAAQaBAgMFhIYAAAAoaXJlZgAA" +
        "AAAAAAAOY2RzYwACAAEAAQAAAA5jZHNjAAMAAQABAAADLW1kYXQAAAAZKAGvE4D4EOGn//Vaj/+0Fzw+pRi/OikM+AAAAABNTQAq" +
        "AAAACAAIAQ8AAgAAAAoAAABuARAAAgAAAAcAAAB4ARIAAwAAAAEABgAAATEAAgAAAAwAAACAATIAAgAAABQAAACMATsAAgAAAAsA" +
        "AACgh2kABAAAAAEAAACsiCUABAAAAAEAAADoAAAAAFBob25lTWFrZQBNb2RlbFgAAEFwcFNvZnR3YXJlADIwMjY6MTI6MTQgMTA6" +
        "MDA6MDAAQXJ0aXN0TmFtZQAAAAKQAwACAAAAFAAAAMqkMQACAAAACgAAAN4AAAAAMjAyNjoxMjoxNCAxMDowMDowMABTRVIxMjM0" +
        "NTYAAAQAAQACAAAAAk4AAAAAAgAFAAAAAwAAAR4AAwACAAAAAkUAAAAABAAFAAAAAwAAATYAAAAAAAAANwAAAAEAAAAtAAAAAQAA" +
        "AhAAAAAZAAAAJQAAAAEAAAAlAAAAAQAABrUAAABkPHg6eG1wbWV0YSB4bWxuczp4PSJhZG9iZTpuczptZXRhLyI+PHJkZjpSREYg" +
        "eG1sbnM6cmRmPSJodHRwOi8vd3d3LnczLm9yZy8xOTk5LzAyLzIyLXJkZi1zeW50YXgtbnMjIj48cmRmOkRlc2NyaXB0aW9uIHJk" +
        "ZjphYm91dD0iIiB4bWxuczpleGlmPSJodHRwOi8vbnMuYWRvYmUuY29tL2V4aWYvMS4wLyIgeG1sbnM6ZGM9Imh0dHA6Ly9wdXJs" +
        "Lm9yZy9kYy9lbGVtZW50cy8xLjEvIiB4bWxuczp4bXA9Imh0dHA6Ly9ucy5hZG9iZS5jb20veGFwLzEuMC8iIGV4aWY6R1BTTGF0" +
        "aXR1ZGU9IjU1LDQ1LjM1Mk4iIHhtcDpDcmVhdGVEYXRlPSIyMDI2LTEyLTE0VDEwOjAwOjAwIj48ZGM6Y3JlYXRvcj48cmRmOlNl" +
        "cT48cmRmOmxpPkNyZWF0b3JOYW1lPC9yZGY6bGk+PC9yZGY6U2VxPjwvZGM6Y3JlYXRvcj48L3JkZjpEZXNjcmlwdGlvbj48L3Jk" +
        "ZjpSREY+PC94OnhtcG1ldGE+"
}
