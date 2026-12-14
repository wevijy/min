// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

/**
 * TASK-714: the parts of a Google motion photo and of an Ultra HDR JPEG,
 * built by hand from their public specs, each carrying a location of its own.
 *
 * - XMP: Adobe XMP Part 3 (APP1, `http://ns.adobe.com/xap/1.0/\0`), the
 *   Google container (`Container:Directory`, `Item:*`), the motion photo
 *   (`GCamera:MotionPhoto*`, `GCamera:MicroVideoOffset`) and Ultra HDR
 *   (`hdrgm:*`) properties.
 * - MPF: CIPA DC-007 (APP2 `MPF\0`, a TIFF with the MP Entry list; offsets
 *   count from the TIFF header inside the segment).
 * - The motion clip: ISO BMFF boxes, with the location as `udta/©xyz`, a
 *   3GPP `loci`, and a QuickTime `meta` key
 *   `com.apple.quicktime.location.ISO6709`.
 */
internal object TestContainer {
    /** What the planted locations say, to look for them raw in the result. */
    const val XMP_LATITUDE = "55,45.352N"
    const val XMP_LONGITUDE = "37,37.286E"
    const val CITY = "Moscow"
    const val ISO6709 = "+55.7558+037.6173"

    fun bytes(s: String) = s.toByteArray(Charsets.ISO_8859_1)

    fun segment(marker: Int, payload: ByteArray): ByteArray {
        val len = payload.size + 2
        check(len <= 0xFFFF)
        return byteArrayOf(0xFF.toByte(), marker.toByte(), (len shr 8).toByte(), len.toByte()) + payload
    }

    /** A standard XMP APP1 segment around [description] (attributes and children of one rdf:Description). */
    fun xmp(attributes: String, children: String = ""): ByteArray {
        val packet = "<?xpacket begin=\"﻿\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>" +
            "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\n" +
            " <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\n" +
            "  <rdf:Description rdf:about=\"\"\n" +
            "    xmlns:GCamera=\"http://ns.google.com/photos/1.0/camera/\"\n" +
            "    xmlns:Container=\"http://ns.google.com/photos/1.0/container/\"\n" +
            "    xmlns:Item=\"http://ns.google.com/photos/1.0/container/item/\"\n" +
            "    xmlns:hdrgm=\"http://ns.adobe.com/hdr-gain-map/1.0/\"\n" +
            "    xmlns:exif=\"http://ns.adobe.com/exif/1.0/\"\n" +
            "    xmlns:Iptc4xmpExt=\"http://iptc.org/std/Iptc4xmpExt/2008-02-29/\"\n" +
            attributes + ">\n" + children +
            "  </rdf:Description>\n </rdf:RDF>\n</x:xmpmeta>\n<?xpacket end=\"w\"?>"
        return segment(0xE1, bytes("http://ns.adobe.com/xap/1.0/\u0000") + packet.toByteArray(Charsets.UTF_8))
    }

    /** The location in XMP, both forms: two attributes, and two property elements. */
    const val XMP_LOCATION_ATTRIBUTES =
        "    exif:GPSLatitude=\"$XMP_LATITUDE\"\n    exif:GPSLongitude='$XMP_LONGITUDE'\n"
    const val XMP_LOCATION_ELEMENTS =
        "   <exif:GPSAltitude>150/1</exif:GPSAltitude>\n" +
            "   <Iptc4xmpExt:LocationCreated><rdf:Bag><rdf:li rdf:parseType=\"Resource\">" +
            "<Iptc4xmpExt:City>$CITY</Iptc4xmpExt:City></rdf:li></rdf:Bag></Iptc4xmpExt:LocationCreated>\n"

    /** The container directory: the primary, then one item of [mime]/[semantic] [length] bytes long. */
    fun directory(mime: String, semantic: String, length: Int) =
        "   <Container:Directory><rdf:Seq>\n" +
            "    <rdf:li rdf:parseType=\"Resource\"><Container:Item Item:Mime=\"image/jpeg\" Item:Semantic=\"Primary\"" +
            " Item:Length=\"0\" Item:Padding=\"0\"/></rdf:li>\n" +
            "    <rdf:li rdf:parseType=\"Resource\"><Container:Item Item:Mime=\"$mime\" Item:Semantic=\"$semantic\"" +
            " Item:Length=\"$length\"/></rdf:li>\n" +
            "   </rdf:Seq></Container:Directory>\n"

    // --- ISO BMFF ---

    fun box(type: String, body: ByteArray): ByteArray = box(bytes(type), body)

    fun box(type: ByteArray, body: ByteArray): ByteArray {
        val size = 8 + body.size
        return int32(size) + type + body
    }

    fun int32(v: Int) = byteArrayOf((v shr 24).toByte(), (v shr 16).toByte(), (v shr 8).toByte(), v.toByte())

    private val XYZ = byteArrayOf(0xA9.toByte()) + bytes("xyz")

    /** A location box: [type] with [body], or, [scrubbed], a `free` box of the same size and zero body. */
    private fun location(type: ByteArray, body: ByteArray, scrubbed: Boolean) =
        if (scrubbed) box("free", ByteArray(body.size)) else box(type, body)

    /** Payload of the clip's only chunk; `stco` points at it. */
    private val SAMPLES = ByteArray(64) { (it * 7 + 3).toByte() }

    /**
     * A motion clip: `ftyp`, `moov` (a track whose `stco` points into `mdat`,
     * the track's `udta/loci`, the movie's `udta/©xyz` and a QuickTime `meta`
     * with a location key), `mdat`. [scrubbed]: what the clean must make of
     * it, every location box a `free` box of the same size. [camera]
     * (TASK-715): the movie's `udta` also names the camera (`©mak`, a box the
     * location-only clean keeps), and `mvhd` carries a creation time.
     */
    fun motionClip(scrubbed: Boolean = false, camera: Boolean = false): ByteArray {
        val ftyp = box("ftyp", bytes("mp42\u0000\u0000\u0000\u0000isommp42"))
        val loci = location(
            bytes("loci"),
            ByteArray(4) + byteArrayOf(0x15, 0xC7.toByte()) + bytes("$CITY\u0000") + ByteArray(1) +
                int32(0x0025_0B85) + int32(0x0037_C1A0) + int32(150 shl 16) + bytes("Earth\u0000\u0000"),
            scrubbed,
        )
        val xyz = location(XYZ, byteArrayOf(0, 18, 0x15, 0xC7.toByte()) + bytes("$ISO6709/"), scrubbed)
        val keys = box(
            "keys",
            ByteArray(4) + int32(1) + int32(8 + 36) + bytes("mdta") + bytes("com.apple.quicktime.location.ISO6709"),
        )
        val item = location(
            int32(1),
            box("data", int32(1) + ByteArray(4) + bytes("$ISO6709+150.000/")),
            scrubbed,
        )
        val meta = box(
            "meta",
            box("hdlr", ByteArray(8) + bytes("mdta") + ByteArray(13)) + keys + box("ilst", item),
        )
        // stco's one chunk offset counts from the clip's start; fixed after the layout is known.
        fun layout(chunkOffset: Int): ByteArray {
            val stco = box("stco", ByteArray(4) + int32(1) + int32(chunkOffset))
            val trak = box(
                "trak",
                box("tkhd", ByteArray(84)) +
                    box("mdia", box("mdhd", ByteArray(24)) + box("minf", box("stbl", stco))) +
                    box("udta", loci),
            )
            val mak = if (camera) box(byteArrayOf(0xA9.toByte()) + bytes("mak"), bytes(TestMetadata.MAKE)) else ByteArray(0)
            // mvhd version 0: creation and modification times right after the full-box header.
            val mvhd = ByteArray(100).also { if (camera) int32(0x7FFF_0000).copyInto(it, 4) }
            val moov = box("moov", box("mvhd", mvhd) + trak + box("udta", xyz + mak) + meta)
            return ftyp + moov + box("mdat", SAMPLES)
        }
        val draft = layout(0)
        val clip = layout(draft.size - SAMPLES.size)
        check(clip.size == draft.size)
        return clip
    }

    /** The XMP of a motion photo whose clip is [clipLength] bytes long, with a location of its own. */
    fun motionXmp(clipLength: Int): ByteArray = xmp(
        XMP_LOCATION_ATTRIBUTES +
            "    GCamera:MotionPhoto=\"1\"\n    GCamera:MotionPhotoVersion=\"1\"\n" +
            "    GCamera:MotionPhotoPresentationTimestampUs=\"0\"\n" +
            "    GCamera:MicroVideo=\"1\"\n    GCamera:MicroVideoOffset=\"$clipLength\"\n",
        XMP_LOCATION_ELEMENTS + directory("video/mp4", "MotionPhoto", clipLength),
    )

    /**
     * An Exif APP1, little-endian, whose GPS IFD pointer sits in IFD1 (the
     * thumbnail's IFD, reached by IFD0's next-IFD offset) rather than in
     * IFD0: IFD0 {Make} at 8, Make at 26, IFD1 {GPS IFD} at 32, GPS IFD at
     * 50, rationals at 116.
     */
    fun exifWithGpsInIfd1(): ByteArray {
        val t = java.nio.ByteBuffer.allocate(164).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        fun entry(tag: Int, type: Int, count: Int, value: Int) {
            t.putShort(tag.toShort()).putShort(type.toShort()).putInt(count).putInt(value)
        }
        t.put(bytes("II")).putShort(42).putInt(8)
        t.putShort(1)
        entry(0x010F, 2, 6, 26)
        t.putInt(32)
        t.put(bytes("${TestExif.MAKE}\u0000"))
        t.putShort(1)
        entry(0x8825, 4, 1, 50)
        t.putInt(0)
        t.putShort(5)
        entry(0x0000, 1, 4, 0x0000_0202)
        entry(0x0001, 2, 2, 'N'.code)
        entry(0x0002, 5, 3, 116)
        entry(0x0003, 2, 2, 'E'.code)
        entry(0x0004, 5, 3, 140)
        t.putInt(0)
        t.put(TestExif.rationals(TestExif.LATITUDE, false))
        t.put(TestExif.rationals(TestExif.LONGITUDE, false))
        check(t.position() == 164)
        return segment(0xE1, bytes("Exif\u0000\u0000") + t.array())
    }

    // --- MPF ---

    private const val MP_ENTRY_TAG = 0xB002

    /**
     * An MPF APP2 segment, big-endian: MP Index IFD {version, number of
     * images, MP Entry}, two entries — the primary (offset 0) and the gain
     * map at [gainOffset] from the TIFF header, [gainSize] long.
     */
    fun mpf(primarySize: Int, gainOffset: Int, gainSize: Int): ByteArray {
        fun entry(tag: Int, type: Int, count: Int, value: ByteArray) =
            byteArrayOf((tag shr 8).toByte(), tag.toByte(), 0, type.toByte()) + int32(count) + value
        val entries = 8 + 2 + 3 * 12 + 4
        val tiff = bytes("MM") + byteArrayOf(0, 42) + int32(8) +
            byteArrayOf(0, 3) +
            entry(0xB000, 7, 4, bytes("0100")) +
            entry(0xB001, 4, 1, int32(2)) +
            entry(MP_ENTRY_TAG, 7, 32, int32(entries)) +
            int32(0) +
            int32(0x2003_0000) + int32(primarySize) + int32(0) + ByteArray(4) +
            int32(0) + int32(gainSize) + int32(gainOffset) + ByteArray(4)
        return segment(0xE2, bytes("MPF\u0000") + tiff)
    }

    /** Offset and size of the second MP entry of the MPF segment at [at] in [jpeg]; the offset made absolute. */
    fun mpfSecondImage(jpeg: ByteArray, at: Int): Pair<Int, Int> {
        val tiff = at + 8
        val entries = tiff + 8 + 2 + 3 * 12 + 4
        val second = entries + 16
        return (tiff + u32(jpeg, second + 8)) to u32(jpeg, second + 4)
    }

    /** TASK-715: a motion photo built from the JPEG [plain]: Exif GPS, the motion XMP, the clip with its location. */
    fun motionPhoto(plain: ByteArray): ByteArray {
        val clip = motionClip()
        return TestExif.insert(TestExif.insert(plain, motionXmp(clip.size)), TestExif.app1()) + clip
    }

    /**
     * TASK-715: an Ultra HDR JPEG built from the JPEGs [plain] (the primary)
     * and [gainPlain] (the gain map), each with Exif GPS and an XMP location;
     * the MPF segment of the primary starts at the returned offset.
     */
    fun ultraHdr(plain: ByteArray, gainPlain: ByteArray): Pair<ByteArray, Int> {
        val gainXmp = xmp(XMP_LOCATION_ATTRIBUTES + "    hdrgm:Version=\"1.0\"\n")
        val gain = TestExif.insert(TestExif.insert(gainPlain, gainXmp), TestExif.app1())
        val xmp = xmp(XMP_LOCATION_ATTRIBUTES + "    hdrgm:Version=\"1.0\"\n", directory("image/jpeg", "GainMap", gain.size))
        val exif = TestExif.app1()
        val mpfAt = 2 + exif.size + xmp.size
        fun primaryWith(mpf: ByteArray) = plain.copyOfRange(0, 2) + exif + xmp + mpf + plain.copyOfRange(2, plain.size)
        val draft = primaryWith(mpf(0, 0, 0))
        return primaryWith(mpf(draft.size, draft.size - (mpfAt + 8), gain.size)) + gain to mpfAt
    }

    private fun u32(b: ByteArray, at: Int) =
        ((b[at].toInt() and 0xFF) shl 24) or ((b[at + 1].toInt() and 0xFF) shl 16) or
            ((b[at + 2].toInt() and 0xFF) shl 8) or (b[at + 3].toInt() and 0xFF)
}
