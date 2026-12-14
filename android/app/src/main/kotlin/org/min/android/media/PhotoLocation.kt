// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.annotation.SuppressLint
import android.media.ExifInterface
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

/**
 * TASK-713 (decision 2026-12-13): a picked photo leaves without the
 * place it was taken. TASK-708 measured that it left with it: the file path
 * seals the picked file byte for byte, its Exif GPS included.
 *
 * **What is cut** from a JPEG:
 * - the GPS IFD of an Exif APP1 segment: its entries and the values they
 *   point to are zeroed, and the GPS pointer (tag 0x8825) is taken out of
 *   IFD0. The segment keeps its length, so no other offset moves, and the
 *   rest of the metadata stays: the orientation above all, without which a
 *   phone photo shows on its side. An Exif segment with a GPS pointer that
 *   does not read as a TIFF goes whole: what is not understood is not sent;
 * - every XMP APP1 segment, standard and extended, whole. XMP can name a
 *   place in many spellings (`exif:GPS*`, `Iptc4xmpExt:Location*`, vendor
 *   tags), and it is what points into the trailer (`GContainer`, `hdrgm`);
 * - the MPF APP2 segment, which points into the trailer too;
 * - everything after the primary image's EOI. A motion photo's video can
 *   carry its own location (`©xyz`, `loci`), and the secondary images of
 *   MPF (an Ultra HDR gain map, burst frames) their own Exif. So the
 *   motion clip and the HDR gain map are lost from the "original"; scrubbing
 *   them one by one is TASK-714, [clean].
 *
 * **What is not touched.** The primary image data is copied byte for byte;
 * nothing is decoded or encoded, so the original stays the original in
 * quality. Not a JPEG (PNG, WebP, HEIF, GIF): handed back as is.
 */
object PhotoLocation {
    private const val MARKER = 0xFF
    private const val STUFFED = 0x00
    private const val SOI = 0xD8
    private const val APP0 = 0xE0
    private const val APP1 = 0xE1
    private const val APP2 = 0xE2
    private const val APP14 = 0xEE
    private const val APP15 = 0xEF
    private const val COM = 0xFE
    private const val SOS = 0xDA
    private const val EOI = 0xD9
    private const val TEM = 0x01
    private const val RST0 = 0xD0
    private const val RST7 = 0xD7

    private const val TIFF_MAGIC = 42
    private const val GPS_IFD_POINTER = 0x8825
    private const val IFD_ENTRY = 12
    private const val NEXT_IFD = 4

    private val EXIF_HEADER = "Exif\u0000\u0000".toByteArray(Charsets.US_ASCII)

    /** Both the standard (`xap/1.0/`) and the extended (`xmp/extension/`) XMP. */
    private val XMP_HEADER = "http://ns.adobe.com/".toByteArray(Charsets.US_ASCII)
    private val MPF_HEADER = "MPF\u0000".toByteArray(Charsets.US_ASCII)

    /** TASK-715: APPn segments the picture needs, kept by the clean of all metadata. */
    private val ICC_HEADER = "ICC_PROFILE\u0000".toByteArray(Charsets.US_ASCII)
    private val ISO_GAIN_MAP_HEADER = "urn:iso:std:iso:ts:21496:-1\u0000".toByteArray(Charsets.US_ASCII)
    private val JFIF_HEADER = "JFIF\u0000".toByteArray(Charsets.US_ASCII)
    private val ADOBE_HEADER = "Adobe".toByteArray(Charsets.US_ASCII)
    private const val JFIF_THUMB_WIDTH = 12

    /** Bytes of one value of each TIFF field type 1..12. */
    private val TYPE_SIZE = intArrayOf(0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8)

    /** [source] without its location; [source] itself when there is none to cut. */
    fun strip(source: ByteArray): ByteArray {
        if (source.size < 4 || u8(source, 0) != MARKER || u8(source, 1) != SOI) return source
        val out = ByteArrayOutputStream(source.size)
        out.write(source, 0, 2)
        var changed = false
        var pos = 2
        var eoi = false
        while (pos + 1 < source.size && u8(source, pos) == MARKER) {
            val marker = u8(source, pos + 1)
            if (marker == MARKER) {
                // A fill byte before the marker.
                out.write(MARKER)
                pos++
                continue
            }
            if (marker == EOI || marker == TEM || marker in RST0..RST7) {
                out.write(source, pos, 2)
                pos += 2
                if (marker == EOI) {
                    eoi = true
                    break
                }
                continue
            }
            if (pos + 4 > source.size) break
            val end = pos + 2 + u16(source, pos + 2, bigEndian = true)
            if (end <= pos + 3 || end > source.size) break
            if (marker == APP1 || marker == APP2) {
                val segment = source.copyOfRange(pos, end)
                when (scrub(marker, segment)) {
                    Scrub.KEEP -> out.write(segment)
                    Scrub.CUT -> {
                        out.write(segment)
                        changed = true
                    }
                    Scrub.DROP -> changed = true
                }
            } else {
                out.write(source, pos, end - pos)
            }
            pos = end
            if (marker == SOS) {
                // The entropy-coded data, up to the next marker.
                val next = scanEnd(source, pos)
                out.write(source, pos, next - pos)
                pos = next
            }
        }
        if (eoi) {
            // Whatever follows the primary image goes: a trailer may carry a location.
            if (pos < source.size) changed = true
        } else {
            // Not read to its end (a truncated or unusual file): the rest stays as it is.
            out.write(source, pos, source.size - pos)
        }
        return if (changed) out.toByteArray() else source
    }

    /** The outcome of [clean]: the cleaned bytes, or why there are none. */
    sealed interface Clean {
        class Cleaned(val bytes: ByteArray) : Clean

        data class Refused(val reason: Reason) : Clean
    }

    /** Why [clean] refused; the caller says it in words (TASK-715). */
    enum class Reason {
        /** Not a JPEG: HEIF, PNG, WebP are TASK-717. */
        NOT_JPEG,

        /** A JPEG segment, the Exif, the XMP or the MPF index does not read. */
        UNREADABLE,

        /** Extended XMP that names a location: its chunks are not rewritten. */
        EXTENDED_XMP,

        /** Bytes after the primary image that are neither an MPF image nor an MP4 clip, or a clip the XMP does not point at. */
        TRAILER,

        /** After the clean the platform's ExifInterface still reads a location. */
        STILL_LOCATED,

        /** TASK-715: after the clean of all metadata the platform's ExifInterface still reads a camera, a time or an author. */
        STILL_TAGGED,
    }

    private class Unclean(val reason: Reason) : Exception()

    private val XMP_STANDARD = "http://ns.adobe.com/xap/1.0/\u0000".toByteArray(Charsets.US_ASCII)
    private val XMP_EXTENDED = "http://ns.adobe.com/xmp/extension/\u0000".toByteArray(Charsets.US_ASCII)
    private const val XMP_GUID = 32
    private const val MP_ENTRY_TAG = 0xB002
    private const val MP_ENTRY = 16

    /**
     * TASK-714 (decision 2026-12-13): [source] without its location in
     * any part, and without losing a part. Unlike [strip], nothing is dropped
     * and no byte moves: every edit keeps its length, so the MPF offsets
     * (from the MPF header) and the motion clip's length in the XMP (counted
     * from the end of the file) stay valid by construction.
     *
     * - the Exif GPS IFD of the primary and of every MPF image (an Ultra HDR
     *   gain map): zeroed as in [strip];
     * - standard XMP: the location properties blanked ([XmpLocation]), the
     *   container directory and the `GCamera`/`hdrgm` description kept;
     *   Extended XMP that names a location is refused, not rewritten (its
     *   chunks carry an MD5 of the whole);
     * - the motion clip after the images: location boxes turned into `free`
     *   ([Mp4Location]); its length must match what the XMP declares.
     *
     * Fail closed: whatever does not read, and a result in which the
     * platform's ExifInterface still finds a latitude, is [Clean.Refused]; the
     * original is never handed back as is. Not covered, as in [strip]:
     * MakerNote, IPTC in APP13.
     *
     * [allMetadata] (TASK-715, decision 2026-12-14; [PhotoMetadata]):
     * the same walk takes out all metadata, still in place. Every Exif
     * becomes a one-entry Exif holding the orientation, or is zeroed whole
     * when there is none ([MinimalExif]); the standard XMP keeps only what
     * holds the clip and the gain map ([XmpLocation.keepStructure]);
     * Extended XMP, IPTC, comments and every other APPn segment are zeroed,
     * marker and length left. Kept: JFIF (its thumbnail zeroed), ICC, MPF,
     * the ISO 21496-1 gain map segment, Adobe APP14 (the colour transform).
     * The clip loses its `udta`, `meta` and times as well
     * ([Mp4Location.scrub]). Then the platform reader must find no camera,
     * time or author either ([Reason.STILL_TAGGED]).
     */
    fun clean(source: ByteArray, allMetadata: Boolean = false): Clean {
        if (source.size < 4 || u8(source, 0) != MARKER || u8(source, 1) != SOI) return Clean.Refused(Reason.NOT_JPEG)
        val b = source.copyOf()
        val jpegs = try {
            walk(b, allMetadata).jpegs
        } catch (e: Unclean) {
            return Clean.Refused(e.reason)
        } catch (_: XmpLocation.Malformed) {
            return Clean.Refused(Reason.UNREADABLE)
        } catch (_: RuntimeException) {
            // A bound this parser missed (an index, a negative size): not read, so not sent.
            return Clean.Refused(Reason.UNREADABLE)
        }
        if (jpegs.any { readsLocation(b, it) }) return Clean.Refused(Reason.STILL_LOCATED)
        if (allMetadata && jpegs.any { PhotoMetadata.readsMetadata(b, it.first, it.last + 1) }) {
            return Clean.Refused(Reason.STILL_TAGGED)
        }
        return Clean.Cleaned(b)
    }

    /** TASK-715: what [PhotoMetadata.cleanOrCut] made of a picture. */
    sealed interface Scrubbed {
        /** Cleaned whole ([clean]): nothing lost. */
        class Whole(val bytes: ByteArray) : Scrubbed

        /** A part would not clean, so it was cut off ([strip]): the video, the HDR layer, the XMP. */
        class Cut(val bytes: ByteArray) : Scrubbed

        /** Neither way leaves it without a location; it must not be sent. */
        data class Refused(val reason: Reason) : Scrubbed
    }

    /**
     * TASK-716 (maintainer's device measure, 2026-12-14): whether [source] still
     * names the place it was taken — the photo picker hands an app without
     * `ACCESS_MEDIA_LOCATION` the file with its Exif GPS blanked in place,
     * so the preview says what is true of these bytes, not of the camera.
     *
     * Fail closed (review of `1883bbff`): "no place" only when every part
     * was read. Located: a non-zero latitude/longitude by the platform's
     * ExifInterface; any format but JPEG (its XMP and other parts are not
     * read here); in a JPEG, a GPS value that names a place in the Exif of
     * the primary or of any MPF image ([gpsNamesPlace]), an XMP location
     * property in any of them, a location box in the motion clip; and
     * anything that does not read, a trailer that is neither MPF nor a clip
     * included.
     */
    @SuppressLint("ExifInterface")
    fun located(source: ByteArray): Boolean {
        val latLong = FloatArray(2)
        try {
            val exif = ExifInterface(ByteArrayInputStream(source))
            if (exif.getLatLong(latLong) && (latLong[0] != 0f || latLong[1] != 0f)) return true
        } catch (_: Exception) {
            return true
        }
        if (source.size < 4 || u8(source, 0) != MARKER || u8(source, 1) != SOI) return true
        val b = source.copyOf()
        val walked = try {
            walk(b, allMetadata = false)
        } catch (_: Unclean) {
            return true
        } catch (_: XmpLocation.Malformed) {
            return true
        } catch (_: RuntimeException) {
            return true
        }
        fun changed(from: Int, to: Int) = (from until to).any { b[it] != source[it] }
        return walked.exif.any { gpsNamesPlace(source, it.first, it.last + 1) } ||
            walked.xmp.any { (from, to) -> changed(from, to) } ||
            walked.clip?.let { changed(it.first, it.last + 1) } == true
    }

    /** GPS tags that name a place: latitude, longitude, altitude, the destination, the area's name. */
    private val PLACE_GPS_TAGS = (0x0001..0x0006).toSet() + (0x0013..0x001A).toSet() + 0x001C
    private const val IFD_CHAIN = 4

    /**
     * Whether a GPS IFD of the TIFF in [b] from [from] to [to] (pointed at
     * from IFD0 or a later IFD of the chain) holds a non-zero value under a
     * tag that names a place. Zeroed values — the picker's blanking — do
     * not; what does not read does.
     */
    private fun gpsNamesPlace(b: ByteArray, from: Int, to: Int): Boolean {
        val size = to - from
        fun fits(offset: Long, length: Long) = offset >= 0 && length >= 0 && offset + length <= size
        if (size < 8) return true
        val be = when {
            u8(b, from) == 0x4D && u8(b, from + 1) == 0x4D -> true
            u8(b, from) == 0x49 && u8(b, from + 1) == 0x49 -> false
            else -> return true
        }
        if (u16(b, from + 2, be) != TIFF_MAGIC) return true
        var ifd = u32(b, from + 4, be)
        repeat(IFD_CHAIN) {
            if (ifd == 0L) return false
            if (!fits(ifd, 2)) return true
            val n = u16(b, from + ifd.toInt(), be)
            if (!fits(ifd + 2, IFD_ENTRY.toLong() * n + NEXT_IFD)) return true
            val entries = from + ifd.toInt() + 2
            for (i in 0 until n) {
                val e = entries + i * IFD_ENTRY
                if (u16(b, e, be) != GPS_IFD_POINTER) continue
                val gps = u32(b, e + 8, be)
                if (!fits(gps, 2)) return true
                val m = u16(b, from + gps.toInt(), be)
                if (!fits(gps + 2, IFD_ENTRY.toLong() * m)) return true
                for (k in 0 until m) {
                    val g = from + gps.toInt() + 2 + k * IFD_ENTRY
                    if (u16(b, g, be) !in PLACE_GPS_TAGS) continue
                    val type = u16(b, g + 2, be)
                    if (type !in 1 until TYPE_SIZE.size) return true
                    val length = TYPE_SIZE[type].toLong() * u32(b, g + 4, be)
                    val at = if (length > 4) u32(b, g + 8, be).also { if (!fits(it, length)) return true } + from else (g + 8).toLong()
                    if ((at until at + length).any { b[it.toInt()].toInt() != 0 }) return true
                }
            }
            ifd = u32(b, entries + n * IFD_ENTRY, be)
        }
        return true
    }

    /** Whether the platform reader finds a location in the JPEG at [range] of [b]; unreadable counts as found. */
    // The platform reader on purpose (AC#3 of TASK-714): an independent second reader, not a
    // new dependency; the bugs the lint check names are in releases below minSdk 29.
    @SuppressLint("ExifInterface")
    private fun readsLocation(b: ByteArray, range: IntRange): Boolean = try {
        val exif = ExifInterface(ByteArrayInputStream(b, range.first, range.last + 1 - range.first))
        exif.getLatLong(FloatArray(2)) ||
            exif.getAttribute(ExifInterface.TAG_GPS_LATITUDE) != null ||
            exif.getAttribute(ExifInterface.TAG_GPS_LONGITUDE) != null
    } catch (_: Exception) {
        true
    }

    /** What [walk] cleaned in place: each JPEG (the primary, the MPF images), their standard XMP texts and Exif TIFFs, the clip. */
    private class Walk(val jpegs: List<IntRange>, val xmp: List<Pair<Int, Int>>, val exif: List<IntRange>, val clip: IntRange?)

    /**
     * Clean [b] in place, part by part: the primary JPEG, every image its MPF
     * index lists, the motion clip after them, whose length the XMP must
     * declare. Throws [Unclean], [XmpLocation.Malformed] or a runtime bound.
     */
    private fun walk(b: ByteArray, allMetadata: Boolean): Walk {
        val jpegs = mutableListOf<IntRange>()
        val primary = cleanJpeg(b, 0, b.size, allMetadata)
        val parts = mutableListOf(primary)
        jpegs += 0 until primary.end
        var cursor = primary.end
        val images = primary.mpf?.let { mpfImages(b, it) }.orEmpty().sortedBy { it.first }
        for (image in images) {
            if (image.first < cursor) throw Unclean(Reason.TRAILER)
            requireZeros(b, cursor, image.first)
            val part = cleanJpeg(b, image.first, image.last + 1, allMetadata)
            requireZeros(b, part.end, image.last + 1)
            parts += part
            jpegs += image
            cursor = image.last + 1
        }
        val clip = if (cursor < b.size && !isZeros(b, cursor, b.size)) {
            try {
                Mp4Location.scrub(b, cursor, b.size, allMetadata)
            } catch (_: Mp4Location.Malformed) {
                throw Unclean(Reason.TRAILER)
            }
            cursor until b.size
        } else {
            null
        }
        val clipLength = clip?.let { it.last + 1 - it.first } ?: 0
        val declared = primary.xmp.flatMap { (from, to) ->
            XmpLocation.attributes(b, from, to, "MicroVideoOffset") +
                XmpLocation.attributes(b, from, to, "Length") { it["Semantic"] == "MotionPhoto" }
        }
        if (declared.any { it.trim().toLongOrNull() != clipLength.toLong() }) throw Unclean(Reason.TRAILER)
        return Walk(jpegs, parts.flatMap { it.xmp }, parts.flatMap { it.exif }, clip)
    }

    /** A JPEG cleaned in place: where it ends (past EOI), its MPF TIFF header, its standard XMP texts, its Exif TIFFs as they were. */
    private class Jpeg(val end: Int, val mpf: Int?, val xmp: List<Pair<Int, Int>>, val exif: List<IntRange>)

    /** Clean the JPEG at [start] of [b], which must end (EOI) by [limit], in place; [all]: all metadata. */
    private fun cleanJpeg(b: ByteArray, start: Int, limit: Int, all: Boolean): Jpeg {
        if (limit - start < 4 || u8(b, start) != MARKER || u8(b, start + 1) != SOI) throw Unclean(Reason.UNREADABLE)
        var mpf: Int? = null
        val xmp = mutableListOf<Pair<Int, Int>>()
        val exif = mutableListOf<IntRange>()
        val extended = mutableMapOf<String, ByteArray>()
        var pos = start + 2
        while (true) {
            if (pos + 1 >= limit || u8(b, pos) != MARKER) throw Unclean(Reason.UNREADABLE)
            val marker = u8(b, pos + 1)
            if (marker == MARKER) {
                pos++
                continue
            }
            if (marker == EOI) {
                checkExtended(extended)
                return Jpeg(pos + 2, mpf, xmp, exif)
            }
            if (marker == TEM || marker in RST0..RST7) {
                pos += 2
                continue
            }
            if (pos + 4 > limit) throw Unclean(Reason.UNREADABLE)
            val end = pos + 2 + u16(b, pos + 2, bigEndian = true)
            if (end <= pos + 3 || end > limit) throw Unclean(Reason.UNREADABLE)
            val payload = pos + 4
            when {
                all && (marker in APP0..APP15 || marker == COM) -> mpf = keepOrBlank(b, marker, payload, end, xmp) ?: mpf
                marker == APP1 && startsWith(b, payload, EXIF_HEADER) -> {
                    exif += payload + EXIF_HEADER.size until end
                    val segment = b.copyOfRange(pos, end)
                    when (scrubExif(segment, 4 + EXIF_HEADER.size)) {
                        Scrub.DROP -> throw Unclean(Reason.UNREADABLE)
                        Scrub.CUT -> System.arraycopy(segment, 0, b, pos, segment.size)
                        Scrub.KEEP -> Unit
                    }
                }
                marker == APP1 && startsWith(b, payload, XMP_STANDARD) -> {
                    val text = payload + XMP_STANDARD.size
                    XmpLocation.scrub(b, text, end)
                    xmp += text to end
                }
                marker == APP1 && startsWith(b, payload, XMP_EXTENDED) -> extendedChunk(b, payload + XMP_EXTENDED.size, end, extended)
                marker == APP1 && startsWith(b, payload, XMP_HEADER) -> throw Unclean(Reason.UNREADABLE)
                marker == APP2 && startsWith(b, payload, MPF_HEADER) -> mpf = payload + MPF_HEADER.size
            }
            pos = end
            if (marker == SOS) pos = scanEnd(b, pos, limit)
        }
    }

    /**
     * TASK-715: one APPn or COM segment under the clean of all metadata, its
     * payload [payload] to [end] of [b]: kept, reduced or zeroed in place (see
     * [clean]). Returns the MPF TIFF header when the segment is the MPF index.
     */
    private fun keepOrBlank(b: ByteArray, marker: Int, payload: Int, end: Int, xmp: MutableList<Pair<Int, Int>>): Int? {
        when {
            marker == APP1 && startsWith(b, payload, EXIF_HEADER) -> {
                val tiff = payload + EXIF_HEADER.size
                val orientation = MinimalExif.orientation(b, tiff, end)
                b.fill(0, payload, end)
                if (orientation != null && end - tiff >= MinimalExif.SIZE) {
                    System.arraycopy(EXIF_HEADER, 0, b, payload, EXIF_HEADER.size)
                    val minimal = MinimalExif.tiff(orientation, bigEndian = true)
                    System.arraycopy(minimal, 0, b, tiff, minimal.size)
                }
            }
            marker == APP1 && startsWith(b, payload, XMP_STANDARD) -> {
                val text = payload + XMP_STANDARD.size
                XmpLocation.scrub(b, text, end)
                // An XMP left with no structure is an empty frame: it goes whole.
                if (XmpLocation.keepStructure(b, text, end)) xmp += text to end else b.fill(0, payload, end)
            }
            marker == APP2 && startsWith(b, payload, MPF_HEADER) -> return payload + MPF_HEADER.size
            marker == APP2 && (startsWith(b, payload, ICC_HEADER) || startsWith(b, payload, ISO_GAIN_MAP_HEADER)) -> Unit
            marker == APP14 && startsWith(b, payload, ADOBE_HEADER) -> Unit
            marker == APP0 && startsWith(b, payload, JFIF_HEADER) -> {
                // A JFIF thumbnail is a small copy of the picture as shot, before any crop.
                val thumb = payload + JFIF_THUMB_WIDTH
                if (thumb + 2 <= end) {
                    b.fill(0, thumb, end)
                }
            }
            else -> b.fill(0, payload, end)
        }
        return null
    }

    /** One Extended XMP chunk (GUID, full length, offset, data) put into its packet in [packets]. */
    private fun extendedChunk(b: ByteArray, at: Int, end: Int, packets: MutableMap<String, ByteArray>) {
        if (end - at < XMP_GUID + 8) throw Unclean(Reason.UNREADABLE)
        val guid = String(b, at, XMP_GUID, Charsets.US_ASCII)
        val full = u32(b, at + XMP_GUID, bigEndian = true)
        val offset = u32(b, at + XMP_GUID + 4, bigEndian = true)
        val data = at + XMP_GUID + 8
        if (full > b.size || offset + (end - data) > full) throw Unclean(Reason.UNREADABLE)
        val packet = packets.getOrPut(guid) { ByteArray(full.toInt()) }
        if (packet.size.toLong() != full) throw Unclean(Reason.UNREADABLE)
        System.arraycopy(b, data, packet, offset.toInt(), end - data)
    }

    /** Extended XMP is kept only when, put together, it names no location. */
    private fun checkExtended(packets: Map<String, ByteArray>) {
        for (packet in packets.values) {
            val located = try {
                XmpLocation.hasLocation(packet, 0, packet.size)
            } catch (_: XmpLocation.Malformed) {
                true
            }
            if (located) throw Unclean(Reason.EXTENDED_XMP)
        }
    }

    /** The images an MPF index (TIFF header at [tiff]) lists after the primary, as absolute ranges. */
    private fun mpfImages(b: ByteArray, tiff: Int): List<IntRange> {
        fun fail(): Nothing = throw Unclean(Reason.UNREADABLE)
        if (tiff + 8 > b.size) fail()
        val be = when {
            u8(b, tiff) == 0x4D && u8(b, tiff + 1) == 0x4D -> true
            u8(b, tiff) == 0x49 && u8(b, tiff + 1) == 0x49 -> false
            else -> fail()
        }
        if (u16(b, tiff + 2, be) != TIFF_MAGIC) fail()
        val ifd = tiff + u32(b, tiff + 4, be)
        if (ifd + 2 > b.size) fail()
        val n = u16(b, ifd.toInt(), be)
        if (ifd + 2 + IFD_ENTRY.toLong() * n > b.size) fail()
        val entry = (0 until n).map { ifd.toInt() + 2 + it * IFD_ENTRY }.firstOrNull { u16(b, it, be) == MP_ENTRY_TAG }
            ?: fail()
        val count = u32(b, entry + 4, be)
        val list = tiff + u32(b, entry + 8, be)
        if (count % MP_ENTRY != 0L || list + count > b.size) fail()
        return (0 until (count / MP_ENTRY).toInt()).mapNotNull {
            val at = list.toInt() + it * MP_ENTRY
            val size = u32(b, at + 4, be)
            val offset = u32(b, at + 8, be)
            if (offset == 0L) return@mapNotNull null // the primary
            val first = tiff + offset
            if (size < 4 || first + size > b.size) fail()
            first.toInt() until (first + size).toInt()
        }
    }

    private fun isZeros(b: ByteArray, from: Int, to: Int) = (from until to).all { b[it].toInt() == 0 }

    private fun requireZeros(b: ByteArray, from: Int, to: Int) {
        if (!isZeros(b, from, to)) throw Unclean(Reason.TRAILER)
    }

    /** The index of the marker that ends the entropy-coded data from [from]; [limit] if none. */
    private fun scanEnd(b: ByteArray, from: Int, limit: Int = b.size): Int {
        var i = from
        while (i + 1 < limit) {
            if (u8(b, i) == MARKER) {
                val next = u8(b, i + 1)
                when {
                    next == STUFFED || next in RST0..RST7 -> i += 2
                    next == MARKER -> i++
                    else -> return i
                }
            } else {
                i++
            }
        }
        return limit
    }

    private enum class Scrub { KEEP, CUT, DROP }

    /** Cut the location out of one APP1/APP2 [segment] (marker and length included), in place. */
    private fun scrub(marker: Int, segment: ByteArray): Scrub = when {
        marker == APP1 && startsWith(segment, 4, EXIF_HEADER) -> scrubExif(segment, 4 + EXIF_HEADER.size)
        marker == APP1 && startsWith(segment, 4, XMP_HEADER) -> Scrub.DROP
        marker == APP2 && startsWith(segment, 4, MPF_HEADER) -> Scrub.DROP
        else -> Scrub.KEEP
    }

    /** The TIFF at [base] in [s]: GPS IFD zeroed and its pointer taken out of IFD0. */
    private fun scrubExif(s: ByteArray, base: Int): Scrub {
        val size = s.size - base
        fun fits(offset: Long, length: Long) = offset >= 0 && length >= 0 && offset + length <= size
        if (size < 8) return Scrub.KEEP
        val be = when {
            u8(s, base) == 0x4D && u8(s, base + 1) == 0x4D -> true
            u8(s, base) == 0x49 && u8(s, base + 1) == 0x49 -> false
            else -> return Scrub.KEEP
        }
        if (u16(s, base + 2, be) != TIFF_MAGIC) return Scrub.KEEP
        val ifd0 = u32(s, base + 4, be)
        if (!fits(ifd0, 2)) return Scrub.KEEP
        val n = u16(s, base + ifd0.toInt(), be)
        val entries = ifd0 + 2
        if (!fits(entries, IFD_ENTRY.toLong() * n + NEXT_IFD)) return Scrub.KEEP
        val e0 = base + entries.toInt()
        val index = (0 until n).firstOrNull { u16(s, e0 + it * IFD_ENTRY, be) == GPS_IFD_POINTER }
            ?: return Scrub.KEEP

        // From here on the segment names a location: what does not read goes whole.
        val gps = u32(s, e0 + index * IFD_ENTRY + 8, be)
        if (!fits(gps, 2)) return Scrub.DROP
        val m = u16(s, base + gps.toInt(), be)
        val gpsLength = 2L + IFD_ENTRY.toLong() * m + NEXT_IFD
        if (!fits(gps, gpsLength)) return Scrub.DROP
        for (k in 0 until m) {
            val at = base + gps.toInt() + 2 + k * IFD_ENTRY
            val type = u16(s, at + 2, be)
            if (type !in 1 until TYPE_SIZE.size) return Scrub.DROP
            val length = TYPE_SIZE[type].toLong() * u32(s, at + 4, be)
            if (length > 4) {
                val value = u32(s, at + 8, be)
                if (!fits(value, length)) return Scrub.DROP
                s.fill(0, base + value.toInt(), base + (value + length).toInt())
            }
        }
        s.fill(0, base + gps.toInt(), base + (gps + gpsLength).toInt())

        // Entries after the pointer, and the next-IFD offset, move up by one entry.
        val from = e0 + (index + 1) * IFD_ENTRY
        val tail = (n - index - 1) * IFD_ENTRY + NEXT_IFD
        System.arraycopy(s, from, s, from - IFD_ENTRY, tail)
        s.fill(0, from - IFD_ENTRY + tail, from + tail)
        put16(s, base + ifd0.toInt(), n - 1, be)
        return Scrub.CUT
    }

    private fun u8(b: ByteArray, at: Int) = b[at].toInt() and 0xFF

    private fun u16(b: ByteArray, at: Int, bigEndian: Boolean): Int =
        if (bigEndian) (u8(b, at) shl 8) or u8(b, at + 1) else (u8(b, at + 1) shl 8) or u8(b, at)

    private fun u32(b: ByteArray, at: Int, bigEndian: Boolean): Long {
        val hi = u16(b, if (bigEndian) at else at + 2, bigEndian).toLong()
        val lo = u16(b, if (bigEndian) at + 2 else at, bigEndian).toLong()
        return (hi shl 16) or lo
    }

    private fun put16(b: ByteArray, at: Int, value: Int, bigEndian: Boolean) {
        val hi = (value shr 8).toByte()
        val lo = value.toByte()
        if (bigEndian) {
            b[at] = hi
            b[at + 1] = lo
        } else {
            b[at] = lo
            b[at + 1] = hi
        }
    }

    private fun startsWith(b: ByteArray, at: Int, prefix: ByteArray): Boolean =
        b.size >= at + prefix.size && prefix.indices.all { b[at + it] == prefix[it] }
}
