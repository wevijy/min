// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.annotation.SuppressLint
import android.media.ExifInterface
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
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
    private const val APP1 = 0xE1
    private const val APP2 = 0xE2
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
     */
    fun clean(source: ByteArray): Clean {
        if (source.size < 4 || u8(source, 0) != MARKER || u8(source, 1) != SOI) return Clean.Refused(Reason.NOT_JPEG)
        val b = source.copyOf()
        val jpegs = mutableListOf<IntRange>()
        try {
            val primary = cleanJpeg(b, 0, b.size)
            jpegs += 0 until primary.end
            var cursor = primary.end
            val images = primary.mpf?.let { mpfImages(b, it) }.orEmpty().sortedBy { it.first }
            for (image in images) {
                if (image.first < cursor) throw Unclean(Reason.TRAILER)
                requireZeros(b, cursor, image.first)
                val part = cleanJpeg(b, image.first, image.last + 1)
                requireZeros(b, part.end, image.last + 1)
                jpegs += image
                cursor = image.last + 1
            }
            val clip = if (cursor < b.size && !isZeros(b, cursor, b.size)) {
                try {
                    Mp4Location.scrub(b, cursor, b.size)
                } catch (_: Mp4Location.Malformed) {
                    throw Unclean(Reason.TRAILER)
                }
                b.size - cursor
            } else {
                0
            }
            val declared = primary.xmp.flatMap { (from, to) ->
                XmpLocation.attributes(b, from, to, "MicroVideoOffset") +
                    XmpLocation.attributes(b, from, to, "Length") { it["Semantic"] == "MotionPhoto" }
            }
            if (declared.any { it.trim().toLongOrNull() != clip.toLong() }) throw Unclean(Reason.TRAILER)
        } catch (e: Unclean) {
            return Clean.Refused(e.reason)
        } catch (_: XmpLocation.Malformed) {
            return Clean.Refused(Reason.UNREADABLE)
        } catch (_: RuntimeException) {
            // A bound this parser missed (an index, a negative size): not read, so not sent.
            return Clean.Refused(Reason.UNREADABLE)
        }
        if (jpegs.any { readsLocation(b, it) }) return Clean.Refused(Reason.STILL_LOCATED)
        return Clean.Cleaned(b)
    }

    /** TASK-715: what [cleanOrCut] made of a picture. */
    sealed interface Scrubbed {
        /** Cleaned whole ([clean]): nothing lost. */
        class Whole(val bytes: ByteArray) : Scrubbed

        /** A part would not clean, so it was cut off ([strip]): the video, the HDR layer, the XMP. */
        class Cut(val bytes: ByteArray) : Scrubbed

        /** Neither way leaves it without a location; it must not be sent. */
        data class Refused(val reason: Reason) : Scrubbed
    }

    /**
     * TASK-715 (decision 2026-12-13): [source] without its location, by
     * request. The lossless [clean] first; what it refuses (fail closed) is
     * [strip]ped instead, which cuts off what follows the image and every
     * XMP, and the result must then pass [clean] itself (review of
     * `683cf157`: the strip copies a part it does not parse as it is).
     * Not a JPEG, nothing left to cut, or a cut [clean] refuses: refused.
     *
     * Suspends: both passes copy the picture, up to `MAX_SOURCE_BYTES`, and
     * run off the main thread whoever calls it (`BlockingKdfPolicyTest`).
     */
    suspend fun cleanOrCut(source: ByteArray): Scrubbed = withContext(Dispatchers.Default) {
        val refused = when (val c = clean(source)) {
            is Clean.Cleaned -> return@withContext Scrubbed.Whole(c.bytes)
            is Clean.Refused -> c.reason
        }
        if (refused == Reason.NOT_JPEG) return@withContext Scrubbed.Refused(refused)
        val cut = strip(source)
        // The cut is accepted only as the strict clean accepts it: the strip copies
        // what it does not parse as it is, and one platform read is not the whole file.
        val checked = if (cut === source) null else clean(cut) as? Clean.Cleaned
        if (checked == null) Scrubbed.Refused(refused) else Scrubbed.Cut(checked.bytes)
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

    /** A JPEG cleaned in place: where it ends (past EOI), its MPF TIFF header, its standard XMP texts. */
    private class Jpeg(val end: Int, val mpf: Int?, val xmp: List<Pair<Int, Int>>)

    /** Clean the JPEG at [start] of [b], which must end (EOI) by [limit], in place. */
    private fun cleanJpeg(b: ByteArray, start: Int, limit: Int): Jpeg {
        if (limit - start < 4 || u8(b, start) != MARKER || u8(b, start + 1) != SOI) throw Unclean(Reason.UNREADABLE)
        var mpf: Int? = null
        val xmp = mutableListOf<Pair<Int, Int>>()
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
                return Jpeg(pos + 2, mpf, xmp)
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
                marker == APP1 && startsWith(b, payload, EXIF_HEADER) -> {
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
