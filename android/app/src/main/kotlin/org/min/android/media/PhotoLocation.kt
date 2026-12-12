// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import java.io.ByteArrayOutputStream

/**
 * TASK-713 (decision 2026-12-13): a picked photo leaves without the
 * place it was taken. TASK-708 measured that it left with it: the file path
 * seals the picked file byte for byte, its Exif GPS included.
 *
 * **What is cut.** In a JPEG, before the image data:
 * - the GPS IFD of an Exif APP1 segment: its entries and the values they
 *   point to are zeroed, and the GPS pointer (tag 0x8825) is taken out of
 *   IFD0. The segment keeps its length, so no other offset moves, and the
 *   rest of the metadata stays: the orientation above all, without which a
 *   phone photo shows on its side;
 * - an XMP APP1 segment that names coordinates (`GPSLatitude` /
 *   `GPSLongitude`) goes whole.
 * An Exif segment with a GPS pointer that does not read as a TIFF goes
 * whole too: what is not understood is not sent.
 *
 * **What is not touched.** The image data and everything after it (a
 * motion photo's video included) are copied byte for byte; nothing is
 * decoded or encoded, so the original stays the original in quality.
 * Not a JPEG (PNG, WebP, HEIF, GIF): handed back as is.
 */
object PhotoLocation {
    private const val MARKER = 0xFF
    private const val SOI = 0xD8
    private const val APP1 = 0xE1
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
    private val XMP_HEADER = "http://ns.adobe.com/".toByteArray(Charsets.US_ASCII)
    private val XMP_COORDINATES = listOf("GPSLatitude", "GPSLongitude").map { it.toByteArray(Charsets.US_ASCII) }

    /** Bytes of one value of each TIFF field type 1..12. */
    private val TYPE_SIZE = intArrayOf(0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8)

    /** [source] without its location; [source] itself when there is none to cut. */
    fun strip(source: ByteArray): ByteArray {
        if (source.size < 4 || u8(source, 0) != MARKER || u8(source, 1) != SOI) return source
        val out = ByteArrayOutputStream(source.size)
        out.write(source, 0, 2)
        var changed = false
        var pos = 2
        while (pos + 1 < source.size && u8(source, pos) == MARKER) {
            val marker = u8(source, pos + 1)
            if (marker == MARKER) {
                // A fill byte before the marker.
                out.write(MARKER)
                pos++
                continue
            }
            if (marker == SOS || marker == EOI || marker == TEM || marker in RST0..RST7) break
            if (pos + 4 > source.size) break
            val end = pos + 2 + u16(source, pos + 2, bigEndian = true)
            if (end <= pos + 3 || end > source.size) break
            if (marker == APP1) {
                val segment = source.copyOfRange(pos, end)
                when (scrub(segment)) {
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
        }
        if (!changed) return source
        out.write(source, pos, source.size - pos)
        return out.toByteArray()
    }

    private enum class Scrub { KEEP, CUT, DROP }

    /** Cut the location out of one APP1 [segment] (marker and length included), in place. */
    private fun scrub(segment: ByteArray): Scrub = when {
        startsWith(segment, 4, EXIF_HEADER) -> scrubExif(segment, 4 + EXIF_HEADER.size)
        startsWith(segment, 4, XMP_HEADER) && XMP_COORDINATES.any { contains(segment, it) } -> Scrub.DROP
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

    private fun contains(b: ByteArray, needle: ByteArray): Boolean =
        (0..b.size - needle.size).any { i -> needle.indices.all { b[i + it] == needle[it] } }
}
