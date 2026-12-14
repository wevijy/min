// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

/**
 * TASK-714: the place a motion photo's MP4 clip was shot, cut in place.
 *
 * A location box is turned into a `free` box of the same size with its body
 * zeroed. No box changes length, so the chunk offsets of `stco`/`co64` (which
 * count from the clip's start) and the clip's length in the photo's XMP stay
 * valid. Handled, by ISO BMFF / QuickTime / 3GPP:
 * - `©xyz` (ISO 6709 string), anywhere under `moov`;
 * - `loci` (3GPP TS 26.244 location), in any `udta`;
 * - a QuickTime `meta` (`hdlr` `mdta`): the `ilst` item whose `keys` entry
 *   names a location (`com.apple.quicktime.location.ISO6709` and the like);
 * - XMP inside the clip (`uuid` BE7ACFCB-97A9-42E8-9C71-999491E3AFAC, or a
 *   `udta/XMP_` box): its location properties, by [XmpLocation].
 *
 * Walked: `moov`, `trak`, `mdia`, `udta`, `meta`, `ilst`. Boxes of other types
 * are kept as they are (vendor boxes such as Samsung's `smta` are not read).
 * A box tree that does not add up — a size past its parent, a size under the
 * header — and a file that is not an MP4/QuickTime clip (no `ftyp` first, or
 * a HEIF brand) throw [Malformed].
 */
internal object Mp4Location {
    class Malformed : Exception()

    private val CONTAINERS = setOf("moov", "trak", "mdia", "udta")
    private const val XYZ = "©xyz"
    private const val LOCI = "loci"
    private const val FREE = "free"
    private const val FULL_BOX = 4
    private const val KEY_HEADER = 8
    private const val TERMINATOR = 4

    /** The XMP UUID of ISO BMFF (Adobe XMP Part 3, 1.1.4). */
    private val XMP_UUID = byteArrayOf(
        0xBE.toByte(), 0x7A, 0xCF.toByte(), 0xCB.toByte(), 0x97.toByte(), 0xA9.toByte(), 0x42, 0xE8.toByte(),
        0x9C.toByte(), 0x71, 0x99.toByte(), 0x94.toByte(), 0x91.toByte(), 0xE3.toByte(), 0xAF.toByte(), 0xAC.toByte(),
    )

    /** Brands of a clip this reads. */
    private val VIDEO_BRANDS = setOf(
        "isom", "iso2", "iso4", "iso5", "iso6", "mp41", "mp42", "mp71", "avc1", "qt  ", "M4V ", "MSNV",
        "3gp4", "3gp5", "3gp6", "3gp7", "3gp8", "3gp9",
    )

    /** Brands of HEIF/AVIF: an image container whose location (an Exif item) this does not read. */
    private val IMAGE_BRANDS = setOf("mif1", "mif2", "msf1", "heic", "heix", "heim", "heis", "hevc", "hevx", "avif", "avis")

    /**
     * Cut the location out of the MP4 clip in [b] from [from] to [to], in place.
     * [allMetadata] (TASK-715, decision 2026-12-14): every `udta`, `meta`
     * and XMP box goes the same way, whole, and the creation and modification
     * times of `mvhd`, `tkhd` and `mdhd` are zeroed; the samples and their
     * tables stay.
     */
    fun scrub(b: ByteArray, from: Int, to: Int, allMetadata: Boolean = false) {
        val first = header(b, from, to, top = true)
        if (first.type != "ftyp") throw Malformed()
        val brands = (first.body until first.end step 4)
            .filter { it + 4 <= first.end }
            .map { String(b, it, 4, Charsets.ISO_8859_1) }
            .filterIndexed { i, _ -> i != 1 } // the minor version is not a brand
        if (brands.any { it in IMAGE_BRANDS } || brands.none { it in VIDEO_BRANDS }) throw Malformed()
        walk(b, from, to, top = true, all = allMetadata)
    }

    private class Box(val type: String, val start: Int, val body: Int, val end: Int)

    private fun header(b: ByteArray, pos: Int, to: Int, top: Boolean): Box {
        if (to - pos < 8) throw Malformed()
        var size = u32(b, pos)
        var headerSize = 8
        when (size) {
            1L -> {
                if (to - pos < 16) throw Malformed()
                size = (u32(b, pos + 8) shl 32) or u32(b, pos + 12)
                headerSize = 16
            }
            0L -> if (top) size = (to - pos).toLong() else throw Malformed()
        }
        if (size < headerSize || size > to - pos) throw Malformed()
        return Box(String(b, pos + 4, 4, Charsets.ISO_8859_1), pos, pos + headerSize, pos + size.toInt())
    }

    /** Boxes with a creation and a modification time right after the full-box header. */
    private val TIMED = setOf("mvhd", "tkhd", "mdhd")
    private const val TIMES_V0 = 8
    private const val TIMES_V1 = 16

    private fun walk(b: ByteArray, from: Int, to: Int, top: Boolean = false, all: Boolean = false) {
        var pos = from
        while (pos < to) {
            // QuickTime may end a `udta` list with a 32-bit zero.
            if (!top && to - pos == TERMINATOR && u32(b, pos) == 0L) break
            val box = header(b, pos, to, top)
            when {
                box.type == XYZ || box.type == LOCI -> free(b, box)
                all && (box.type == "udta" || box.type == "meta" || box.type == "XMP_" || box.type == "uuid") -> free(b, box)
                all && box.type in TIMED -> times(b, box)
                box.type in CONTAINERS -> walk(b, box.body, box.end, all = all)
                box.type == "meta" -> meta(b, box)
                box.type == "XMP_" -> xmp(b, box.body, box.end)
                box.type == "uuid" && box.end - box.body >= XMP_UUID.size &&
                    XMP_UUID.indices.all { b[box.body + it] == XMP_UUID[it] } -> xmp(b, box.body + XMP_UUID.size, box.end)
            }
            pos = box.end
        }
    }

    /** The creation and modification times of [box] zeroed: version 0 has 32-bit ones, version 1 64-bit. */
    private fun times(b: ByteArray, box: Box) {
        if (box.end - box.body < FULL_BOX) throw Malformed()
        val length = if (b[box.body].toInt() == 1) TIMES_V1 else TIMES_V0
        if (box.end - box.body < FULL_BOX + length) throw Malformed()
        b.fill(0, box.body + FULL_BOX, box.body + FULL_BOX + length)
    }

    private fun xmp(b: ByteArray, from: Int, to: Int) {
        try {
            XmpLocation.scrub(b, from, to)
        } catch (_: XmpLocation.Malformed) {
            throw Malformed()
        }
    }

    /** A `meta` box: ISO (a full box) or QuickTime (children right after the header). */
    private fun meta(b: ByteArray, box: Box) {
        val quickTime = box.end - box.body >= 8 && isHdlr(b, box.body, box.end)
        val children = if (quickTime) box.body else box.body + FULL_BOX
        if (children > box.end) throw Malformed()
        val keys = mutableListOf<String>()
        var pos = children
        while (pos < box.end) {
            val child = header(b, pos, box.end, top = false)
            if (child.type == "keys") keys += keys(b, child)
            pos = child.end
        }
        pos = children
        while (pos < box.end) {
            val child = header(b, pos, box.end, top = false)
            if (child.type == "ilst") ilst(b, child, keys) else walk(b, child.start, child.end)
            pos = child.end
        }
    }

    private fun isHdlr(b: ByteArray, at: Int, to: Int): Boolean {
        val size = u32(b, at)
        return size in 8..(to - at).toLong() && String(b, at + 4, 4, Charsets.ISO_8859_1) == "hdlr"
    }

    /** The key names of a QuickTime `keys` box, in order (item index 1 is the first). */
    private fun keys(b: ByteArray, box: Box): List<String> {
        if (box.end - box.body < FULL_BOX + 4) throw Malformed()
        val count = u32(b, box.body + FULL_BOX)
        val out = mutableListOf<String>()
        var pos = box.body + FULL_BOX + 4
        for (i in 0 until count) {
            if (box.end - pos < KEY_HEADER) throw Malformed()
            val size = u32(b, pos)
            if (size < KEY_HEADER || size > box.end - pos) throw Malformed()
            out += String(b, pos + KEY_HEADER, size.toInt() - KEY_HEADER, Charsets.UTF_8)
            pos += size.toInt()
        }
        return out
    }

    private fun ilst(b: ByteArray, box: Box, keys: List<String>) {
        var pos = box.body
        while (pos < box.end) {
            val item = header(b, pos, box.end, top = false)
            val index = u32(b, item.start + 4)
            val key = if (index in 1..keys.size.toLong()) keys[index.toInt() - 1] else null
            if (item.type == XYZ || key?.contains("location", ignoreCase = true) == true) free(b, item)
            pos = item.end
        }
    }

    private fun free(b: ByteArray, box: Box) {
        FREE.forEachIndexed { i, c -> b[box.start + 4 + i] = c.code.toByte() }
        b.fill(0, box.body, box.end)
    }

    private fun u32(b: ByteArray, at: Int): Long =
        ((b[at].toLong() and 0xFF) shl 24) or ((b[at + 1].toLong() and 0xFF) shl 16) or
            ((b[at + 2].toLong() and 0xFF) shl 8) or (b[at + 3].toLong() and 0xFF)
}
