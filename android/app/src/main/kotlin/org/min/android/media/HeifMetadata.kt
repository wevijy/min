// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

/**
 * TASK-715 (decision 2026-12-14): the metadata of a HEIC/HEIF/AVIF
 * picture blanked in place. Every edit keeps its length, so the `iloc`
 * offsets of the image items stay valid by construction — the way Android
 * itself blanks the GPS of a picked photo (TASK-716, measured 2026-12-14).
 *
 * Read (ISO/IEC 23008-12, ISO/IEC 14496-12): `ftyp`, `meta` (`iinf`/`infe`
 * version 2 and 3, `iloc` version 0..2, `idat`, `iprp`/`ipco`), `mdat`, and
 * a motion photo's `mpvd` clip. Metadata items:
 * - `Exif`: its TIFF becomes a one-entry Exif with the orientation, or an
 *   empty one ([MinimalExif]); the rest of the item is zeroed;
 * - `mime` `application/rdf+xml` (XMP): only what holds a motion photo
 *   together stays ([XmpLocation.keepStructure]); with nothing of it, the
 *   item is zeroed whole (TASK-750);
 * - any other `mime` item and `uri ` item: zeroed;
 * - the `udes` property (title, description, tags): turned into `free`.
 * The `mpvd` clip loses its location, `udta`, `meta` and times
 * ([Mp4Location.scrub]). Image items, their properties and `mdat` outside
 * the metadata extents are not touched.
 *
 * Fail closed: a top-level box or a `meta` child this does not know, a
 * protected or compressed metadata item, an extent in another file, through
 * another item or past its container, an `iinf`/`infe` version this does not
 * read — refused. A second pass over the result must find nothing left to do.
 */
internal object HeifMetadata {
    private class Malformed : Exception()

    private val META_CHILDREN = setOf("hdlr", "dinf", "pitm", "iloc", "iinf", "iref", "iprp", "idat", "grpl")
    private val TOP_LEVEL_PASSIVE = setOf("ftyp", "mdat", "free", "skip")
    private const val XMP_TYPE = "application/rdf+xml"
    private const val FULL_BOX = 4
    private const val EXIF_OFFSET = 4

    fun clean(source: ByteArray): PhotoLocation.Clean {
        val b = source.copyOf()
        return try {
            scrub(b)
            val again = b.copyOf()
            scrub(again)
            if (!again.contentEquals(b)) throw Malformed()
            PhotoLocation.Clean.Cleaned(b)
        } catch (_: Malformed) {
            PhotoLocation.Clean.Refused(PhotoLocation.Reason.UNREADABLE)
        } catch (_: XmpLocation.Malformed) {
            PhotoLocation.Clean.Refused(PhotoLocation.Reason.UNREADABLE)
        } catch (_: Mp4Location.Malformed) {
            PhotoLocation.Clean.Refused(PhotoLocation.Reason.TRAILER)
        } catch (_: RuntimeException) {
            // A bound this parser missed: not read, so not sent.
            PhotoLocation.Clean.Refused(PhotoLocation.Reason.UNREADABLE)
        }
    }

    private class Box(val type: String, val start: Int, val body: Int, val end: Int)

    private class Item(val id: Long, val type: String, val protected: Boolean, val contentType: String, val encoding: String)

    private class Location(val method: Int, val dataReference: Int, val base: Long, val extents: List<Pair<Long, Long>>)

    private fun scrub(b: ByteArray) {
        var pos = 0
        var metas = 0
        var first = true
        while (pos < b.size) {
            val box = header(b, pos, b.size, top = true)
            if (first && (box.type != "ftyp" || !PhotoMetadata.isHeif(b, box.body, box.end))) throw Malformed()
            first = false
            when (box.type) {
                in TOP_LEVEL_PASSIVE -> Unit
                "meta" -> {
                    metas++
                    meta(b, box)
                }
                "mpvd" -> Mp4Location.scrub(b, box.body, box.end, allMetadata = true)
                else -> throw Malformed()
            }
            pos = box.end
        }
        if (metas != 1) throw Malformed()
    }

    private fun meta(b: ByteArray, meta: Box) {
        val items = mutableListOf<Item>()
        val locations = mutableMapOf<Long, Location>()
        var idat: Box? = null
        var pos = meta.body + FULL_BOX
        while (pos < meta.end) {
            val child = header(b, pos, meta.end, top = false)
            when (child.type) {
                !in META_CHILDREN -> throw Malformed()
                "iinf" -> items += iinf(b, child)
                "iloc" -> locations += iloc(b, child)
                "idat" -> idat = child
                "iprp" -> iprp(b, child)
            }
            pos = child.end
        }
        for (item in items) {
            val metadata = item.type == "Exif" || item.type == "mime" || item.type == "uri "
            if (!metadata) continue
            if (item.protected) throw Malformed()
            val ranges = ranges(b, locations[item.id] ?: throw Malformed(), idat)
            val data = gather(b, ranges)
            when {
                item.type == "Exif" -> exif(data)
                item.type == "mime" && item.contentType == XMP_TYPE -> {
                    if (item.encoding.isNotEmpty()) throw Malformed()
                    // TASK-750 (decided 2026-12-14): with nothing structural left, the
                    // item is zeros of its own length, as a JPEG's XMP goes whole: an
                    // empty frame still named the namespaces the photo carried. The
                    // item cannot be dropped in place; a pass over a zeroed one finds
                    // nothing to do.
                    if (data.any { it != 0.toByte() }) {
                        XmpLocation.scrub(data, 0, data.size)
                        if (!XmpLocation.keepStructure(data, 0, data.size)) data.fill(0)
                    }
                }
                else -> data.fill(0)
            }
            scatter(b, ranges, data)
        }
    }

    /** The Exif item [data]: its TIFF offset reset to 0 and a minimal TIFF, the rest zeroed. */
    private fun exif(data: ByteArray) {
        if (data.size < EXIF_OFFSET) throw Malformed()
        val offset = u32(data, 0)
        val tiff = EXIF_OFFSET + offset
        val orientation = if (tiff < data.size) MinimalExif.orientation(data, tiff.toInt(), data.size) else null
        data.fill(0)
        val minimal = MinimalExif.tiff(orientation, bigEndian = true)
        if (data.size >= EXIF_OFFSET + minimal.size) System.arraycopy(minimal, 0, data, EXIF_OFFSET, minimal.size)
    }

    private fun iinf(b: ByteArray, box: Box): List<Item> {
        val version = u8(b, box.body)
        var pos = box.body + FULL_BOX + if (version == 0) 2 else 4
        val out = mutableListOf<Item>()
        while (pos < box.end) {
            val infe = header(b, pos, box.end, top = false)
            if (infe.type != "infe") throw Malformed()
            out += infe(b, infe)
            pos = infe.end
        }
        return out
    }

    private fun infe(b: ByteArray, box: Box): Item {
        val version = u8(b, box.body)
        if (version != 2 && version != 3) throw Malformed()
        var p = box.body + FULL_BOX
        val id = if (version == 2) u16(b, p).toLong().also { p += 2 } else u32(b, p).also { p += 4 }
        val protection = u16(b, p)
        p += 2
        if (p + 4 > box.end) throw Malformed()
        val type = type(b, p)
        p += 4
        val name = cString(b, p, box.end) ?: throw Malformed()
        p = name.second
        var contentType = ""
        var encoding = ""
        if (type == "mime") {
            val ct = cString(b, p, box.end) ?: throw Malformed()
            contentType = ct.first
            encoding = cString(b, ct.second, box.end)?.first.orEmpty()
        }
        return Item(id, type, protection != 0, contentType, encoding)
    }

    /** A NUL-terminated string at [at] and the index past its NUL; `null` when it is not terminated by [end]. */
    private fun cString(b: ByteArray, at: Int, end: Int): Pair<String, Int>? {
        var i = at
        while (i < end && b[i].toInt() != 0) i++
        if (i >= end) return null
        return String(b, at, i - at, Charsets.UTF_8) to i + 1
    }

    private fun iloc(b: ByteArray, box: Box): Map<Long, Location> {
        val version = u8(b, box.body)
        if (version > 2) throw Malformed()
        var p = box.body + FULL_BOX
        fun take(n: Int): Long {
            if (p + n > box.end) throw Malformed()
            val v = when (n) {
                0 -> 0L
                2 -> u16(b, p).toLong()
                4 -> u32(b, p)
                8 -> (u32(b, p) shl 32) or u32(b, p + 4)
                else -> throw Malformed()
            }
            p += n
            return v
        }
        val sizes = take(2).toInt()
        val offsetSize = sizes shr 12 and 0xF
        val lengthSize = sizes shr 8 and 0xF
        val baseSize = sizes shr 4 and 0xF
        val indexSize = if (version == 0) 0 else sizes and 0xF
        for (n in listOf(offsetSize, lengthSize, baseSize, indexSize)) if (n != 0 && n != 4 && n != 8) throw Malformed()
        val count = if (version < 2) take(2) else take(4)
        val out = mutableMapOf<Long, Location>()
        for (i in 0 until count) {
            val id = if (version < 2) take(2) else take(4)
            val method = if (version == 0) 0 else (take(2) and 0xF).toInt()
            val dataReference = take(2).toInt()
            val base = take(baseSize)
            val extents = (0 until take(2)).map {
                take(indexSize)
                take(offsetSize) to take(lengthSize)
            }
            out[id] = Location(method, dataReference, base, extents)
        }
        return out
    }

    /** The absolute byte ranges of a metadata item: in this file, from the file's start or `idat`'s data. */
    private fun ranges(b: ByteArray, location: Location, idat: Box?): List<IntRange> {
        if (location.dataReference != 0 || location.extents.isEmpty()) throw Malformed()
        val (from, to) = when (location.method) {
            0 -> 0L to b.size.toLong()
            1 -> (idat ?: throw Malformed()).let { it.body.toLong() to it.end.toLong() }
            else -> throw Malformed()
        }
        return location.extents.map { (offset, length) ->
            val start = from + location.base + offset
            if (length <= 0 || start < from || start + length > to) throw Malformed()
            start.toInt() until (start + length).toInt()
        }
    }

    private fun gather(b: ByteArray, ranges: List<IntRange>): ByteArray {
        val out = ByteArray(ranges.sumOf { it.last + 1 - it.first })
        var at = 0
        for (r in ranges) {
            System.arraycopy(b, r.first, out, at, r.last + 1 - r.first)
            at += r.last + 1 - r.first
        }
        return out
    }

    private fun scatter(b: ByteArray, ranges: List<IntRange>, data: ByteArray) {
        var at = 0
        for (r in ranges) {
            System.arraycopy(data, at, b, r.first, r.last + 1 - r.first)
            at += r.last + 1 - r.first
        }
    }

    /** `iprp/ipco`: a `udes` property (user description) becomes `free`, its body zeroed. */
    private fun iprp(b: ByteArray, iprp: Box) {
        var pos = iprp.body
        while (pos < iprp.end) {
            val child = header(b, pos, iprp.end, top = false)
            if (child.type == "ipco") {
                var p = child.body
                while (p < child.end) {
                    val property = header(b, p, child.end, top = false)
                    if (property.type == "udes") {
                        "free".forEachIndexed { i, c -> b[property.start + 4 + i] = c.code.toByte() }
                        b.fill(0, property.body, property.end)
                    }
                    p = property.end
                }
            }
            pos = child.end
        }
    }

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
        return Box(type(b, pos + 4), pos, pos + headerSize, pos + size.toInt())
    }

    private fun type(b: ByteArray, at: Int) = String(b, at, 4, Charsets.ISO_8859_1)

    private fun u8(b: ByteArray, at: Int) = b[at].toInt() and 0xFF

    private fun u16(b: ByteArray, at: Int) = (u8(b, at) shl 8) or u8(b, at + 1)

    private fun u32(b: ByteArray, at: Int): Long = (u16(b, at).toLong() shl 16) or u16(b, at + 2).toLong()
}
