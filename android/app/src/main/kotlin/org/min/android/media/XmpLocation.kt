// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

/**
 * TASK-714: the location properties of an XMP packet, blanked in place.
 *
 * XMP is RDF/XML; a property is either an attribute of an `rdf:Description`
 * (`exif:GPSLatitude="55,45.352N"`) or an element
 * (`<exif:GPSAltitude>150/1</exif:GPSAltitude>`, a struct such as
 * `Iptc4xmpExt:LocationCreated` with its children). Both forms are
 * overwritten with spaces of the same length: XML allows whitespace between
 * attributes and between elements, so the packet stays well formed and no
 * byte after it moves. The rest stays, the pointers of a motion photo and of
 * Ultra HDR among it (`Container:Directory`, `GCamera:MicroVideo*`,
 * `hdrgm:*`).
 *
 * A property is a location by its local name, whatever the prefix (a
 * prefix is only a binding, and a writer may choose any): `GPS*`, anything
 * naming a latitude, a longitude or a location, and the IPTC/Photoshop place
 * names (`City`, `State`, `CountryCode`, `Sublocation`, ...).
 *
 * What does not tokenize — an unterminated tag or quote, a DOCTYPE (which
 * could define entities), a bare `<` — throws [Malformed]: the caller does
 * not send what it cannot read. Location text inside a property that is not
 * itself named as one (a free-text caption) is not looked for.
 */
internal object XmpLocation {
    class Malformed : Exception()

    private val PLACE_NAMES = setOf(
        "city", "state", "country", "countrycode", "countryname", "provincestate",
        "sublocation", "worldregion", "lat", "lon", "lng", "long", "geo",
    )

    fun isLocationName(qualified: String): Boolean {
        // A namespace declaration names a prefix, not a property.
        if (qualified == "xmlns" || qualified.startsWith("xmlns:")) return false
        val local = qualified.substringAfterLast(':').lowercase()
        return local.startsWith("gps") || "latitude" in local || "longitude" in local ||
            "location" in local || local in PLACE_NAMES
    }

    private const val SPACE: Byte = 0x20

    /** Blank, in place, every location property of the XMP text in [b] from [from] to [to]. */
    fun scrub(b: ByteArray, from: Int, to: Int) {
        val x = Tokens(b, from, to)
        var tag = x.next(from)
        while (tag != null) {
            var resume = tag.end
            if ((tag.kind == Kind.OPEN || tag.kind == Kind.EMPTY) && isLocationName(tag.name)) {
                val end = if (tag.kind == Kind.EMPTY) tag.end else x.close(tag)
                b.fill(SPACE, tag.start, end)
                resume = end
            } else if (tag.kind == Kind.OPEN || tag.kind == Kind.EMPTY) {
                for (a in tag.attributes) if (isLocationName(a.name)) b.fill(SPACE, a.start, a.end)
            }
            tag = x.next(resume)
        }
        if (hasLocation(b, from, to)) throw Malformed()
    }

    /** Whether the XMP text in [b] from [from] to [to] names a location property. */
    fun hasLocation(b: ByteArray, from: Int, to: Int): Boolean {
        val x = Tokens(b, from, to)
        var tag = x.next(from)
        while (tag != null) {
            if (tag.kind != Kind.OTHER &&
                (isLocationName(tag.name) || tag.attributes.any { isLocationName(it.name) })
            ) {
                return true
            }
            tag = x.next(tag.end)
        }
        return false
    }

    /** The values of every attribute whose local name is [local], on tags that pass [where]. */
    fun attributes(b: ByteArray, from: Int, to: Int, local: String, where: (Map<String, String>) -> Boolean = { true }): List<String> {
        val out = mutableListOf<String>()
        val x = Tokens(b, from, to)
        var tag = x.next(from)
        while (tag != null) {
            if (tag.attributes.isNotEmpty()) {
                val byLocal = tag.attributes.associate { it.name.substringAfterLast(':') to it.value }
                byLocal[local]?.let { if (where(byLocal)) out += it }
            }
            tag = x.next(tag.end)
        }
        return out
    }

    private enum class Kind { OPEN, CLOSE, EMPTY, OTHER }

    private class Attribute(val name: String, val value: String, val start: Int, val end: Int)

    private class Tag(val kind: Kind, val name: String, val start: Int, val end: Int, val attributes: List<Attribute>)

    private class Tokens(private val b: ByteArray, private val from: Int, private val to: Int) {
        private fun at(i: Int): Int = if (i < to) b[i].toInt() and 0xFF else throw Malformed()

        private fun isSpace(c: Int) = c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D

        private fun startsWith(i: Int, s: String) = i + s.length <= to && s.indices.all { b[i + it].toInt() == s[it].code }

        private fun indexOf(s: String, from: Int): Int {
            var i = from
            while (i + s.length <= to) {
                if (startsWith(i, s)) return i
                i++
            }
            return -1
        }

        private fun text(start: Int, end: Int) = String(b, start, end - start, Charsets.UTF_8)

        /** The tag starting at or after [i]; null at the end of the text. */
        fun next(i: Int): Tag? {
            val lt = indexOf("<", i)
            if (lt < 0) return null
            fun skip(close: String, open: Int): Tag {
                val e = indexOf(close, lt + open)
                if (e < 0) throw Malformed()
                return Tag(Kind.OTHER, "", lt, e + close.length, emptyList())
            }
            when {
                startsWith(lt, "<!--") -> return skip("-->", 4)
                startsWith(lt, "<![CDATA[") -> return skip("]]>", 9)
                startsWith(lt, "<?") -> return skip("?>", 2)
                startsWith(lt, "<!") -> throw Malformed()
            }
            val close = startsWith(lt, "</")
            var p = if (close) lt + 2 else lt + 1
            val nameStart = p
            while (true) {
                val c = at(p)
                if (isSpace(c) || c == '>'.code || c == '/'.code || c == '<'.code || c == '='.code) break
                p++
            }
            if (p == nameStart) throw Malformed()
            val name = text(nameStart, p)
            if (close) {
                while (isSpace(at(p))) p++
                if (at(p) != '>'.code) throw Malformed()
                return Tag(Kind.CLOSE, name, lt, p + 1, emptyList())
            }
            val attributes = mutableListOf<Attribute>()
            while (true) {
                while (isSpace(at(p))) p++
                when (at(p)) {
                    '>'.code -> return Tag(Kind.OPEN, name, lt, p + 1, attributes)
                    '/'.code -> {
                        if (at(p + 1) != '>'.code) throw Malformed()
                        return Tag(Kind.EMPTY, name, lt, p + 2, attributes)
                    }
                }
                val aStart = p
                while (true) {
                    val c = at(p)
                    if (isSpace(c) || c == '='.code || c == '>'.code || c == '/'.code || c == '<'.code) break
                    p++
                }
                if (p == aStart) throw Malformed()
                val aName = text(aStart, p)
                while (isSpace(at(p))) p++
                if (at(p) != '='.code) throw Malformed()
                p++
                while (isSpace(at(p))) p++
                val quote = at(p)
                if (quote != '"'.code && quote != '\''.code) throw Malformed()
                var q = p + 1
                while (at(q) != quote) {
                    if (at(q) == '<'.code) throw Malformed()
                    q++
                }
                attributes += Attribute(aName, text(p + 1, q), aStart, q + 1)
                p = q + 1
                val c = at(p)
                if (!isSpace(c) && c != '>'.code && c != '/'.code) throw Malformed()
            }
        }

        /** The end of the element [open] starts: just past its matching close tag. */
        fun close(open: Tag): Int {
            var depth = 1
            var tag = next(open.end)
            while (tag != null) {
                if (tag.name == open.name) {
                    when (tag.kind) {
                        Kind.OPEN -> depth++
                        Kind.CLOSE -> if (--depth == 0) return tag.end
                        else -> Unit
                    }
                }
                tag = next(tag.end)
            }
            throw Malformed()
        }
    }
}
