// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import java.io.ByteArrayOutputStream
import java.util.zip.Adler32
import java.util.zip.CRC32
import java.util.zip.Deflater

/**
 * TASK-400: a minimal indexed (palette) PNG writer, the rung of [encodeAvatar] that fits
 * under the cap **by construction**. Android's `Bitmap.compress` writes only truecolour
 * PNG, whose size depends on how well deflate does on the pixels: on a detailed photo even
 * 12×12 RGB565 stays above 208 B. Here the size has an upper bound computed from the side
 * alone ([worstCaseSize]), whatever the pixels are.
 *
 * Layout, chunk by chunk (no optional chunks, colour type 3, bit depth 4, filter 0 on
 * every row):
 *
 * | part | bytes |
 * |---|---|
 * | signature | 8 |
 * | IHDR (4 len + 4 type + 13 data + 4 CRC) | 25 |
 * | PLTE (12 + 3 per colour) | 12 + 3·P, P ≤ 16 |
 * | IDAT (12 + zlib stream) | 12 + Z |
 * | IEND | 12 |
 *
 * The zlib stream is the smaller of `Deflater` output and a hand-written stored stream
 * (2 header + 5 per stored block + raw + 4 Adler-32). Raw scanlines are
 * `side · (1 + ⌈side/2⌉)` bytes, so with a single stored block (raw ≤ 65 535):
 * `size ≤ 80 + 3·P + side·(1 + ⌈side/2⌉)`.
 *
 * At P = 16: side 11 → 80 + 48 + 77 = **205 B** ≤ 208 (`MAX_AVATAR_BYTES`), side 12 →
 * 212 B. The bound does not rely on any zlib implementation: the stored stream is ours.
 */
internal object IndexedPng {

    /** Bit depth 4 holds at most 16 palette entries. */
    const val MAX_COLORS = 16

    private val SIGNATURE = byteArrayOf(-119, 80, 78, 71, 13, 10, 26, 10)
    private const val COLOR_TYPE_INDEXED = 3
    private const val BIT_DEPTH = 4
    private const val STORED_BLOCK_MAX = 65_535

    /** Upper bound of [encode]'s output for a `side × side` frame, any pixels. */
    fun worstCaseSize(side: Int): Int {
        val raw = rawSize(side)
        val blocks = maxOf(1, (raw + STORED_BLOCK_MAX - 1) / STORED_BLOCK_MAX)
        val zlib = 2 + 5 * blocks + raw + 4
        return SIGNATURE.size + 25 + (12 + 3 * MAX_COLORS) + (12 + zlib) + 12
    }

    /** The largest side ≤ [maxSide] whose [worstCaseSize] fits [capBytes]; 0 if none. */
    fun largestGuaranteedSide(capBytes: Int, maxSide: Int): Int =
        (maxSide downTo 1).firstOrNull { worstCaseSize(it) <= capBytes } ?: 0

    /** Encode opaque ARGB [pixels] (`side × side`, row-major) with an adaptive palette. */
    fun encode(pixels: IntArray, side: Int): ByteArray {
        require(side > 0 && pixels.size == side * side) { "pixels must be side × side" }
        val palette = medianCutPalette(pixels, MAX_COLORS)
        val raw = scanlines(pixels, side, palette)
        val deflated = deflate(raw)
        val stored = storedZlib(raw)
        val idat = if (deflated.size < stored.size) deflated else stored

        val out = ByteArrayOutputStream()
        out.write(SIGNATURE)
        val ihdr = ByteArrayOutputStream().apply {
            writeInt(side)
            writeInt(side)
            write(BIT_DEPTH)
            write(COLOR_TYPE_INDEXED)
            write(0) // compression: deflate
            write(0) // filter method 0
            write(0) // no interlace
        }.toByteArray()
        out.chunk("IHDR", ihdr)
        val plte = ByteArray(palette.size * 3)
        palette.forEachIndexed { i, c ->
            plte[i * 3] = (c ushr 16).toByte()
            plte[i * 3 + 1] = (c ushr 8).toByte()
            plte[i * 3 + 2] = c.toByte()
        }
        out.chunk("PLTE", plte)
        out.chunk("IDAT", idat)
        out.chunk("IEND", ByteArray(0))
        return out.toByteArray()
    }

    private fun rawSize(side: Int): Int = side * (1 + (side * BIT_DEPTH + 7) / 8)

    /** Filter byte 0, then two 4-bit indices per byte, high nibble first. */
    private fun scanlines(pixels: IntArray, side: Int, palette: IntArray): ByteArray {
        val rowBytes = (side * BIT_DEPTH + 7) / 8
        val raw = ByteArray(rawSize(side))
        for (y in 0 until side) {
            val rowStart = y * (1 + rowBytes)
            for (x in 0 until side) {
                val index = nearest(palette, pixels[y * side + x])
                val at = rowStart + 1 + x / 2
                val shift = if (x % 2 == 0) 4 else 0
                raw[at] = (raw[at].toInt() or (index shl shift)).toByte()
            }
        }
        return raw
    }

    private fun deflate(raw: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_COMPRESSION)
        try {
            deflater.setInput(raw)
            deflater.finish()
            val out = ByteArrayOutputStream()
            val buf = ByteArray(256)
            while (!deflater.finished()) out.write(buf, 0, deflater.deflate(buf))
            return out.toByteArray()
        } finally {
            deflater.end()
        }
    }

    /** A zlib stream of stored (uncompressed) blocks: its size is known in advance. */
    private fun storedZlib(raw: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(0x78)
        out.write(0x01) // CMF/FLG: deflate, 32K window, no dict; (0x7801 % 31 == 0)
        var offset = 0
        do {
            val len = minOf(STORED_BLOCK_MAX, raw.size - offset)
            val last = offset + len == raw.size
            out.write(if (last) 1 else 0)
            out.write(len and 0xFF)
            out.write(len ushr 8)
            out.write(len.inv() and 0xFF)
            out.write((len.inv() ushr 8) and 0xFF)
            out.write(raw, offset, len)
            offset += len
        } while (offset < raw.size)
        val adler = Adler32().apply { update(raw) }.value.toInt()
        out.writeInt(adler)
        return out.toByteArray()
    }

    private fun ByteArrayOutputStream.writeInt(value: Int) {
        write(value ushr 24)
        write(value ushr 16)
        write(value ushr 8)
        write(value)
    }

    private fun ByteArrayOutputStream.chunk(type: String, data: ByteArray) {
        writeInt(data.size)
        val typeBytes = type.toByteArray(Charsets.US_ASCII)
        write(typeBytes)
        write(data)
        val crc = CRC32().apply {
            update(typeBytes)
            update(data)
        }.value.toInt()
        writeInt(crc)
    }

    private fun channel(argb: Int, ch: Int): Int = (argb ushr (16 - 8 * ch)) and 0xFF

    /**
     * Median cut: split the box with the widest channel range at its median until
     * [maxColors] boxes or nothing is left to split; each entry is its box's mean.
     */
    internal fun medianCutPalette(pixels: IntArray, maxColors: Int): IntArray {
        val boxes = mutableListOf(pixels.toList())
        while (boxes.size < maxColors) {
            var widest = -1
            var widestRange = 0
            var widestChannel = 0
            boxes.forEachIndexed { i, box ->
                for (ch in 0..2) {
                    val range = box.maxOf { channel(it, ch) } - box.minOf { channel(it, ch) }
                    if (range > widestRange) {
                        widest = i
                        widestRange = range
                        widestChannel = ch
                    }
                }
            }
            if (widest < 0) break
            val sorted = boxes.removeAt(widest).sortedBy { channel(it, widestChannel) }
            val mid = sorted.size / 2
            boxes += sorted.subList(0, mid)
            boxes += sorted.subList(mid, sorted.size)
        }
        return IntArray(boxes.size) { i ->
            val box = boxes[i]
            val r = box.sumOf { channel(it, 0) } / box.size
            val g = box.sumOf { channel(it, 1) } / box.size
            val b = box.sumOf { channel(it, 2) } / box.size
            (0xFF shl 24) or (r shl 16) or (g shl 8) or b
        }
    }

    private fun nearest(palette: IntArray, argb: Int): Int {
        var best = 0
        var bestDistance = Int.MAX_VALUE
        palette.forEachIndexed { i, c ->
            var distance = 0
            for (ch in 0..2) {
                val d = channel(c, ch) - channel(argb, ch)
                distance += d * d
            }
            if (distance < bestDistance) {
                best = i
                bestDistance = distance
            }
        }
        return best
    }
}
