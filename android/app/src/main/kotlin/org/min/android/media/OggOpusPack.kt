// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * TASK-905: joins the pages of an Ogg Opus clip. `MediaRecorder` puts every
 * 20 ms frame into a page of its own, and the 28 bytes of a page header weigh
 * almost as much as the 40 bytes of speech in it. Whole neighbouring pages are
 * joined up to a second of sound, the most RFC 7845 advises for a page, so the
 * frames are not touched and seeking stays as fine.
 */
object OggOpusPack {
    private const val HEADER_BYTES = 27
    private const val FLAGS_AT = 5
    private const val GRANULE_AT = 6
    private const val SERIAL_AT = 14
    private const val SEQUENCE_AT = 18
    private const val CRC_AT = 22
    private const val COUNT_AT = 26

    private const val FLAG_LAST = 4

    /** A packet goes on into the next segment while the segment is full. */
    private const val FULL_SEGMENT = 255
    private const val MAX_SEGMENTS = 255

    /** `OpusHead` and `OpusTags`: they keep pages of their own. */
    private const val HEADER_PACKETS = 2

    /** The granule of a page on which no packet ends. */
    private const val NO_GRANULE = -1L

    /** A second: Opus counts granules at 48 kHz whatever was recorded. */
    private const val PAGE_GRANULES = 48_000L

    private val CAPTURE = "OggS".toByteArray(Charsets.US_ASCII)
    private val OPUS_HEAD = "OpusHead".toByteArray(Charsets.US_ASCII)

    private const val CRC_POLYNOMIAL = 0x04C11DB7
    private val CRC_TABLE = IntArray(256) { i ->
        var r = i shl 24
        repeat(8) { r = if (r < 0) (r shl 1) xor CRC_POLYNOMIAL else r shl 1 }
        r
    }

    private class Page(val flags: Int, val granule: Long, val serial: Int, val segments: ByteArray, val body: ByteArray) {
        val packetsEnded = segments.count { it.toInt() and 0xFF < FULL_SEGMENT }
    }

    /** The same clip on fewer pages; [clip] itself when it is not a whole Ogg Opus stream. */
    fun pack(clip: ByteArray): ByteArray {
        val pages = read(clip) ?: return clip
        val audioAt = audioStart(pages) ?: return clip
        val out = ByteArrayOutputStream(clip.size)
        var sequence = 0
        for (i in 0 until audioAt) write(out, listOf(pages[i]), sequence++)
        val run = mutableListOf<Page>()
        var written = 0L
        for (page in pages.subList(audioAt, pages.size)) {
            val segments = run.sumOf { it.segments.size } + page.segments.size
            if (run.isNotEmpty() && (segments > MAX_SEGMENTS || page.granule - written > PAGE_GRANULES)) {
                written = run.lastOrNull { it.granule != NO_GRANULE }?.granule ?: written
                write(out, run, sequence++)
                run.clear()
            }
            run += page
        }
        write(out, run, sequence)
        return out.toByteArray()
    }

    /** The first page of sound, or `null` when this is not one Opus stream with sound in it. */
    private fun audioStart(pages: List<Page>): Int? {
        val first = pages.firstOrNull() ?: return null
        val isOpus = first.body.size >= OPUS_HEAD.size && OPUS_HEAD.indices.all { first.body[it] == OPUS_HEAD[it] }
        if (!isOpus || pages.any { it.serial != first.serial }) return null
        var packets = 0
        val lastHeader = pages.indexOfFirst { page ->
            packets += page.packetsEnded
            packets >= HEADER_PACKETS
        }
        return (lastHeader + 1).takeIf { lastHeader >= 0 && packets == HEADER_PACKETS && it < pages.size }
    }

    /** Every page of [clip], or `null` at the first byte that is not a sound one. */
    private fun read(clip: ByteArray): List<Page>? {
        val b = ByteBuffer.wrap(clip).order(ByteOrder.LITTLE_ENDIAN)
        val pages = mutableListOf<Page>()
        var at = 0
        while (at < clip.size) {
            if (clip.size - at < HEADER_BYTES || CAPTURE.indices.any { clip[at + it] != CAPTURE[it] }) return null
            val bodyAt = at + HEADER_BYTES + (clip[at + COUNT_AT].toInt() and 0xFF)
            if (bodyAt > clip.size) return null
            val segments = clip.copyOfRange(at + HEADER_BYTES, bodyAt)
            val end = bodyAt + segments.sumOf { it.toInt() and 0xFF }
            if (end > clip.size || crc(clip, at, end) != b.getInt(at + CRC_AT)) return null
            pages += Page(
                flags = clip[at + FLAGS_AT].toInt(),
                granule = b.getLong(at + GRANULE_AT),
                serial = b.getInt(at + SERIAL_AT),
                segments = segments,
                body = clip.copyOfRange(bodyAt, end),
            )
            at = end
        }
        return pages
    }

    /** [run] as one page: it starts as the first of them and ends as the last. */
    private fun write(out: ByteArrayOutputStream, run: List<Page>, sequence: Int) {
        val segments = run.sumOf { it.segments.size }
        val b = ByteBuffer.allocate(HEADER_BYTES + segments + run.sumOf { it.body.size }).order(ByteOrder.LITTLE_ENDIAN)
        b.put(CAPTURE).put(0)
        b.put(((run.first().flags and FLAG_LAST.inv()) or (run.last().flags and FLAG_LAST)).toByte())
        b.putLong(run.lastOrNull { it.granule != NO_GRANULE }?.granule ?: NO_GRANULE)
        b.putInt(run.first().serial).putInt(sequence).putInt(0).put(segments.toByte())
        run.forEach { b.put(it.segments) }
        run.forEach { b.put(it.body) }
        val page = b.array()
        b.putInt(CRC_AT, crc(page, 0, page.size))
        out.write(page)
    }

    /** The Ogg checksum of a page, its own field read as zero. */
    private fun crc(bytes: ByteArray, from: Int, to: Int): Int {
        var crc = 0
        for (i in from until to) {
            val byte = if (i - from in CRC_AT until COUNT_AT) 0 else bytes[i].toInt() and 0xFF
            crc = (crc shl 8) xor CRC_TABLE[(crc ushr 24) xor byte]
        }
        return crc
    }
}
