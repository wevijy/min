// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/** TASK-905: Android writes a page per Opus frame; the pack joins them. */
class OggOpusPackTest {

    @Test
    fun a_second_of_frames_shares_a_page_and_every_packet_stays() {
        val clip = androidClip(frames = 120)
        val packed = OggOpusPack.pack(clip)

        val before = pages(clip)
        val after = pages(packed)
        assertEquals(2 + 120, before.size)
        assertEquals("two header pages, then 50 + 50 + 20 frames", 2 + 3, after.size)
        assertEquals(packets(before).size, packets(after).size)
        packets(before).zip(packets(after)).forEach { (a, b) -> assertArrayEquals(a, b) }
        assertEquals(27 * 117, clip.size - packed.size)
    }

    @Test
    fun the_pages_are_numbered_timed_and_checked_anew() {
        val after = pages(OggOpusPack.pack(androidClip(frames = 120)))
        assertEquals(after.indices.toList(), after.map { it.sequence })
        assertEquals(listOf(0L, 0L, 48_000L, 96_000L, 115_200L), after.map { it.granule })
        assertEquals("the first starts, the last ends the stream", listOf(2, 0, 0, 0, 4), after.map { it.flags })
        assertTrue(after.all { it.crc == it.countedCrc })
        assertEquals(setOf(SERIAL), after.map { it.serial }.toSet())
    }

    @Test
    fun a_frame_longer_than_a_segment_and_one_over_two_pages_stay_whole() {
        val long = ByteArray(600) { (it * 7).toByte() }
        val split = ByteArray(255 + 40) { (it * 3).toByte() }
        val clip = headers() +
            page(0, 960, 2, lacing(long.size), long) +
            page(0, -1, 3, listOf(255), split.copyOf(255)) +
            page(1, 1920, 4, listOf(40), split.copyOfRange(255, 295)) +
            page(4, 2880, 5, listOf(3), byteArrayOf(1, 2, 3))
        val after = pages(OggOpusPack.pack(clip))
        assertEquals(3, after.size)
        assertEquals(2880L, after.last().granule)
        packets(pages(clip)).zip(packets(after)).forEach { (a, b) -> assertArrayEquals(a, b) }
        assertEquals(5, packets(after).size)
    }

    @Test
    fun a_page_never_holds_more_segments_than_ogg_allows() {
        // 600-byte frames take three segments each: 255 / 3 = 85, over the second's 50;
        // 1600-byte ones take seven: 36 to a page.
        val clip = androidClip(frames = 80, size = 1600)
        val after = pages(OggOpusPack.pack(clip))
        assertEquals(listOf(36 * 7, 36 * 7, 8 * 7), after.drop(2).map { it.segments.size })
    }

    @Test
    fun what_is_not_a_whole_opus_clip_is_left_as_it_is() {
        val clip = androidClip(frames = 10)
        val cases = mapOf(
            "empty" to ByteArray(0),
            "an MP4" to ByteArray(64) { it.toByte() },
            "cut in the middle of a page" to clip.copyOf(clip.size - 5),
            "a damaged byte" to clip.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() },
            "another codec" to page(2, 0, 0, listOf(8), "NotOpus!".toByteArray()) + clip,
            "headers only" to headers(),
        )
        for ((name, bytes) in cases) assertSame(name, bytes, OggOpusPack.pack(bytes))
    }

    /** Ten seconds Min recorded on Android 15 (an emulator, no speech in it). */
    @Test
    fun a_real_recording_loses_only_page_headers() {
        val clip = checkNotNull(javaClass.getResourceAsStream("/min-voice-raw.ogg")).use { it.readBytes() }
        val packed = OggOpusPack.pack(clip)
        System.getProperty("java.io.tmpdir")?.let { java.io.File(it, "min-voice-packed.ogg").writeBytes(packed) }
        val before = pages(clip)
        val after = pages(packed)
        assertEquals("Android gives every frame a page", 2 + 542, before.size)
        assertEquals(2 + 11, after.size)
        assertEquals((before.size - after.size) * 27, clip.size - packed.size)
        packets(before).zip(packets(after)).forEach { (a, b) -> assertArrayEquals(a, b) }
        assertEquals(before.last().granule, after.last().granule)
    }

    @Test
    fun packing_twice_changes_nothing_more() {
        val once = OggOpusPack.pack(androidClip(frames = 120))
        assertArrayEquals(once, OggOpusPack.pack(once))
    }
}

private const val SERIAL = 0x1234ABCD

private class TestPage(
    val flags: Int,
    val granule: Long,
    val serial: Int,
    val sequence: Int,
    val crc: Int,
    val countedCrc: Int,
    val segments: List<Int>,
    val body: ByteArray,
)

/** What `MediaRecorder` writes: the headers, then a page for every 20 ms frame. */
internal fun androidClip(frames: Int, size: Int = 40): ByteArray {
    val out = ByteArrayOutputStream()
    out.write(headers())
    for (i in 0 until frames) {
        val frame = ByteArray(size) { (it + i).toByte() }
        out.write(page(if (i == frames - 1) 4 else 0, 960L * (i + 1), 2 + i, lacing(size), frame))
    }
    return out.toByteArray()
}

private fun headers(): ByteArray {
    val head = "OpusHead".toByteArray() + ByteArray(11) { 1 }
    val tags = "OpusTags".toByteArray() + ByteArray(8)
    return page(2, 0, 0, lacing(head.size), head) + page(0, 0, 1, lacing(tags.size), tags)
}

private fun lacing(size: Int): List<Int> = List(size / 255) { 255 } + (size % 255)

private fun page(flags: Int, granule: Long, sequence: Int, segments: List<Int>, body: ByteArray): ByteArray {
    val b = ByteBuffer.allocate(27 + segments.size + body.size).order(ByteOrder.LITTLE_ENDIAN)
    b.put("OggS".toByteArray()).put(0).put(flags.toByte()).putLong(granule).putInt(SERIAL).putInt(sequence).putInt(0)
    b.put(segments.size.toByte())
    segments.forEach { b.put(it.toByte()) }
    b.put(body)
    b.putInt(22, slowCrc(b.array()))
    return b.array()
}

/** The Ogg checksum bit by bit, on purpose not the table the code uses. */
private fun slowCrc(bytes: ByteArray): Int {
    var crc = 0
    for (byte in bytes) {
        crc = crc xor (byte.toInt() and 0xFF shl 24)
        repeat(8) { crc = if (crc < 0) (crc shl 1) xor 0x04C11DB7 else crc shl 1 }
    }
    return crc
}

private fun pages(clip: ByteArray): List<TestPage> {
    val b = ByteBuffer.wrap(clip).order(ByteOrder.LITTLE_ENDIAN)
    val out = mutableListOf<TestPage>()
    var at = 0
    while (at < clip.size) {
        val count = clip[at + 26].toInt() and 0xFF
        val segments = List(count) { clip[at + 27 + it].toInt() and 0xFF }
        val end = at + 27 + count + segments.sum()
        val raw = clip.copyOfRange(at, end)
        for (i in 22..25) raw[i] = 0
        out += TestPage(
            clip[at + 5].toInt(), b.getLong(at + 6), b.getInt(at + 14), b.getInt(at + 18), b.getInt(at + 22),
            slowCrc(raw), segments, clip.copyOfRange(at + 27 + count, end),
        )
        at = end
    }
    return out
}

private fun packets(pages: List<TestPage>): List<ByteArray> {
    val out = mutableListOf<ByteArray>()
    val now = ByteArrayOutputStream()
    for (p in pages) {
        var at = 0
        for (s in p.segments) {
            now.write(p.body, at, s)
            at += s
            if (s < 255) {
                out += now.toByteArray()
                now.reset()
            }
        }
    }
    return out
}
