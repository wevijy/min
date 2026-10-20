// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.media.voiceReadAt

/**
 * `VOICE-NOTE-PLAINTEXT-SURVIVES-IN-CACHE` — the arithmetic of reading from memory.
 *
 * The player no longer writes the decrypted body to `cacheDir`; instead of a file
 * `MediaPlayer` reads a `MediaDataSource`. The source itself is an Android class and is not
 * created on plain JVM, so the function extracted from it is checked — the boundary
 * logic: its error is silent (the player simply "does not play").
 */
class VoiceReadAtTest {

    private val data = ByteArray(10) { it.toByte() }

    @Test
    fun reads_a_full_chunk_from_the_start() {
        val buf = ByteArray(4)
        assertEquals(4, voiceReadAt(data, 0, buf, 0, 4))
        assertArrayEquals(byteArrayOf(0, 1, 2, 3), buf)
    }

    @Test
    fun reads_from_an_arbitrary_position() {
        val buf = ByteArray(3)
        assertEquals(3, voiceReadAt(data, 6, buf, 0, 3))
        assertArrayEquals(byteArrayOf(6, 7, 8), buf)
    }

    @Test
    fun tail_shorter_than_requested_returns_what_is_there() {
        val buf = ByteArray(8)
        assertEquals(2, voiceReadAt(data, 8, buf, 0, 8))
        assertArrayEquals(byteArrayOf(8, 9), buf.copyOfRange(0, 2))
    }

    @Test
    fun end_of_stream_is_minus_one_not_zero() {
        // The MediaDataSource contract: 0 means "nothing right now", −1 means the end.
        // Confusing them = the player hangs instead of finishing.
        assertEquals(-1, voiceReadAt(data, data.size.toLong(), ByteArray(4), 0, 4))
        assertEquals(-1, voiceReadAt(data, 1_000, ByteArray(4), 0, 4))
        assertEquals(-1, voiceReadAt(data, -1, ByteArray(4), 0, 4))
    }

    @Test
    fun writes_at_the_requested_buffer_offset_and_never_past_its_end() {
        val buf = ByteArray(6) { -1 }
        assertEquals(3, voiceReadAt(data, 0, buf, 2, 3))
        assertArrayEquals(byteArrayOf(-1, -1, 0, 1, 2, -1), buf)
        // They ask for more than the buffer has room for — we cut to the buffer.
        val tight = ByteArray(4)
        assertEquals(2, voiceReadAt(data, 0, tight, 2, 10))
        assertArrayEquals(byteArrayOf(0, 0, 0, 1), tight)
    }

    @Test
    fun zero_or_negative_size_is_a_no_op() {
        val buf = ByteArray(4) { -1 }
        assertEquals(0, voiceReadAt(data, 0, buf, 0, 0))
        assertEquals(0, voiceReadAt(data, 0, buf, 0, -5))
        assertArrayEquals(ByteArray(4) { -1 }, buf)
    }

    @Test
    fun empty_clip_reports_end_of_stream_immediately() {
        assertEquals(-1, voiceReadAt(ByteArray(0), 0, ByteArray(4), 0, 4))
    }
}
