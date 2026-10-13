// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** TASK-334: the virtual file reads the sealed one a block at a time. */
class BlockReaderTest {

    private fun plain(size: Int) = ByteArray(size) { (it * 31 + 7).toByte() }

    private class Counting(val source: ByteArray) {
        var fetches = 0
        var largest = 0
        fun fetch(offset: Long, len: Int): ByteArray {
            fetches++
            largest = maxOf(largest, len)
            return source.copyOfRange(offset.toInt(), offset.toInt() + len)
        }
    }

    @Test
    fun any_window_reads_back_as_the_file() {
        val source = plain(10_000)
        val counting = Counting(source)
        val reader = BlockReader(source.size.toLong(), 1024, counting::fetch)
        for ((offset, len) in listOf(0 to 1, 1000 to 100, 1023 to 2, 5000 to 3000, 9990 to 10)) {
            val out = ByteArray(len)
            assertEquals(len, reader.read(offset.toLong(), len, out))
            assertArrayEquals("[$offset, +$len)", source.copyOfRange(offset, offset + len), out)
        }
    }

    @Test
    fun the_end_is_short_then_empty() {
        val source = plain(3000)
        val reader = BlockReader(source.size.toLong(), 1024, Counting(source)::fetch)
        val out = ByteArray(100)
        assertEquals(40, reader.read(2960, 100, out))
        assertArrayEquals(source.copyOfRange(2960, 3000), out.copyOfRange(0, 40))
        assertEquals(0, reader.read(3000, 100, out))
        assertEquals(0, reader.read(5000, 100, out))
    }

    @Test
    fun a_sequential_read_fetches_each_block_once_and_holds_one() {
        val size = 64 * 1024 + 17
        val source = plain(size)
        val counting = Counting(source)
        val reader = BlockReader(size.toLong(), 4096, counting::fetch)
        val piece = ByteArray(512)
        var at = 0L
        val copy = java.io.ByteArrayOutputStream()
        while (true) {
            val n = reader.read(at, piece.size, piece)
            if (n == 0) break
            copy.write(piece, 0, n)
            at += n
        }
        assertArrayEquals(source, copy.toByteArray())
        assertEquals("one fetch per block", (size + 4095) / 4096, counting.fetches)
        assertTrue("never more than a block per fetch", counting.largest <= 4096)
    }
}
