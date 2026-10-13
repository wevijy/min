// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import java.io.ByteArrayInputStream
import java.io.InputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** TASK-275: an attachment is read only up to its ceiling. */
class BoundedReadTest {

    /** A stream of [size] zero bytes that counts what was read from it. */
    private class CountingStream(private val size: Long) : InputStream() {
        var served = 0L
        override fun read(): Int = if (served < size) 0.also { served++ } else -1
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (served >= size) return -1
            val n = minOf(len.toLong(), size - served).toInt()
            served += n
            return n
        }
    }

    @Test
    fun a_stream_within_the_ceiling_is_read_whole() {
        val bytes = ByteArray(1000) { it.toByte() }
        assertArrayEquals(bytes, ByteArrayInputStream(bytes).readAtMost(1000))
    }

    @Test
    fun a_stream_over_the_ceiling_is_refused_unread() {
        val big = CountingStream(500L * BYTES_PER_MIB)
        assertNull(big.readAtMost(MAX_FILE_ATTACH_BYTES))
        assertTrue(
            "read ${big.served} B of a 500 MiB stream",
            big.served <= MAX_FILE_ATTACH_BYTES + DEFAULT_BUFFER_SIZE,
        )
    }

    @Test
    fun the_file_ceiling_is_the_stores() {
        // Two copies of one number drift silently; the store refuses a
        // larger attachment (`min_store::MAX_ATTACH_BYTES`).
        val rust = java.io.File("../../crates/min-store/src/lib.rs").readText()
        val expr = rust.substringAfter("pub const MAX_ATTACH_BYTES: usize = ")
            .substringBefore(";")
        val value = expr.split("*").map { it.trim().toInt() }.reduce { a, b -> a * b }
        assertEquals(value, MAX_FILE_ATTACH_BYTES)
    }
}
