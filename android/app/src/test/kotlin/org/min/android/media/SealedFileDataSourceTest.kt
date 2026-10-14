// SPDX-License-Identifier: Apache-2.0
package org.min.android.media

import android.net.Uri
import androidx.media3.common.C
import androidx.media3.datasource.DataSourceException
import androidx.media3.datasource.DataSpec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/**
 * TASK-335: the player reads the sealed file through the core by range. A
 * seek reads only the blocks it lands on, never the whole file.
 */
@RunWith(RobolectricTestRunner::class)
class SealedFileDataSourceTest {

    private val uri = Uri.parse("min-file:///clip")
    private val size = 5 * SealedFileDataSource.BLOCK_LEN + 123
    private val source = ByteArray(size) { (it * 31 + 7).toByte() }
    private val fetched = mutableListOf<Long>()

    private fun dataSource() = SealedFileDataSource(size.toLong()) { offset, len ->
        fetched += offset
        source.copyOfRange(offset.toInt(), offset.toInt() + len)
    }

    /** Read until the end, into the middle of a larger buffer. */
    private fun SealedFileDataSource.drain(): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(70_000)
        while (true) {
            val n = read(buf, 3, 65_536)
            if (n == C.RESULT_END_OF_INPUT) break
            out.write(buf, 3, n)
        }
        return out.toByteArray()
    }

    @Test
    fun a_whole_read_is_the_file() {
        val ds = dataSource()
        assertEquals(size.toLong(), ds.open(DataSpec(uri)))
        assertArrayEquals(source, ds.drain())
        assertEquals(uri, ds.uri)
        ds.close()
    }

    @Test
    fun a_seek_near_the_end_fetches_only_the_last_block() {
        val ds = dataSource()
        val at = size - 100L // inside the last, 123-byte block
        assertEquals(100L, ds.open(DataSpec.Builder().setUri(uri).setPosition(at).build()))
        assertArrayEquals(source.copyOfRange(at.toInt(), size), ds.drain())
        ds.close()
        assertEquals(listOf(5L * SealedFileDataSource.BLOCK_LEN), fetched)
    }

    @Test
    fun a_bounded_range_stops_at_its_length() {
        val ds = dataSource()
        val at = SealedFileDataSource.BLOCK_LEN - 10L
        val spec = DataSpec.Builder().setUri(uri).setPosition(at).setLength(20).build()
        assertEquals(20L, ds.open(spec))
        assertArrayEquals(source.copyOfRange(at.toInt(), at.toInt() + 20), ds.drain())
        ds.close()
        assertEquals("the range straddles two blocks", 2, fetched.size)
    }

    @Test
    fun a_position_past_the_end_is_refused() {
        val ds = dataSource()
        val spec = DataSpec.Builder().setUri(uri).setPosition(size + 1L).build()
        assertThrows(DataSourceException::class.java) { ds.open(spec) }
        assertTrue(fetched.isEmpty())
    }

    @Test
    fun a_failed_core_read_is_a_source_error() {
        val ds = SealedFileDataSource(size.toLong()) { _, _ -> error("locked") }
        ds.open(DataSpec(uri))
        assertThrows(DataSourceException::class.java) { ds.read(ByteArray(10), 0, 10) }
    }
}
