// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.media.BlockReader

/**
 * TASK-445: an inline picture goes out by "Share" and "Save" the way a file
 * does, as an [ExportItem]: a name and a type another app understands, and
 * the bubble's own bytes read by range — the reads `FileProxyProvider` and
 * the copy into Downloads make.
 */
class PictureExportTest {

    private val png = byteArrayOf(0x89.toByte(), 'P'.code.toByte(), 'N'.code.toByte(), 'G'.code.toByte()) +
        ByteArray(60) { it.toByte() }
    private val webp = "RIFF".toByteArray() + ByteArray(4) + "WEBPVP8 ".toByteArray() + ByteArray(20) { 7 }
    private val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()) + ByteArray(40) { 3 }

    @Test
    fun the_type_comes_from_the_bytes() {
        assertEquals("image/png", pictureExport(png, 0L).mime)
        assertEquals("image/webp", pictureExport(webp, 0L).mime)
        assertEquals("image/jpeg", pictureExport(jpeg, 0L).mime)
    }

    @Test
    fun the_name_is_the_message_time_with_the_type_extension() {
        val name = pictureExport(png, 1_792_606_000_000L).name
        assertTrue(name, Regex("Min_\\d{8}_\\d{6}\\.png").matches(name))
        assertTrue(pictureExport(jpeg, 0L).name.endsWith(".jpg"))
    }

    @Test
    fun the_size_is_the_bubbles_bytes() {
        assertEquals(png.size.toLong(), pictureExport(png, 0L).size)
    }

    @Test
    fun read_by_blocks_as_the_virtual_file_does_it_gives_the_bytes_back() {
        val item = pictureExport(png, 0L)
        // A block that does not divide the size: the last one is short.
        val blocks = BlockReader(item.size, 7) { offset, len -> runBlocking { item.read(offset, len) } }
        val out = ByteArray(png.size)
        var at = 0
        while (at < out.size) at += blocks.read(at.toLong(), minOf(5, out.size - at), out, at)
        assertArrayEquals(png, out)
        assertEquals("past the end nothing is read", 0, blocks.read(item.size, 5, ByteArray(5)))
    }
}
