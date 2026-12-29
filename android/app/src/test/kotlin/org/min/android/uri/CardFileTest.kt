// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import java.io.File
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** TASK-928: the card as a file carries the link whole, and nothing else passes for a card. */
class CardFileTest {
    private val cache: File = Files.createTempDirectory("card").toFile()
    private val link = IntroUri.build(ByteArray(7_100) { it.toByte() })

    @After
    fun clean() {
        cache.deleteRecursively()
    }

    @Test
    fun a_card_file_gives_the_same_link_back() {
        val file = CardFile.write(cache, "Анна Петрова", link)
        assertEquals("Анна_Петрова.mincard", file.name)
        assertTrue("longer than one Telegram message", link.length > 4096)
        assertEquals(link, file.inputStream().use(CardFile::read))
    }

    @Test
    fun a_file_that_is_not_a_card_is_refused() {
        fun read(text: String) = CardFile.read(text.byteInputStream())
        assertEquals("control", link, read("$link\n"))
        assertNull(read(""))
        assertNull(read("hello"))
        assertNull("cut in the middle of a character set", read(link.replace("intro", "node")))
        assertNull("too long", read(link + "A".repeat(64 * 1024)))
    }

    @Test
    fun the_name_is_safe_for_a_file_system() {
        assertEquals("a_b.mincard", CardFile.fileName("../a/b"))
        assertEquals("min.mincard", CardFile.fileName("🙂"))
        assertEquals(40 + ".mincard".length, CardFile.fileName("я".repeat(200)).length)
    }

    @Test
    fun one_card_is_kept_and_only_for_an_hour() {
        CardFile.write(cache, "Old", link)
        val file = CardFile.write(cache, "New", link)
        assertEquals(listOf("New.mincard"), File(cache, CardFile.DIR).list()!!.toList())
        assertEquals(0, CardFile.sweep(cache, file.lastModified() + 30 * 60_000))
        assertTrue(file.exists())
        assertEquals(1, CardFile.sweep(cache, file.lastModified() + 61 * 60_000))
        assertFalse(file.exists())
    }
}
