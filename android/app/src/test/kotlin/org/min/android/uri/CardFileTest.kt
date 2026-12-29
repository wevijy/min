// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.media.FileProxyProvider
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** TASK-928: the card as a file carries the link whole, and nothing else passes for a card. */
@RunWith(RobolectricTestRunner::class)
class CardFileTest {
    private val link = IntroUri.build(ByteArray(7_100) { it.toByte() })

    @After
    fun clean() = FileProxyProvider.forgetAll()

    @Test
    fun a_card_file_gives_the_same_link_back() {
        val file = CardFile.item("Анна Петрова", link)
        assertEquals("Анна_Петрова.mincard", file.name)
        assertTrue("longer than one Telegram message", link.length > 4096)
        val bytes = runBlocking { file.read(0, file.size.toInt()) }
        assertEquals(link, CardFile.read(bytes.inputStream()))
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
    fun each_share_has_its_own_address_and_ends_the_one_before() {
        val app = RuntimeEnvironment.getApplication()
        val first = CardFile.serve(app, CardFile.item("Anna", link))
        assertNotNull("control: it is served", FileProxyProvider.reader(first))
        val second = CardFile.serve(app, CardFile.item("Anna", link))
        assertNotEquals(first, second)
        assertEquals("the app still sees the file's name", "Anna.mincard", second.lastPathSegment)
        assertNull("the earlier address does not reach the later card", FileProxyProvider.reader(first))
        assertNotNull(FileProxyProvider.reader(second))
        CardFile.letGo(first)
        assertNotNull("an old share's end leaves the new one alone", FileProxyProvider.reader(second))
        CardFile.letGo()
        assertNull(FileProxyProvider.reader(second))
    }
}
