// SPDX-License-Identifier: Apache-2.0
package org.min.android.identity

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-301: the "new chat" hint and error name the address width. A literal
 * "32" outlived the width change and told people to type an address the
 * field then refused; the number now comes from [AddressWidth.HEX_CHARS].
 */
class AddressWidthTextTest {

    private fun string(locale: String, name: String): String {
        val xml = File("src/main/res/$locale/strings.xml").readText()
        val m = Regex("""<string name="$name">([^<]*)</string>""").find(xml)
        return checkNotNull(m) { "$name not found in $locale" }.groupValues[1]
    }

    @Test
    fun the_new_chat_texts_take_the_width_from_the_address() {
        val keys = listOf("newchat_hash_hint", "newchat_invalid")
        var checked = 0
        for (locale in listOf("values", "values-ru")) {
            for (key in keys) {
                val text = string(locale, key)
                assertTrue("$locale/$key carries no width placeholder: $text", "%1\$d" in text)
                assertTrue(
                    "$locale/$key does not name ${AddressWidth.HEX_CHARS}",
                    text.format(AddressWidth.HEX_CHARS).contains("${AddressWidth.HEX_CHARS}"),
                )
                checked++
            }
        }
        assertEquals(4, checked)
    }
}
