// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * NEW-CHAT-1: нормализатор LXMF destination-hash, вводимого пользователем
 * при старте нового чата. Чистая логика — plain JVM, без Android.
 *
 * WIDTH-DRIFT S2: ожидаемая ширина берётся из [AddressWidth] через [addrHex],
 * а НЕ литералом — 32-символьные литералы держали этот гейт зелёным всю ту
 * неделю, что `normalize` возвращал `null` на любом настоящем адресе.
 * IdentityScreen показывает hash сгруппированным по 4 с пробелами
 * (`chunked(4).joinToString(" ")`) — копипаст ОБЯЗАН проходить.
 */
class ContactHashTest {

    @Test
    fun canonical_lowercase_passes_unchanged() {
        val h = addrHex()
        assertEquals(h, ContactHash.normalize(h))
    }

    @Test
    fun uppercase_is_lowercased() {
        val upper = addrHex("AABBCCDDEEFF00112233445566778899")
        assertEquals(upper.lowercase(), ContactHash.normalize(upper))
    }

    @Test
    fun grouped_with_spaces_is_stripped() {
        // Ровно формат IdentityScreen: chunked(4).joinToString(" ").
        assertEquals(addrHex(), ContactHash.normalize(addrHexGrouped()))
    }

    @Test
    fun surrounding_and_internal_whitespace_stripped() {
        val h = addrHex()
        val messy = "  " + h.substring(0, 16) + "\n" + h.substring(16) + "\t"
        assertEquals(h, ContactHash.normalize(messy))
    }

    @Test
    fun leading_0x_prefix_stripped() {
        assertEquals(addrHex(), ContactHash.normalize("0x" + addrHex()))
    }

    @Test
    fun too_short_is_null() {
        assertNull(ContactHash.normalize(addrHex().dropLast(2)))
    }

    @Test
    fun too_long_is_null() {
        assertNull(ContactHash.normalize(addrHex() + "aa"))
    }

    @Test
    fun non_hex_is_null() {
        // Длина верная, символы — нет.
        assertNull(ContactHash.normalize("zz" + addrHex().drop(2)))
    }

    @Test
    fun empty_or_blank_is_null() {
        assertNull(ContactHash.normalize(""))
        assertNull(ContactHash.normalize("    "))
        assertNull(ContactHash.normalize("\n\t "))
    }
}
