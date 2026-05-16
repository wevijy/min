package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * NEW-CHAT-1: нормализатор LXMF destination-hash, вводимого пользователем
 * при старте нового чата. Чистая логика — plain JVM, без Android.
 *
 * Каноника: TRUNCATED_HASH_LEN=16 байт → 32 hex-символа (source-verified
 * `min-identity`). IdentityScreen показывает hash сгруппированным по 4 с
 * пробелами (`chunked(4).joinToString(" ")`) — копипаст ОБЯЗАН проходить.
 */
class ContactHashTest {

    @Test
    fun canonical_lowercase_passes_unchanged() {
        val h = "0123456789abcdef0123456789abcdef"
        assertEquals(h, ContactHash.normalize(h))
    }

    @Test
    fun uppercase_is_lowercased() {
        assertEquals(
            "aabbccddeeff00112233445566778899",
            ContactHash.normalize("AABBCCDDEEFF00112233445566778899"),
        )
    }

    @Test
    fun grouped_with_spaces_is_stripped() {
        // Ровно формат IdentityScreen: chunked(4).joinToString(" ").
        val grouped = "0123 4567 89ab cdef 0123 4567 89ab cdef"
        assertEquals("0123456789abcdef0123456789abcdef", ContactHash.normalize(grouped))
    }

    @Test
    fun surrounding_and_internal_whitespace_stripped() {
        val messy = "  0123456789abcdef\n0123456789abcdef\t"
        assertEquals("0123456789abcdef0123456789abcdef", ContactHash.normalize(messy))
    }

    @Test
    fun leading_0x_prefix_stripped() {
        assertEquals(
            "0123456789abcdef0123456789abcdef",
            ContactHash.normalize("0x0123456789abcdef0123456789abcdef"),
        )
    }

    @Test
    fun too_short_is_null() {
        assertNull(ContactHash.normalize("0123456789abcdef"))
    }

    @Test
    fun too_long_is_null() {
        assertNull(ContactHash.normalize("0123456789abcdef0123456789abcdefAA"))
    }

    @Test
    fun non_hex_is_null() {
        assertNull(ContactHash.normalize("zz23456789abcdef0123456789abcdef"))
    }

    @Test
    fun empty_or_blank_is_null() {
        assertNull(ContactHash.normalize(""))
        assertNull(ContactHash.normalize("    "))
        assertNull(ContactHash.normalize("\n\t "))
    }
}
