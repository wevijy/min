// SPDX-License-Identifier: Apache-2.0
package org.min.android.identity

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.min.android.addrHex
import org.min.android.addrHexGrouped

/**
 * NEW-CHAT-1: a normalizer of the LXMF destination hash entered by the user
 * when starting a new chat. Pure logic — plain JVM, no Android.
 *
 * WIDTH-DRIFT S2: the expected width is taken from [AddressWidth] via [addrHex],
 * and NOT as a literal — 32-character literals kept this gate green all the
 * week that `normalize` returned `null` for any real address.
 * IdentityScreen shows the hash grouped by 4 with spaces
 * (`chunked(4).joinToString(" ")`) — a copy-paste MUST pass.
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
        // Exactly the IdentityScreen format: chunked(4).joinToString(" ").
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
        // The length is right, the characters are not.
        assertNull(ContactHash.normalize("zz" + addrHex().drop(2)))
    }

    @Test
    fun empty_or_blank_is_null() {
        assertNull(ContactHash.normalize(""))
        assertNull(ContactHash.normalize("    "))
        assertNull(ContactHash.normalize("\n\t "))
    }
}
