// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.min.android.addrHex

/**
 * UX-C: the contact-QR parser `min://contact?hash=<hex>&name=<Uri.encode>`,
 * which `IdentityScreen.kt:224` emits. Pure logic — plain JVM, without
 * Android (`android.net.Uri` here is a stub! → the parser runs on `java.net.URI` +
 * `URLDecoder`).
 *
 * The canon of the encoding side: `Uri.encode(name)` = percent-encoding (space →
 * `%20`, Cyrillic → UTF-8 `%XX` uppercase). The round-trip cases below pin the
 * output of the real `Uri.encode` HARD (the stub must not be called) — the decoder MUST
 * invert it. The hash is delegated to [ContactHash.normalize] and
 * is built from [AddressWidth] via [addrHex] (WIDTH-DRIFT S2: a literal
 * would pin the old width and would lie green).
 */
class ContactUriTest {

    private val h = addrHex()

    @Test
    fun valid_hash_and_simple_name() {
        val r = ContactUri.parse("min://contact?hash=$h&name=Alice")
        assertEquals(h, r?.hash)
        assertEquals("Alice", r?.name)
    }

    @Test
    fun empty_name_param_is_empty_string() {
        val r = ContactUri.parse("min://contact?hash=$h&name=")
        assertEquals(h, r?.hash)
        assertEquals("", r?.name)
    }

    @Test
    fun missing_name_param_is_empty_string() {
        val r = ContactUri.parse("min://contact?hash=$h")
        assertEquals(h, r?.hash)
        assertEquals("", r?.name)
    }

    @Test
    fun url_encoded_space_in_name_decoded() {
        // Uri.encode("Alice Smith") → "Alice%20Smith" (space = %20, NOT '+').
        val r = ContactUri.parse("min://contact?hash=$h&name=Alice%20Smith")
        assertEquals("Alice Smith", r?.name)
    }

    @Test
    fun cyrillic_name_round_trips_against_real_uri_encode_output() {
        // Uri.encode(the Cyrillic name below) = "%D0%90%D0%BB%D0%B8%D1%81%D0%B0"
        // (UTF-8 bytes, uppercase hex). The decoder MUST return the Cyrillic name below.
        val r = ContactUri.parse(
            "min://contact?hash=$h&name=%D0%90%D0%BB%D0%B8%D1%81%D0%B0",
        )
        assertEquals(h, r?.hash)
        assertEquals("Алиса", r?.name)
    }

    @Test
    fun grouped_hash_with_0x_prefix_delegated_to_normalize() {
        // ContactHash.normalize strips 0x / whitespace — the parser must
        // inherit this through delegation (robustness against a hand-made QR).
        val r = ContactUri.parse("min://contact?hash=0x$h&name=Bob")
        assertEquals(h, r?.hash)
        assertEquals("Bob", r?.name)
    }

    @Test
    fun wrong_scheme_is_null() {
        assertNull(ContactUri.parse("http://contact?hash=$h&name=Alice"))
        assertNull(ContactUri.parse("https://contact?hash=$h"))
    }

    @Test
    fun wrong_authority_is_null() {
        assertNull(ContactUri.parse("min://peer?hash=$h&name=Alice"))
        assertNull(ContactUri.parse("min://?hash=$h"))
    }

    @Test
    fun missing_hash_param_is_null() {
        assertNull(ContactUri.parse("min://contact?name=Alice"))
        assertNull(ContactUri.parse("min://contact"))
    }

    @Test
    fun malformed_hash_is_null() {
        // Delegated to ContactHash.normalize: too short / non-hex.
        assertNull(ContactUri.parse("min://contact?hash=dead&name=Alice"))
        assertNull(ContactUri.parse("min://contact?hash=zz" + h.drop(2)))
    }

    @Test
    fun empty_blank_or_garbage_is_null() {
        assertNull(ContactUri.parse(""))
        assertNull(ContactUri.parse("   "))
        assertNull(ContactUri.parse("not a uri at all"))
        assertNull(ContactUri.parse("min:///"))
    }
}
