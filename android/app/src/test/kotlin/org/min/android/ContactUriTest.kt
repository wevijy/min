// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * UX-C: парсер контакт-QR `min://contact?hash=<hex>&name=<Uri.encode>`,
 * который эмитит `IdentityScreen.kt:224`. Чистая логика — plain JVM, без
 * Android (`android.net.Uri` тут = stub! → парсер на `java.net.URI` +
 * `URLDecoder`).
 *
 * Каноника encode-стороны: `Uri.encode(name)` = percent-encoding (пробел →
 * `%20`, кириллица → UTF-8 `%XX` uppercase). Round-trip-кейсы ниже фиксируют
 * вывод реального `Uri.encode` ЖЁСТКО (stub звать нельзя) — декодер ОБЯЗАН
 * его инвертировать. Hash делегируется в [ContactHash.normalize] и
 * строится из [AddressWidth] через [addrHex] (WIDTH-DRIFT S2: литерал
 * фиксировал бы старую ширину и врал бы зелёным).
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
        // Uri.encode("Alice Smith") → "Alice%20Smith" (пробел = %20, НЕ '+').
        val r = ContactUri.parse("min://contact?hash=$h&name=Alice%20Smith")
        assertEquals("Alice Smith", r?.name)
    }

    @Test
    fun cyrillic_name_round_trips_against_real_uri_encode_output() {
        // Uri.encode("Алиса") = "%D0%90%D0%BB%D0%B8%D1%81%D0%B0"
        // (UTF-8 байты, uppercase hex). Декодер ОБЯЗАН вернуть "Алиса".
        val r = ContactUri.parse(
            "min://contact?hash=$h&name=%D0%90%D0%BB%D0%B8%D1%81%D0%B0",
        )
        assertEquals(h, r?.hash)
        assertEquals("Алиса", r?.name)
    }

    @Test
    fun grouped_hash_with_0x_prefix_delegated_to_normalize() {
        // ContactHash.normalize снимает 0x/whitespace — парсер должен это
        // унаследовать через делегирование (робастность к рукотворному QR).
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
        // Делегируется в ContactHash.normalize: слишком короткий / non-hex.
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
