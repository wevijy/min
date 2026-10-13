// SPDX-License-Identifier: Apache-2.0
package org.min.android.identity

/**
 * Normalizer of the LXMF destination hash entered by the user when starting
 * a new chat. Accepts both a "raw" hex and the format shown by
 * `IdentityScreen` (grouped by 4 with spaces), and an optional
 * `0x` prefix — common copy-paste artifacts.
 *
 * Canonical: the address width is taken from [AddressWidth] (derived from Rust
 * `min-identity::ADDRESS_LEN`), NOT a literal — WIDTH-DRIFT S1: this used to hold
 * 32 (16 bytes), and after the address was widened to 24 bytes `normalize` returned
 * `null` for any real address, breaking the contact-QR scan, the invite-QR scan and
 * manual address entry. Any internal/external whitespace is stripped.
 *
 * @return lowercase hex of width [AddressWidth.HEX_CHARS], or `null` if
 *   the input is invalid.
 */
object ContactHash {

    /** Address width in hex characters (= `ADDRESS_LEN` × 2). */
    val HEX_LEN: Int = AddressWidth.HEX_CHARS

    fun normalize(raw: String): String? {
        val stripped = raw
            .filterNot { it.isWhitespace() }
            .lowercase()
            .removePrefix("0x")
        if (stripped.length != HEX_LEN) return null
        if (!stripped.all { it in '0'..'9' || it in 'a'..'f' }) return null
        return stripped
    }
}
