// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.min.android.identity.AddressWidth

/**
 * WIDTH-DRIFT S2: address hex strings for tests are **built** from
 * [AddressWidth.HEX_CHARS], not written as a literal.
 *
 * A literal `"0123456789abcdef0123456789abcdef"` (32 characters = 16 bytes) is not
 * a test but a fossilized old value: after the widening of the address to 24 bytes,
 * exactly that literal kept the gate green for a week while five prod sites were broken.
 * A test built from the constant will either move with the next width change
 * or fail — but it cannot lie green.
 *
 * @param pattern hex seed, repeated and cut to the required length.
 *   Case is preserved — for case-insensitivity checks.
 */
internal fun addrHex(pattern: String = "0123456789abcdef"): String {
    require(pattern.isNotEmpty()) { "pattern is empty" }
    require(pattern.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
        "pattern is not hex: $pattern"
    }
    val sb = StringBuilder(AddressWidth.HEX_CHARS + pattern.length)
    while (sb.length < AddressWidth.HEX_CHARS) sb.append(pattern)
    return sb.substring(0, AddressWidth.HEX_CHARS)
}

/** An address in the format `IdentityScreen` shows: groups of 4 separated by spaces. */
internal fun addrHexGrouped(pattern: String = "0123456789abcdef"): String =
    addrHex(pattern).chunked(4).joinToString(" ")
