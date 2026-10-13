// SPDX-License-Identifier: Apache-2.0
package org.min.android.identity

import java.math.BigInteger
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.addrHex

/**
 * MSGR-VERIFY safety number: the crypto core (pure JVM). We check
 * determinism, symmetry (anti-confusion), the format, and that the implementation
 * follows the documented formula EXACTLY (an independent recomputation, not a
 * circular golden), including that the DOMAIN separation is real.
 *
 * WIDTH-DRIFT S2: dest hashes are built from [AddressWidth] via [addrHex].
 * With the literals of the old width the test was green, while `compute` threw
 * `IllegalArgumentException` on every real address — the verification screen
 * did not work at all.
 */
class SafetyNumberTest {

    private val a = addrHex("00112233445566778899aabbccddeeff")
    private val b = addrHex("ffeeddccbbaa99887766554433221100")

    /** An independent implementation of the spec from the docstring — guard against impl drift. */
    private fun specRecompute(h1: String, h2: String, domain: ByteArray): String {
        fun hex(s: String) = ByteArray(s.length / 2) {
            ((Character.digit(s[it * 2], 16) shl 4) or
                Character.digit(s[it * 2 + 1], 16)).toByte()
        }
        val x = hex(h1)
        val y = hex(h2)
        fun ucmp(p: ByteArray, q: ByteArray): Int {
            for (i in p.indices) {
                val d = (p[i].toInt() and 0xFF) - (q[i].toInt() and 0xFF)
                if (d != 0) return d
            }
            return 0
        }
        val (lo, hi) = if (ucmp(x, y) <= 0) x to y else y to x
        val md = MessageDigest.getInstance("SHA-256")
        md.update(domain)
        md.update(lo)
        md.update(hi)
        val first16 = md.digest().copyOfRange(0, 16)
        val dec = BigInteger(1, first16).toString().padStart(40, '0')
        return dec.chunked(5).joinToString(" ")
    }

    @Test
    fun deterministic() {
        assertEquals(SafetyNumber.compute(a, b), SafetyNumber.compute(a, b))
    }

    @Test
    fun symmetric_argument_order_irrelevant() {
        // Critical: both sides (each considers itself "own") get
        // ONE number — otherwise the comparison is pointless.
        assertEquals(SafetyNumber.compute(a, b), SafetyNumber.compute(b, a))
    }

    @Test
    fun format_is_8_groups_of_5_digits() {
        val n = SafetyNumber.compute(a, b)
        assertTrue("format: $n", Regex("""\d{5}( \d{5}){7}""").matches(n))
        assertEquals(47, n.length) // 40 digits + 7 spaces
    }

    @Test
    fun matches_documented_spec_exactly() {
        // impl ≡ spec (independent recomputation with the same domain).
        assertEquals(specRecompute(a, b, byteArrayOf(0x6d, 0x69, 0x6e, 0x2d, 0x73, 0x61, 0x66, 0x65, 0x74, 0x79, 0x2d, 0x76, 0x31, 0x20)), SafetyNumber.compute(a, b))
    }

    @Test
    fun domain_separation_is_real() {
        // With another domain the number must differ — this proves that DOMAIN is really
        // mixed in (not a decorative comment).
        assertNotEquals(
            specRecompute(a, b, byteArrayOf(0x57, 0x52, 0x4f, 0x4e, 0x47, 0x2d, 0x64, 0x6f, 0x6d, 0x61, 0x69, 0x6e, 0x20)),
            SafetyNumber.compute(a, b),
        )
    }

    @Test
    fun different_peer_yields_different_number() {
        val other = addrHex()
        assertNotEquals(SafetyNumber.compute(a, b), SafetyNumber.compute(a, other))
    }

    @Test
    fun hex_case_insensitive() {
        assertEquals(
            SafetyNumber.compute(a, b),
            SafetyNumber.compute(a.uppercase(), b.uppercase()),
        )
    }

    @Test
    fun rejects_wrong_length() {
        assertThrows(IllegalArgumentException::class.java) {
            SafetyNumber.compute("00112233", b) // 4 bytes ≠ the address width
        }
    }

    @Test
    fun rejects_invalid_hex_char() {
        assertThrows(IllegalArgumentException::class.java) {
            SafetyNumber.compute("zz" + a.drop(2), b)
        }
    }
}
