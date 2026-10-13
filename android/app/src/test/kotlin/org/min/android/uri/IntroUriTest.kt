// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import java.util.Base64
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * ONBOARD-1: the carrier of a contact card is the link `min://intro?c=<base64url>`.
 * Pure logic, plain JVM: [IntroUri] deliberately does not touch `android.*`.
 *
 * What is guarded here, and why this way:
 *  - **round-trip over a corpus**, not on one golden vector. One vector
 *    catches a typo in the alphabet but not an error at a padding boundary —
 *    base64 has a 3-byte period, so the corpus runs through the lengths in a row.
 *  - **rejection of a substituted alphabet**: plain base64 (`+`/`/`) must not
 *    reach the verifier silently.
 *  - **duplicate `c`** — rejection, not "the first one wins".
 * The format of the card itself (magic, version, signatures) is NOT checked here: its
 * owner is `bind_verified_intro_card` in Rust, and a second owner is not needed.
 */
class IntroUriTest {

    /** A deterministic "card" of the required length — its content does not matter. */
    private fun card(n: Int): ByteArray = ByteArray(n) { (it * 31 + 7).toByte() }

    @Test
    fun round_trip_over_a_corpus_of_lengths() {
        // 1..64 covers all three residues mod 3 many times over; 7058 and 7122
        // are the real card bounds (INTRO_CARD_FIXED_LEN, and that plus the name).
        val lengths = (1..64).toList() + listOf(1963, 5003, 7058, 7122)
        var checked = 0
        for (n in lengths) {
            val original = card(n)
            val back = IntroUri.parse(IntroUri.build(original))
            assertNotNull("length $n did not parse", back)
            assertArrayEquals("length $n drifted", original, back)
            checked++
        }
        // Evidence of execution: the hand asserts it PASSED all the lengths.
        assertEquals(68, checked)
    }

    @Test
    fun built_link_has_the_family_shape_and_needs_no_escaping() {
        val link = IntroUri.build(card(7058))
        assertTrue(link.startsWith("min://intro?c="))
        val payload = link.removePrefix("min://intro?c=")
        // The whole base64url alphabet is legal in a query ⇒ not a single `%`, `+`, `/`
        // or `=`; if this stops being true, the link starts to bloat again through
        // percent-encoding.
        assertTrue(payload.all { it.isLetterOrDigit() || it == '-' || it == '_' })
        // The order of magnitude of the link — the reason the QR was rejected.
        assertEquals(9411, payload.length)
    }

    @Test
    fun standard_base64_alphabet_is_rejected() {
        // Pick an input where the standard alphabet actually yields `+` or `/`.
        val raw = ByteArray(300) { (it * 17 + 251).toByte() }
        val std = Base64.getEncoder().withoutPadding().encodeToString(raw)
        assertTrue("needs input with + or /", std.any { it == '+' || it == '/' })
        assertNull(IntroUri.parse("min://intro?c=$std"))
    }

    @Test
    fun duplicate_payload_param_is_rejected() {
        val one = Base64.getUrlEncoder().withoutPadding().encodeToString(card(32))
        val two = Base64.getUrlEncoder().withoutPadding().encodeToString(card(48))
        assertNull(IntroUri.parse("min://intro?c=$one&c=$two"))
    }

    @Test
    fun wrong_scheme_or_authority_is_rejected() {
        val ok = Base64.getUrlEncoder().withoutPadding().encodeToString(card(32))
        assertNotNull(IntroUri.parse("min://intro?c=$ok"))
        assertNull(IntroUri.parse("min://contact?c=$ok"))
        assertNull(IntroUri.parse("https://intro?c=$ok"))
        assertNull(IntroUri.parse("min://?c=$ok"))
    }

    @Test
    fun missing_empty_or_garbage_payload_is_rejected() {
        assertNull(IntroUri.parse("min://intro"))
        assertNull(IntroUri.parse("min://intro?c="))
        assertNull(IntroUri.parse("min://intro?other=abcd"))
        assertNull(IntroUri.parse("min://intro?c=не-base64url"))
        assertNull(IntroUri.parse(""))
        assertNull(IntroUri.parse("   "))
    }

    @Test
    fun surrounding_whitespace_survives_a_paste() {
        val original = card(128)
        val link = IntroUri.build(original)
        assertArrayEquals(original, IntroUri.parse("  \n$link\t "))
    }

    @Test
    fun unknown_extra_params_do_not_break_forward_compat() {
        val original = card(64)
        val link = IntroUri.build(original) + "&future=whatever"
        assertArrayEquals(original, IntroUri.parse(link))
    }
}
