// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * TASK-361: what a Timber call leaves in the bug-report journal. The
 * template and its numbers stay; a string argument and an exception message
 * do not, and the raw call holds each of them, so the test is not vacuous.
 */
class DiagTreeTest {

    private val lines = mutableListOf<Triple<Char, String, String>>()
    private val tree = DiagTree { level, tag, text -> lines += Triple(level, tag, text) }

    @Test
    fun the_template_and_its_numbers_stay_and_a_string_argument_does_not() {
        tree.w("send to %s failed after %d tries, ok=%b", "Alice", 3, false)
        assertEquals(listOf(Triple('W', "app", "send to <arg> failed after 3 tries, ok=false")), lines)
    }

    @Test
    fun a_throwable_leaves_its_class_and_not_its_message() {
        tree.e(IllegalStateException("peer Alice at 10.0.0.7 gone"), "link lost")
        tree.w(IllegalArgumentException("Bob"))
        assertEquals(
            listOf(
                Triple('E', "app", "link lost [IllegalStateException]"),
                Triple('W', "app", "[IllegalArgumentException]"),
            ),
            lines,
        )
        for ((_, _, text) in lines) {
            assertFalse(text, text.contains("Alice") || text.contains("10.0.0.7") || text.contains("Bob"))
            assertFalse("no stack frames: $text", text.contains("\tat "))
        }
    }

    @Test
    fun debug_lines_stay_out() {
        tree.d("debug %d", 1)
        tree.v("verbose")
        tree.i("kept")
        assertEquals(listOf(Triple('I', "app", "kept")), lines)
    }

    /**
     * TASK-461: a MAC passed as [PseudonymHex] reaches the sink as one hex run (the Rust
     * scrub then names it with a pseudonym); the same MAC as a string still hides, and so
     * does anything that is not a MAC.
     */
    @Test
    fun a_mac_pseudonym_passes_as_hex_and_a_raw_mac_does_not() {
        tree.i(
            "addr=%s raw=%s bad=%s none=%s",
            PseudonymHex.ofMac("AA:BB:CC:0D:EE:01"),
            "AA:BB:CC:0D:EE:01",
            PseudonymHex.ofMac("not a mac"),
            PseudonymHex.ofMac(null),
        )
        assertEquals(
            listOf(Triple('I', "app", "addr=aabbcc0dee01 raw=<arg> bad=<arg> none=<arg>")),
            lines,
        )
    }

    private enum class Leg {
        BLE,
        TCP {
            override fun toString() = "Alice"
        },
    }

    @Test
    fun an_enum_leaves_its_name_and_null_reads_null() {
        tree.i("leg %s then %s, peer %s, data %s", Leg.BLE, Leg.TCP, null, "Alice")
        assertEquals(listOf(Triple('I', "app", "leg BLE then TCP, peer null, data <arg>")), lines)
    }

    @Test
    fun a_template_that_wants_a_string_where_a_number_was_hidden_is_kept_bare() {
        tree.i("hash %x", "Alice")
        assertEquals(listOf(Triple('I', "app", "hash %x")), lines)
    }
}
