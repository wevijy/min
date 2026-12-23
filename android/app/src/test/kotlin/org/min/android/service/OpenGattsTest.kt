// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** TASK-473: a stopped radio leaves no GATT client behind. */
class OpenGattsTest {
    private val closed = mutableListOf<String>()
    private var connects = 0
    private val gatts = OpenGatts<String> { closed += it }

    private fun dial(name: String): String? = gatts.dial {
        connects++
        name
    }

    @Test
    fun a_scan_result_after_the_stop_dials_nobody() {
        gatts.begin()
        assertEquals("control: a running radio dials", "a", dial("a"))
        gatts.closeAll()
        assertNull(dial("b"))
        assertEquals("the stack was asked once", 1, connects)
        gatts.begin()
        assertEquals("a radio started again dials", "c", dial("c"))
    }

    @Test
    fun a_stop_closes_a_dial_with_no_handshake_yet() {
        gatts.begin()
        dial("ended")
        dial("under way")
        gatts.ended("ended")
        gatts.closeAll()
        gatts.closeAll()
        assertEquals("each closed once", listOf("ended", "under way"), closed)
    }
}
