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

    /** TASK-899: a dial the neighbour's own one made needless is given up alone. */
    @Test
    fun a_dial_given_up_is_closed_and_the_others_stay() {
        gatts.begin()
        dial("hanging")
        dial("working")
        assertEquals("one client given up", 1, gatts.giveUp { it == "hanging" })
        assertEquals(listOf("hanging"), closed)
        assertEquals("nothing left to give up", 0, gatts.giveUp { it == "hanging" })
        gatts.closeAll()
        assertEquals("each closed once", listOf("hanging", "working"), closed)
    }

    /** TASK-901: a client the stack said nothing about is held until it is closed. */
    @Test
    fun a_client_is_held_until_it_ended() {
        gatts.begin()
        dial("silent")
        assertEquals(true, gatts.holds("silent"))
        gatts.ended("silent")
        assertEquals(false, gatts.holds("silent"))
    }

    /** TASK-899: only a dial with no answer at all hangs; one in its handshake goes on. */
    @Test
    fun only_a_dial_without_a_connection_hangs() {
        val connects = CentralConnects()
        assertEquals("no answer yet", true, dialHangs("a", setOf("a"), connects))
        assertEquals("no dial", false, dialHangs("b", setOf("a"), connects))
        connects.connected("a")
        assertEquals("connected, in its handshake", false, dialHangs("a", setOf("a"), connects))
    }
}
