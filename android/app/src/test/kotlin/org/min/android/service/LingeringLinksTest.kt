// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** TASK-887: a dial does not join the old connection this side has just given up. */
class LingeringLinksTest {

    private val cap = BleRadioManager.LINGERING_LINK_CAP_MS

    @Test
    fun a_dial_waits_for_the_end_of_the_connection_given_up() {
        val links = LingeringLinks(cap)
        links.connected("peer")
        assertTrue("held, not given up", links.mayDial("peer", 0))
        links.gaveUp("peer", 0)
        assertFalse(links.mayDial("peer", cap - 1))
        assertTrue("another neighbour is dialled", links.mayDial("other", 1))
        links.ended("peer")
        assertTrue("at once", links.mayDial("peer", 1))
    }

    @Test
    fun the_wait_has_an_end_and_needs_a_connection() {
        val links = LingeringLinks(cap)
        links.gaveUp("peer", 0)
        assertTrue("not connected", links.mayDial("peer", 0))
        links.connected("peer")
        links.gaveUp("peer", 0)
        assertTrue("the end was never told", links.mayDial("peer", cap))
    }

    @Test
    fun the_radio_tells_it_everything() {
        val radio = File("src/main/kotlin/org/min/android/service/BleRadioManager.kt").readText()
        fun bodyOf(head: String): String {
            val from = radio.indexOf(head)
            assertTrue(head, from >= 0)
            return radio.substring(from, radio.indexOf("\n    }\n", from))
        }
        assertTrue(bodyOf("private fun dropServerLink(").contains("lingeringLinks.gaveUp("))
        assertTrue(bodyOf("private fun centralGone(").contains("if (reached) lingeringLinks.gaveUp("))
        assertTrue(radio.contains("lingeringLinks.connected(device.address)"))
        assertTrue(radio.contains("lingeringLinks.ended(device.address)"))
        val asked = radio.indexOf("!lingeringLinks.mayDial(addr, now)")
        assertTrue("before the dial", asked in 0 until radio.indexOf("dialing.putIfAbsent(addr, true)"))
    }
}
