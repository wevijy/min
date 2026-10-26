// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-472: a second connection from a central the GATT server already holds
 * must not take the held link down. Android names both connections by the same
 * device address; [HeldCentralLinks] tells them apart by the signs a new
 * connection makes. The phone's journal of 2026-10-26 (`phone-diag-5.log`,
 * phone ms) is replayed where it has the numbers.
 */
class HeldCentralLinksTest {

    private companion object {
        const val PC = "78:46:5C:41:A9:2C"
        const val OTHER = "11:22:33:44:55:66"
        const val QUIET = BleRadioManager.HELD_LINK_QUIET_MS
        const val T0 = 1_000_000L
    }

    private fun heldAt(nowMs: Long) = HeldCentralLinks(QUIET).also { it.onAuthenticated(PC, nowMs) }

    /** 08:25:15 UTC: authenticated 55300233, MTU 55498057, Identity read 55499566, challenge 55500204. */
    @Test
    fun a_second_handshake_keeps_the_held_link_while_its_data_flows() {
        val links = heldAt(55_300_233)
        assertTrue("the MTU exchange marks the second connection", links.onConnectionSign(PC))
        assertFalse("its Identity read marks nothing more", links.onConnectionSign(PC))
        assertEquals(
            "the held link after the second connection's challenge",
            HeldCentralLinks.Rehandshake.KEEP_HELD,
            links.onRehandshake(PC, 55_500_204),
        )
    }

    @Test
    fun a_held_link_quiet_past_the_window_gives_way() {
        val links = heldAt(T0)
        links.onInbound(PC, T0 + 1)
        assertEquals(HeldCentralLinks.Rehandshake.DROP_HELD, links.onRehandshake(PC, T0 + 1 + QUIET))
    }

    /** 08:16:11 UTC: the second connection died (`0x08`) and its disconnect dropped the held link. */
    @Test
    fun the_second_connections_disconnect_keeps_the_held_link() {
        val links = heldAt(T0)
        links.onConnectionSign(PC)
        assertEquals(
            "the first disconnect after a second connection",
            HeldCentralLinks.Gone.SECOND_CONNECTION,
            links.onDisconnected(PC, T0 + 1_000),
        )
        assertTrue("still held", links.holds(PC))
        assertEquals(
            "the next one, with no second connection, is the held link's",
            HeldCentralLinks.Gone.HELD_LINK,
            links.onDisconnected(PC, T0 + 2_000),
        )
    }

    @Test
    fun a_disconnect_with_no_second_connection_ends_the_held_link() {
        assertEquals(HeldCentralLinks.Gone.HELD_LINK, heldAt(T0).onDisconnected(PC, T0 + 1))
    }

    @Test
    fun the_refused_second_connections_disconnect_is_its_own() {
        val links = heldAt(T0)
        assertEquals(HeldCentralLinks.Rehandshake.KEEP_HELD, links.onRehandshake(PC, T0 + 1_000))
        assertEquals(HeldCentralLinks.Gone.SECOND_CONNECTION, links.onDisconnected(PC, T0 + 3_600))
    }

    @Test
    fun a_quiet_held_link_goes_with_the_disconnect() {
        val links = heldAt(T0)
        links.onConnectionSign(PC)
        assertEquals(HeldCentralLinks.Gone.HELD_LINK, links.onDisconnected(PC, T0 + QUIET))
    }

    /** Today the second connection's 24-byte label went to the core as the held peer's data. */
    @Test
    fun the_second_connections_label_is_not_data() {
        val links = heldAt(T0)
        assertFalse("control: no second connection, a label-sized write is data", links.takeSecondLabel(PC))
        links.onConnectionSign(PC)
        assertTrue("the second connection's label", links.takeSecondLabel(PC))
        assertFalse("one label per connection; the next is data", links.takeSecondLabel(PC))
    }

    @Test
    fun the_held_link_must_carry_data_after_an_ambiguous_disconnect() {
        val links = heldAt(T0)
        links.onConnectionSign(PC)
        val at = T0 + 1_000
        links.onDisconnected(PC, at)
        assertTrue("no data since: the held link is dropped when the wait ends", links.silentSince(PC, at))
        assertTrue("data on the held link ends the wait", links.onInbound(PC, at + 5_000))
        assertFalse(links.silentSince(PC, at))
        assertFalse("only once", links.onInbound(PC, at + 6_000))
    }

    @Test
    fun an_address_not_held_marks_nothing() {
        val links = heldAt(T0)
        assertFalse("a first connection's MTU exchange", links.onConnectionSign(OTHER))
        assertEquals(HeldCentralLinks.Gone.HELD_LINK, links.onDisconnected(OTHER, T0))
        links.forget(PC)
        assertFalse("a forgotten link", links.onConnectionSign(PC))
    }
}
