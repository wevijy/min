// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-472: a second handshake from a central the GATT server already holds
 * must not take the held link down; a disconnect does (review of `9dee951d`).
 * Android names both connections by the same device address; [HeldCentralLinks]
 * tells them apart by the signs a new connection makes. The phone's journal of 2026-10-26 (`phone-diag-5.log`,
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

    /** `STATE_DISCONNECTED` on [addr], as `BleRadioManager` handles it. */
    private fun HeldCentralLinks.disconnect(addr: String) = forget(addr)

    /**
     * Review of `9dee951d`, finding 1 (fail-open): connect, MTU and Identity read come
     * from anyone who can use the central's address, so they must not keep an `Authed`
     * link through a disconnect.
     */
    @Test
    fun no_unauthenticated_sign_keeps_a_link_through_a_disconnect() {
        val links = heldAt(T0)
        links.onInbound(PC, T0 + 500)
        assertTrue("control: the MTU exchange marked a second connection", links.onConnectionSign(PC))
        links.disconnect(PC)
        assertFalse("held after a disconnect", links.holds(PC))
    }

    /** Review of `9dee951d`, finding 2: inbound bytes after a disconnect must not renew trust. */
    @Test
    fun inbound_after_a_disconnect_does_not_renew_the_trust_window() {
        val links = heldAt(T0)
        links.onRehandshake(PC, T0 + 500)
        links.disconnect(PC)
        links.onInbound(PC, T0 + 2_000)
        assertEquals(
            "a challenge after the disconnect and the bytes",
            HeldCentralLinks.Rehandshake.DROP_HELD,
            links.onRehandshake(PC, T0 + 2_500),
        )
    }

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
    fun an_address_not_held_marks_nothing() {
        val links = heldAt(T0)
        assertFalse("a first connection's MTU exchange", links.onConnectionSign(OTHER))
        links.forget(PC)
        assertFalse("a forgotten link", links.onConnectionSign(PC))
    }

    /**
     * TASK-867: the soak of 2026-12-23 (`full-1223c`), peripheral side: the central closed
     * its link and dialled again, but the connection under it stayed up, so this side saw
     * no disconnect, no connect and no MTU exchange, only an Identity read and a challenge.
     * The held link was kept for the whole quiet window and the central refused 544 times.
     */
    @Test
    fun a_handshake_again_on_the_same_connection_replaces_the_held_link() {
        val links = heldAt(T0)
        links.onInbound(PC, T0 + 200)
        assertTrue("the Identity read is noticed", links.onConnectionSign(PC, newConnection = false))
        assertTrue("the new handshake's label is not data", links.takeSecondLabel(PC))
        assertEquals(
            HeldCentralLinks.Rehandshake.RESTART,
            links.onRehandshake(PC, T0 + 230),
        )
    }

    /** TASK-472 stays: once a second connection showed itself, its handshake does not take the held link. */
    @Test
    fun an_identity_read_does_not_hide_a_second_connection() {
        val before = heldAt(T0)
        before.onConnectionSign(PC)
        before.onConnectionSign(PC, newConnection = false)
        assertEquals(HeldCentralLinks.Rehandshake.KEEP_HELD, before.onRehandshake(PC, T0 + 230))

        val after = heldAt(T0)
        after.onConnectionSign(PC, newConnection = false)
        after.onConnectionSign(PC)
        assertEquals(HeldCentralLinks.Rehandshake.KEEP_HELD, after.onRehandshake(PC, T0 + 230))
    }

    /** TASK-899: the stack's answer to our own `connect()` is no second connection; the next one is. */
    @Test
    fun the_answer_to_our_own_connect_is_not_a_second_connection() {
        val links = heldAt(T0)
        assertFalse("nothing was asked", links.takeOwnConnectAnswer(PC, T0))
        links.onOwnConnect(PC, T0)
        assertTrue(links.takeOwnConnectAnswer(PC, T0 + 50))
        assertFalse("once", links.takeOwnConnectAnswer(PC, T0 + 60))
        assertEquals(HeldCentralLinks.Rehandshake.RESTART, links.onRehandshake(PC, T0 + 230))

        links.onOwnConnect(PC, T0)
        assertFalse("too late", links.takeOwnConnectAnswer(PC, T0 + HeldCentralLinks.OWN_CONNECT_ANSWER_MS))
    }
}
