// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-901: a central connection had no deadline once its challenge was written. One
 * whose AUTH_RESPONSE got lost stayed open for minutes, and Bluetooth between the two
 * phones did not come back meanwhile (Pixel 6a and Redmi Note 8 Pro, 2026-12-28).
 *
 * The callbacks need a real stack, so the instrument is the source text, as in
 * [BleOldLinkAskedOnceMoreTest].
 */
class BleHandshakeDeadlineTest {

    private val mask by lazy {
        MainSourceTree.masked(MainSourceTree.file("service/BleRadioManager.kt").readText())
    }

    private fun bodyOf(signature: String): String {
        assertEquals("exactly one `$signature`", 1, MainSourceTree.countOf(mask, signature))
        val open = mask.indexOf('{', mask.indexOf(signature))
        return mask.substring(open, MainSourceTree.matching(mask, open) + 1)
    }

    @Test
    fun the_deadline_runs_from_the_connection_to_the_end_of_the_handshake() {
        val connected = bodyOf("private val gattClientCallback =")
        assertTrue("not armed at the connection", connected.contains("centralHandshakes.asked(gatt.device.address)"))
        val finished = bodyOf("private fun finishCentralHandshake(")
        val ended = finished.indexOf("centralHandshakes.ended(gatt.device.address)")
        assertTrue("not ended by the handshake", ended >= 0)
        assertTrue("ended by a refused label too", ended > finished.indexOf("claimCentralLabel("))
    }

    @Test
    fun a_connection_the_stack_says_nothing_about_is_closed() {
        val body = bodyOf("private fun dropCentral(")
        assertTrue(body.contains("gatt.disconnect()"))
        assertTrue("closed without asking whether it still is open", body.contains("if (!openGatts.holds(gatt)) return@launch"))
        assertTrue("no close without the callback", body.contains("centralGone(gatt)"))
        assertTrue(bodyOf("private fun centralGone(").contains("openGatts.ended(gatt)"))
    }

    /** TASK-899: Android tells the server of the connection our own client opened, too. */
    @Test
    fun a_peer_that_proves_nothing_on_our_own_link_does_not_cost_the_link() {
        val body = bodyOf("private fun armProofTimeout(")
        val ours = body.indexOf("linkToAskAtOnce(centralGatts, addr)")
        assertTrue("our own link is not looked for", ours >= 0)
        assertTrue("the server half is not forgotten alone", body.indexOf("serverLinkGone(device)") > ours)
        assertTrue("dropped before looking", body.indexOf("dropServerLink(device)") > ours)
        assertEquals(1, MainSourceTree.countOf(body, "dropServerLink(device)"))
    }
}
