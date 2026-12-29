// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-894: Min on the peer started anew and dialled us, while we still hold our
 * link to its previous process. Both links share one ACL, so our server gets no
 * `STATE_CONNECTED` for the new one, and the question of [linkToAskAtOnce] that
 * hung on that callback alone was never asked: the first message waited 52 s on
 * the dead link (Redmi Note 8 Pro ↔ Pixel 6a, 2026-12-27). The one sign that
 * always comes is the peer's handshake.
 *
 * `BluetoothGattServer` is final and the callbacks need a real stack, so the
 * instrument is the source text, as in [BlePreparedWriteResponseTest]: it says the
 * question is asked there, not that the peer answers. The phones say the rest.
 */
class BleOldLinkAskedOnceMoreTest {

    private val mask by lazy {
        MainSourceTree.masked(MainSourceTree.file("service/BleRadioManager.kt").readText())
    }

    private fun bodyOf(signature: String): String {
        assertEquals("exactly one `$signature`", 1, MainSourceTree.countOf(mask, signature))
        val open = mask.indexOf('{', mask.indexOf(signature))
        return mask.substring(open, MainSourceTree.matching(mask, open) + 1)
    }

    @Test
    fun a_peer_that_proved_itself_anew_has_our_old_link_to_it_asked() {
        val body = bodyOf("private fun onCentralAuthenticated(")
        assertTrue("the old link is not asked after the peer's handshake", body.contains("askOldLinkTo(device)"))
        assertTrue(bodyOf("private fun askOldLinkTo(").contains("linkToAskAtOnce("))
    }

    /** Messages queued on the dead link must not put the question off: they are what waits for it. */
    @Test
    fun a_busy_queue_does_not_put_that_question_off() {
        assertTrue(bodyOf("private fun askOldLinkTo(").contains("evenIfBusy = true"))
        assertTrue(bodyOf("private fun askIfAlive(").contains("if (!evenIfBusy && queue.size() > 0) return"))
    }

    /** The system tells when the services over there changed: at once when Min stops or starts. */
    @Test
    fun changed_services_have_the_old_link_asked() {
        val heard = bodyOf("override fun onServiceChanged(")
        assertTrue(heard.contains("askOldLinkTo(gatt.device, GATT_OP_TIMEOUT_MS)"))
        assertFalse("another app there changes services too", heard.contains("disconnect") || heard.contains("dropCentral"))
    }

    /** The link may be dead with no new handshake at all: then only our own data can find out. */
    @Test
    fun data_into_a_quiet_link_has_it_asked_behind_a_busy_queue() {
        val pump = bodyOf("private fun startOutboundPump(")
        assertTrue(pump.contains("if (askBesideData(idHex, centralLastInbound, centralLastAlive, centralLastAsked, now, ASK_BESIDE_DATA_MS))"))
        assertTrue(pump.contains("askIfAlive(idHex, evenIfBusy = true"))
    }

    /** A data write to the dead process must not pass for a neighbour that spoke. */
    @Test
    fun data_for_the_dead_process_ends_its_connection_at_once() {
        val rx = bodyOf("private fun onRxWrite(")
        val dropped = rx.substring(rx.indexOf("PeripheralIngestDecision.Drop"))
        assertTrue(dropped.contains("inheritedLinks.takeStaleOnData("))
        assertTrue(dropped.contains("dropServerLink(device)"))
        assertTrue(
            bodyOf("override fun onCharacteristicWriteRequest(")
                .contains("if (characteristic.uuid != RX_CHAR_UUID) inheritedLinks.onRequest("),
        )
    }

    /** TASK-899: our dial to a neighbour that got through first is not left to fail and take the ACL down. */
    @Test
    fun a_dial_still_open_after_the_neighbour_got_through_is_given_up() {
        assertTrue(bodyOf("private fun onCentralAuthenticated(").contains("giveUpHangingDial(device.address)"))
        val body = bodyOf("private fun giveUpHangingDial(")
        val wait = body.indexOf("delay(HANGING_DIAL_MS)")
        assertTrue("asked again after the wait", wait in 0 until body.lastIndexOf("dialHangs("))
        assertTrue(body.contains("openGatts.giveUp"))
        assertTrue(body.contains("dialing.remove(addr)"))
        assertTrue("a connection that came at the last moment", body.contains("centralConnects.gone(addr)"))
    }

    /** TASK-899: an accepted link is kept by this side, so closing our own dial does not end it. */
    @Test
    fun an_accepted_link_is_kept_by_this_side_too() {
        assertTrue(bodyOf("private fun onCentralAuthenticated(").contains("keepLink(device)"))
        val keep = bodyOf("private fun keepLink(")
        val noted = keep.indexOf("heldLinks.onOwnConnect(")
        assertTrue("noted before the stack can answer", noted in 0 until keep.indexOf("gattServer?.connect(device, false)"))
        assertTrue("the giving up lets it go", bodyOf("private fun dropServerLink(").contains("cancelConnection(device)"))
    }
}
