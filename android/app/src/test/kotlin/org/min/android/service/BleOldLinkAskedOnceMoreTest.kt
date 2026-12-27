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

    /** Dropping the inherited connection does not end it: its peer has to hear that the session is gone. */
    @Test
    fun a_min_started_anew_tells_the_peer_of_the_old_session() {
        val silent = bodyOf("private fun dropInheritedIfSilent(")
        assertTrue(silent.contains("sayStartedAnew(device)"))
        assertTrue("told before it is dropped", silent.indexOf("sayStartedAnew(") < silent.indexOf("dropServerLink("))
        val heard = bodyOf("private fun handleAuthResponse(")
        assertTrue(heard.contains("if (saysStartedAnew(payload))"))
        assertTrue("a handshake under way is left alone", heard.contains("takeIf { auth.centralIsAuthed(addr) }"))
        assertTrue(heard.contains("dropCentralLinkOf(gatt, queue)"))
    }

    @Test
    fun the_notice_is_no_auth_response() {
        assertTrue(saysStartedAnew(STARTED_ANEW))
        assertFalse(saysStartedAnew(ByteArray(BleChallengeStateMachine.COMBINED_RESPONSE_LEN)))
        assertFalse(saysStartedAnew(ByteArray(0)))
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
        assertTrue("the peer is told, then dropped", dropped.contains("sayStartedAnew(device) { dropServerLink(device) }"))
        assertTrue(
            bodyOf("override fun onCharacteristicWriteRequest(")
                .contains("if (characteristic.uuid != RX_CHAR_UUID) inheritedLinks.onRequest("),
        )
    }
}
