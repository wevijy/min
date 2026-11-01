// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.concurrent.ConcurrentHashMap
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.identity.AddressWidth
import uniffi.min_ffi.BleEphemeralSignature

/**
 * TASK-473: a BLE radio stopped under live links (Bluetooth off in the system,
 * `BluetoothStateFollow`) closed its GATTs without telling the core, so the
 * core kept the peer for good and the shade counted it. [takePeersDownOnStop]
 * is what `BleRadioManager.stop` reports; the disconnect callback that may
 * still land after it reads the same maps, so the peer goes down once.
 */
class BleRadioStopReportTest {

    private val serverAddr = "AA:AA:AA:AA:AA:01"
    private val centralAddr = "BB:BB:BB:BB:BB:02"
    private val serverPeer = ByteArray(AddressWidth.BYTES) { 0x11 }
    private val centralPeer = ByteArray(AddressWidth.BYTES) { 0x22 }
    private val gatt = "gatt-of-$centralAddr"

    /** An FSM that passes every signature: the decision under test is not the crypto. */
    private fun fsm() = BleChallengeStateMachine(
        ephemeralSign = { BleEphemeralSignature(edPub = ByteArray(32), x25519Pub = ByteArray(32), sig = ByteArray(64)) },
        verifyCallback = { _, _, _, _ -> true },
    )

    private class Radio(val auth: BleChallengeStateMachine) {
        val serverAnnounced: MutableSet<String> = ConcurrentHashMap.newKeySet()
        val serverPeerByAddr = ConcurrentHashMap<String, ByteArray>()
        val centralGatts = ConcurrentHashMap<String, String>()

        fun centralGone(addr: String, gatt: String): String? = centralDisconnectCleanup(
            addr, gatt, auth, mutableMapOf(), mutableMapOf(), mutableMapOf(), mutableMapOf(), centralGatts,
        )
    }

    /** One central announced on the server leg, one peripheral holding its slot on the central leg. */
    private fun radioWithTwoLinks(): Radio {
        val radio = Radio(fsm())
        radio.serverPeerByAddr[serverAddr] = serverPeer
        radio.serverAnnounced += serverAddr
        val hex = centralPeer.bleIdHex()
        radio.auth.centralOnIdentityClaimed(centralAddr, hex)
        radio.auth.centralOnResponse(centralAddr, ByteArray(BleChallengeStateMachine.COMBINED_RESPONSE_LEN))
        assertTrue("execution proof: the central leg is authed", radio.auth.centralIsAuthed(centralAddr))
        assertTrue(claimCentralLabel(radio.centralGatts, emptyMap(), hex, gatt))
        return radio
    }

    @Test
    fun a_stop_reports_each_authenticated_peer_down() {
        val radio = radioWithTwoLinks()
        val down = takePeersDownOnStop(radio.serverAnnounced, radio.serverPeerByAddr, radio.centralGatts)
        assertEquals(
            "server and central peers reported down",
            setOf(serverPeer.bleIdHex(), centralPeer.bleIdHex()),
            down.map { it.bleIdHex() }.toSet(),
        )
        assertEquals("each once", 2, down.size)
    }

    @Test
    fun a_disconnect_callback_after_the_stop_reports_nothing_more() {
        // Control: without the stop, the central's callback reports its peer.
        val control = radioWithTwoLinks()
        assertNotNull("control: the callback alone reports the peer", control.centralGone(centralAddr, gatt))

        val radio = radioWithTwoLinks()
        val down = takePeersDownOnStop(radio.serverAnnounced, radio.serverPeerByAddr, radio.centralGatts)
        assertEquals("execution proof: the stop reported both", 2, down.size)
        assertNull("the central's late callback finds no slot", radio.centralGone(centralAddr, gatt))
        // The server leg's callback reports only an address still in this set (`serverLinkGone`).
        assertTrue("the server leg's announced set is drained", radio.serverAnnounced.isEmpty())
        assertTrue(
            "a second stop reports nothing",
            takePeersDownOnStop(radio.serverAnnounced, radio.serverPeerByAddr, radio.centralGatts).isEmpty(),
        )
    }

    @Test
    fun a_central_never_announced_is_not_reported() {
        val radio = Radio(fsm())
        radio.serverPeerByAddr[serverAddr] = serverPeer
        assertTrue(takePeersDownOnStop(radio.serverAnnounced, radio.serverPeerByAddr, radio.centralGatts).isEmpty())
    }
}
