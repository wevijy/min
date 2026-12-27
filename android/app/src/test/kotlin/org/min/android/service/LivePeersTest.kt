// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test
import uniffi.min_ffi.LinkRole
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.NodeEventMore
import uniffi.min_ffi.PeerLink

/**
 * TASK-428: the service's set of live links — the one the "Network" screen
 * shows. Field: after "Stop" it said "Connected" over a closed socket.
 */
class LivePeersTest {

    private companion object {
        const val TCP = "tcp://10.0.2.2:4242"
    }

    @Test
    fun a_connect_adds_and_a_disconnect_removes() {
        val peers = LivePeers()
        peers.onEvent(NodeEvent.PeerConnected(TCP))
        peers.onEvent(NodeEvent.PeerConnected("ble://ab"))
        assertEquals(setOf(TCP, "ble://ab"), peers.flow.value)
        peers.onEvent(NodeEvent.PeerDisconnected(TCP))
        assertEquals(setOf("ble://ab"), peers.flow.value)
    }

    /**
     * A stopped node emits no disconnect. Control: without [LivePeers.clear]
     * the link stays — what the UI used to show.
     */
    @Test
    fun stop_leaves_no_link_although_no_disconnect_came() {
        val control = LivePeers()
        control.onEvent(NodeEvent.PeerConnected(TCP))
        assertEquals("control: no disconnect, the link stays", setOf(TCP), control.flow.value)

        val peers = LivePeers()
        peers.onEvent(NodeEvent.PeerConnected(TCP))
        peers.clear()
        assertEquals(emptySet<String>(), peers.flow.value)
        assertEquals(0, peers.size)
    }

    /**
     * TASK-473: "Stop" and a lost node count as a node down, which takes
     * every link off Nearby; a transport switch only clears.
     */
    @Test
    fun a_node_down_is_counted_and_a_switch_is_not() {
        val peers = LivePeers()
        peers.onEvent(NodeEvent.PeerConnected(TCP))
        peers.clear()
        assertEquals("a switch is not a node down", 0L, peers.nodeDowns.value)
        peers.onEvent(NodeEvent.PeerConnected(TCP))
        peers.nodeDown()
        assertEquals(emptySet<String>(), peers.flow.value)
        assertEquals("a stop is a node down", 1L, peers.nodeDowns.value)
    }

    private fun near(peer: String, addr: String) = NodeEvent.ContactNearby(peer, addr, PeerLink.WIFI)

    /** TASK-896: the core tells of these once; a screen opened later asks here. */
    @Test
    fun what_was_told_once_is_kept_until_it_ends() {
        val peers = LivePeers()
        val wifi = "udp://[fe80::1%3]"
        val session = NodeEvent.SecureSessionEstablished("aa", LinkRole.INITIATOR)
        peers.onEvent(near("aa", wifi))
        peers.onEvent(near("aa", "ble://ab"))
        peers.onEvent(near("bb", wifi))
        peers.onEvent(session)
        assertEquals(listOf(near("aa", wifi), near("aa", "ble://ab"), near("bb", wifi), session), peers.told())

        peers.onEvent(NodeEvent.More(NodeEventMore.ContactNotNearby("bb", wifi)))
        assertEquals("one contact's mark", listOf(near("aa", wifi), near("aa", "ble://ab"), session), peers.told())
        peers.onEvent(NodeEvent.PeerDisconnected("udp://[fe80::1%0]"))
        assertEquals("the link's marks", listOf(near("aa", "ble://ab"), session), peers.told())
        peers.onEvent(NodeEvent.SecureSessionDetached("aa"))
        assertEquals(listOf<NodeEvent>(near("aa", "ble://ab")), peers.told())
        peers.clear()
        assertEquals("a stopped node", emptyList<NodeEvent>(), peers.told())
    }

    /**
     * TASK-410: AutoInterface connects a peer with its scope id and reports
     * it gone with scope 0 (`min_transport::transport`).
     */
    @Test
    fun a_wifi_peer_leaves_although_its_disconnect_carries_scope_zero() {
        val peers = LivePeers()
        val wifi = "udp://[fe80::1%3]"
        val other = "udp://[fe80::2%3]"
        peers.onEvent(NodeEvent.PeerConnected(wifi))
        peers.onEvent(NodeEvent.PeerConnected(other))
        assertEquals("execution proof: both peers counted", 2, peers.size)
        peers.onEvent(NodeEvent.PeerDisconnected("udp://[fe80::1%0]"))
        assertEquals(setOf(other), peers.flow.value)
    }
}
