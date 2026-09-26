// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-148: which saved node a live TCP peer is. The node reports a peer as
 * `tcp://<resolved ip>:<port>`, while the list holds what the person typed,
 * often a DNS name, so the row status compares addresses, not strings.
 */
class NodeLinkStatusTest {

    private fun ips(vararg literal: String) = literal.map { InetAddress.getByName(it) }

    @Test
    fun splits_host_and_port_of_an_endpoint() {
        assertEquals("node.example" to 4242, endpointHostPort("node.example:4242"))
        assertEquals("::1" to 4242, endpointHostPort("[::1]:4242"))
        assertNull(endpointHostPort("node.example"))
        assertNull(endpointHostPort("node.example:x"))
    }

    @Test
    fun peer_is_the_node_when_address_and_port_match() {
        assertTrue(tcpPeerIs("tcp://203.0.113.7:4242", 4242, ips("203.0.113.7")))
    }

    @Test
    fun ipv6_matches_although_both_sides_print_it_differently() {
        assertTrue(tcpPeerIs("tcp://[::1]:4242", 4242, ips("0:0:0:0:0:0:0:1")))
    }

    @Test
    fun another_port_on_the_same_host_is_another_node() {
        assertFalse(tcpPeerIs("tcp://203.0.113.7:4243", 4242, ips("203.0.113.7")))
    }

    @Test
    fun another_host_is_another_node() {
        assertFalse(tcpPeerIs("tcp://203.0.113.8:4242", 4242, ips("203.0.113.7")))
    }

    @Test
    fun non_tcp_peers_are_never_a_node() {
        assertFalse(tcpPeerIs("ble://00aa", 4242, ips("203.0.113.7")))
        assertFalse(tcpPeerIs("udp://[fe80::1%2]", 4242, ips("fe80::1")))
    }
}
