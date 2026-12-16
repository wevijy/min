// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.min.android.uri.NodeUri

/**
 * TASK-776: the order a node's roads are tried in, and the memory of the one that
 * worked on each network (`plans/transport-candidates-2026-12.md` §7.3). Pure logic.
 */
class NodeRoadsTest {

    private val w = "t1.${"ab".repeat(32)}.16-64.0-32.0-2.15-60"
    private val pin = "9f".repeat(32)

    /** Profile 0 any network, 1 Wi-Fi only (443), 2 cellular only, 3 any. */
    private val link = "min://node?h=203.0.113.7&p=24123&w=$w&k=$pin" +
        "&h1=203.0.113.7&p1=443&m1=w&h2=198.51.100.9&p2=24123&m2=c&h3=192.0.2.200&p3=24123"
    private val profiles = NodeUri.parse(link)!!.profiles

    @Test
    fun without_memory_the_fitting_roads_go_first_in_link_order() {
        assertEquals(listOf(0, 1, 3, 2), profileTryOrder(profiles, NetKind.WIFI, null))
        assertEquals(listOf(0, 2, 3, 1), profileTryOrder(profiles, NetKind.CELL, null))
        // A network with no kind: only unmarked roads fit; the marked ones go last, not away.
        assertEquals(listOf(0, 3, 1, 2), profileTryOrder(profiles, NetKind.OTHER, null))
    }

    @Test
    fun the_road_that_worked_on_this_network_goes_first() {
        assertEquals(listOf(3, 0, 2, 1), profileTryOrder(profiles, NetKind.CELL, "192.0.2.200:24123"))
        // Even one whose mark does not fit: it worked here.
        assertEquals(listOf(1, 0, 2, 3), profileTryOrder(profiles, NetKind.CELL, "203.0.113.7:443"))
        // A remembered road the link no longer has changes nothing.
        assertEquals(profileTryOrder(profiles, NetKind.CELL, null), profileTryOrder(profiles, NetKind.CELL, "203.0.113.7:1"))
    }

    @Test
    fun the_memory_is_per_network() {
        var stored: String? = null
        val memory = NodeRoadMemory({ stored }, { stored = it })
        val wifi = networkKey(NetKind.WIFI, null)
        val mts = networkKey(NetKind.CELL, "25001")
        val beeline = networkKey(NetKind.CELL, "25099")

        memory.remember(link, mts, "192.0.2.200:24123")
        memory.remember(link, wifi, "203.0.113.7:443")
        assertEquals("192.0.2.200:24123", memory.working(link, mts))
        assertEquals("203.0.113.7:443", memory.working(link, wifi))
        assertNull(memory.working(link, beeline))

        // A road that is not the node's is not remembered.
        memory.remember(link, beeline, "203.0.113.7:1")
        assertNull(memory.working(link, beeline))
    }

    @Test
    fun the_memory_is_bounded_and_keeps_the_newest() {
        var stored: String? = null
        val memory = NodeRoadMemory({ stored }, { stored = it })
        val networks = (0..NodeRoadMemory.MAX_ENTRIES).map { networkKey(NetKind.CELL, "250%02d".format(it)) }
        for (network in networks) memory.remember(link, network, "203.0.113.7:443")
        assertNull("the oldest pushed out", memory.working(link, networks.first()))
        assertEquals("203.0.113.7:443", memory.working(link, networks.last()))
        assertEquals(NodeRoadMemory.MAX_ENTRIES, stored!!.lines().size)
    }

    @Test
    fun network_keys_are_coarse() {
        assertEquals("wifi", networkKey(NetKind.WIFI, "25001"))
        assertEquals("cell:25001", networkKey(NetKind.CELL, "25001"))
        assertEquals("cell", networkKey(NetKind.CELL, ""))
        assertEquals("other", networkKey(NetKind.OTHER, null))
    }

    /** The peer the service hands the core: profile 0 in its own fields, the rest after, the order for the network. */
    @Test
    fun a_peer_carries_every_road_and_the_order() {
        val peer = tcpPeerOf(link, NetKind.CELL, "192.0.2.200:24123")!!
        assertEquals("203.0.113.7:24123", peer.addr)
        assertEquals(w, peer.wrapper)
        assertEquals(listOf("203.0.113.7:443", "198.51.100.9:24123", "192.0.2.200:24123"), peer.alternates.map { it.addr })
        assertEquals(listOf(w, w, w), peer.alternates.map { it.wrapper })
        assertEquals(listOf(3u, 0u, 2u, 1u), peer.tryOrder)
        // An old one-road link: nothing new on the wire to the core.
        val old = tcpPeerOf("min://node?h=203.0.113.7&p=24123&w=$w&k=$pin")!!
        assertEquals(emptyList<Any>(), old.alternates)
        assertEquals(emptyList<Any>(), old.tryOrder)
    }
}
