// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.PeerLink

/**
 * TASK-406: who Nearby lists and for how long, fed with the FFI events the
 * node emits. `nearby_presence_sim` measures the same two numbers on the
 * node's side, where the interface is not known.
 */
class NearbyRosterTest {

    private companion object {
        const val T0 = 1_700_000_000_000L
        const val ANYA = "a3f91c278e40aa01"
        const val MISHA = "b7c2d1e0f9a8b7c6"
        const val BLE = "ble://44444444444444444444444444444444444444444444"
        const val BLE_2 = "ble://55555555555555555555555555555555555555555555"
        const val WIFI = "udp://[fe80::1%3]"

        /** AutoInterface reports a departed peer with scope 0 (`transport.rs`). */
        const val WIFI_GONE = "udp://[fe80::1%0]"
        const val NODE = "tcp://192.0.2.1:4242"
    }

    private fun announce(hash: String, hops: Int, from: String, link: PeerLink) =
        NodeEvent.AnnounceReceived(
            destinationHashHex = hash,
            identityHashHex = null,
            appData = "name-$hash",
            statusText = "",
            endpoint = null,
            hops = hops.toUByte(),
            heardFrom = from,
            link = link,
        )

    private fun NearbyRoster.hear(ev: NodeEvent.AnnounceReceived, at: Long) = onAnnounce(ev, ev.appData, at)

    private fun NearbyRoster.listed(hash: String) = peers().count { it.hashHex == hash }

    @Test
    fun a_neighbour_whose_link_went_down_leaves_at_once() {
        val roster = NearbyRoster()
        roster.hear(announce(ANYA, 0, BLE, PeerLink.BLE), T0)
        assertEquals("execution proof: the neighbour was listed", 1, roster.listed(ANYA))
        assertTrue("the disconnect changed the list", roster.onDisconnected(BLE))
        assertEquals("listed after its BLE link went down", 0, roster.listed(ANYA))
    }

    @Test
    fun a_wifi_neighbour_leaves_although_its_disconnect_carries_no_scope() {
        val roster = NearbyRoster()
        roster.hear(announce(ANYA, 0, WIFI, PeerLink.WIFI), T0)
        assertEquals("execution proof: the neighbour was listed", 1, roster.listed(ANYA))
        roster.onDisconnected(WIFI_GONE)
        assertEquals("listed after its Wi-Fi peer went away", 0, roster.listed(ANYA))
    }

    @Test
    fun a_silent_neighbour_leaves_one_lifetime_after_it_was_last_heard() {
        val roster = NearbyRoster()
        roster.hear(announce(ANYA, 0, BLE, PeerLink.BLE), T0)
        roster.expire(T0 + NEARBY_LIFETIME_MS - 1)
        assertEquals("execution proof: still listed inside its lifetime", 1, roster.listed(ANYA))
        roster.expire(T0 + NEARBY_LIFETIME_MS)
        assertEquals("listed ${NEARBY_LIFETIME_MS / 1000} s after it was last heard", 0, roster.listed(ANYA))
    }

    @Test
    fun a_fresh_announce_restarts_the_lifetime() {
        val roster = NearbyRoster()
        roster.hear(announce(ANYA, 0, BLE, PeerLink.BLE), T0)
        roster.hear(announce(ANYA, 0, BLE, PeerLink.BLE), T0 + NEARBY_LIFETIME_MS / 2)
        roster.expire(T0 + NEARBY_LIFETIME_MS)
        assertEquals(1, roster.listed(ANYA))
    }

    @Test
    fun peers_behind_a_node_or_a_relay_are_never_listed() {
        val roster = NearbyRoster()
        val heard = listOf(
            // Behind a TCP transport node: relayed, over TCP.
            announce(MISHA, 1, NODE, PeerLink.TCP),
            announce(MISHA, 2, NODE, PeerLink.TCP),
            // The node itself, straight over TCP: a node is not a person nearby.
            announce(MISHA, 0, NODE, PeerLink.TCP),
            // Relayed by a BLE or a Wi-Fi neighbour: multi-hop.
            announce(MISHA, 1, BLE, PeerLink.BLE),
            announce(MISHA, 1, WIFI, PeerLink.WIFI),
        )
        heard.forEachIndexed { i, ev -> roster.hear(ev, T0 + i) }
        assertEquals("listed as nearby, of ${heard.size} announces heard", 0, roster.listed(MISHA))
        // Positive control on the same roster: a direct card is listed.
        roster.hear(announce(ANYA, 0, BLE, PeerLink.BLE), T0)
        assertEquals("execution proof: a direct neighbour is listed", 1, roster.listed(ANYA))
    }

    @Test
    fun a_relayed_copy_neither_adds_nor_takes_away_a_direct_neighbour() {
        val roster = NearbyRoster()
        roster.hear(announce(ANYA, 0, BLE, PeerLink.BLE), T0)
        roster.hear(announce(ANYA, 2, NODE, PeerLink.TCP), T0 + 1)
        assertEquals(listOf(PeerLink.BLE), roster.peers().single().links)
    }

    @Test
    fun the_label_names_every_link_still_up_wifi_first() {
        val roster = NearbyRoster()
        roster.hear(announce(ANYA, 0, BLE, PeerLink.BLE), T0)
        roster.hear(announce(ANYA, 0, WIFI, PeerLink.WIFI), T0 + 1)
        assertEquals(listOf(PeerLink.WIFI, PeerLink.BLE), roster.peers().single().links)
        roster.onDisconnected(WIFI_GONE)
        assertEquals(listOf(PeerLink.BLE), roster.peers().single().links)
        roster.onDisconnected(BLE)
        assertEquals(0, roster.listed(ANYA))
    }

    @Test
    fun one_link_going_down_leaves_the_other_neighbours_alone() {
        val roster = NearbyRoster()
        roster.hear(announce(ANYA, 0, BLE, PeerLink.BLE), T0)
        roster.hear(announce(MISHA, 0, BLE_2, PeerLink.BLE), T0)
        assertTrue(roster.onDisconnected(BLE))
        assertEquals(listOf(MISHA), roster.peers().map { it.hashHex })
        assertEquals("an unknown link changes nothing", false, roster.onDisconnected(NODE))
    }
}
