// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.diag.DiagTree
import timber.log.Timber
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
        const val NODE_2 = "tcp://192.0.2.2:4242"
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

    /**
     * A card heard from a contact. TASK-593: only a contact is listed, so the
     * tests of how links come and go hear contacts; a stranger has its own.
     */
    private fun NearbyRoster.hear(ev: NodeEvent.AnnounceReceived, at: Long) =
        onAnnounce(ev, ev.appData, at, isContact = true)

    private fun NearbyRoster.hearStranger(ev: NodeEvent.AnnounceReceived, at: Long) =
        onAnnounce(ev, ev.appData, at)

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

    // --- TASK-410: contacts heard through the network --------------------

    private fun NearbyRoster.hearContact(ev: NodeEvent.AnnounceReceived, at: Long) =
        onAnnounce(ev, ev.appData, at, isContact = true)

    @Test
    fun a_contact_heard_only_through_a_node_is_online_far_not_nearby() {
        val roster = NearbyRoster()
        roster.hearContact(announce(ANYA, 2, NODE, PeerLink.TCP), T0)
        assertEquals("listed as nearby", 0, roster.listed(ANYA))
        assertEquals(setOf(ANYA), roster.farKeys)
        assertTrue("heard: the chat list may hold its row", roster.isHeard(ANYA))
    }

    @Test
    fun a_contact_relayed_by_a_neighbour_is_far_too() {
        val roster = NearbyRoster()
        roster.hearContact(announce(ANYA, 1, BLE, PeerLink.BLE), T0)
        assertEquals(setOf(ANYA), roster.farKeys)
    }

    @Test
    fun a_stranger_heard_only_through_a_node_is_in_no_list() {
        val roster = NearbyRoster()
        val heard = listOf(
            announce(MISHA, 1, NODE, PeerLink.TCP),
            announce(MISHA, 3, NODE, PeerLink.TCP),
            announce(MISHA, 0, NODE, PeerLink.TCP),
            announce(MISHA, 1, BLE, PeerLink.BLE),
        )
        heard.forEachIndexed { i, ev -> roster.hearStranger(ev, T0 + i) }
        assertEquals("nearby rows, of ${heard.size} announces heard", 0, roster.peers().size)
        assertEquals("far rows, of ${heard.size} announces heard", 0, roster.farKeys.size)
        assertEquals("heard for the chat list", false, roster.isHeard(MISHA))
        // Positive control on the same roster: the same copy of a contact is far.
        roster.hearContact(announce(ANYA, 1, NODE, PeerLink.TCP), T0)
        assertEquals("execution proof: a far contact is kept", setOf(ANYA), roster.farKeys)
    }

    /** TASK-593: a stranger's own card from next to the phone lists nothing. */
    @Test
    fun a_stranger_next_to_the_phone_is_not_listed() {
        val roster = NearbyRoster()
        roster.hearStranger(announce(MISHA, 0, BLE, PeerLink.BLE), T0)
        assertEquals("rows for a stranger next to the phone", 0, roster.listed(MISHA))
        assertEquals("heard for the chat list", false, roster.isHeard(MISHA))
        roster.hear(announce(ANYA, 0, BLE, PeerLink.BLE), T0)
        assertEquals("execution proof: a contact on the same link is listed", 1, roster.listed(ANYA))
    }

    /**
     * TASK-593: a contact found by the exchange of tags sends no cards, so its
     * mark outlives the announce lifetime and leaves only with its link.
     */
    /**
     * TASK-574: a contact whose session rides a live Link is online through
     * the network until the node says the Link died; nearby beats it, and
     * the stop of the node forgets it.
     */
    @Test
    fun a_contact_on_a_live_session_link_is_online_until_it_detaches() {
        val roster = NearbyRoster()
        assertTrue("a new session", roster.onSession(ANYA, up = true))
        assertEquals(setOf(ANYA), roster.farKeys)
        assertTrue(roster.isHeard(ANYA))
        roster.onContactNearby(ANYA, "Аня", BLE, PeerLink.BLE, T0)
        assertEquals("online while nearby", emptySet<String>(), roster.farKeys)
        roster.onDisconnected(BLE)
        assertEquals("online again once it walked away", setOf(ANYA), roster.farKeys)
        assertTrue("the detach", roster.onSession(ANYA, up = false))
        assertEquals(emptySet<String>(), roster.farKeys)
        assertFalse("a second detach changes nothing", roster.onSession(ANYA, up = false))
        roster.onSession(MISHA, up = true)
        roster.clear()
        assertEquals("kept past the stop", emptySet<String>(), roster.farKeys)
    }

    @Test
    fun a_contact_found_by_tags_stays_until_its_link_goes() {
        val roster = NearbyRoster()
        roster.onContactNearby(ANYA, "Аня", BLE, PeerLink.BLE, T0)
        assertEquals(1, roster.listed(ANYA))
        assertEquals(setOf(peerLinkKey(BLE)), roster.peers().single().linkKeys)
        roster.expire(T0 + 10 * NEARBY_LIFETIME_MS)
        assertEquals("listed past the lifetime", 1, roster.listed(ANYA))
        roster.onDisconnected(BLE)
        assertEquals("listed after its link went down", 0, roster.listed(ANYA))
    }

    @Test
    fun a_direct_neighbour_is_nearby_not_far() {
        val roster = NearbyRoster()
        roster.hearContact(announce(ANYA, 2, NODE, PeerLink.TCP), T0)
        roster.hearContact(announce(ANYA, 0, BLE, PeerLink.BLE), T0 + 1)
        assertEquals(1, roster.listed(ANYA))
        assertEquals("far while nearby", emptySet<String>(), roster.farKeys)
        roster.onDisconnected(BLE)
        assertEquals("far again once the neighbour walked away", setOf(ANYA), roster.farKeys)
    }

    @Test
    fun a_far_contact_leaves_with_its_node_link_or_its_lifetime() {
        val roster = NearbyRoster()
        roster.hearContact(announce(ANYA, 2, NODE, PeerLink.TCP), T0)
        roster.hearContact(announce(MISHA, 2, NODE_2, PeerLink.TCP), T0)
        assertTrue("the node link going down changed the list", roster.onDisconnected(NODE))
        assertEquals(setOf(MISHA), roster.farKeys)
        roster.expire(T0 + NEARBY_LIFETIME_MS - 1)
        assertEquals("execution proof: kept inside its lifetime", setOf(MISHA), roster.farKeys)
        assertTrue(roster.expire(T0 + NEARBY_LIFETIME_MS))
        assertEquals(emptySet<String>(), roster.farKeys)
    }

    @Test
    fun a_removed_contact_is_no_longer_far() {
        val roster = NearbyRoster()
        roster.hearContact(announce(ANYA, 2, NODE, PeerLink.TCP), T0)
        roster.remove(ANYA)
        assertEquals(emptySet<String>(), roster.farKeys)
        roster.hearContact(announce(MISHA, 2, NODE, PeerLink.TCP), T0)
        roster.clear()
        assertEquals(emptySet<String>(), roster.farKeys)
    }

    /**
     * The core passes one copy of an announce and drops the rest
     * (`an_announce_heard_twice_is_received_once`). When the copy through a
     * node wins twice in a row, the neighbour's own card never reaches the
     * roster, and he used to leave Nearby a lifetime later while his link was
     * still up.
     */
    @Test
    fun a_neighbour_whose_relayed_copies_win_stays_while_its_link_is_up() {
        val roster = NearbyRoster()
        roster.hear(announce(ANYA, 0, BLE, PeerLink.BLE), T0)
        roster.hear(announce(ANYA, 2, NODE, PeerLink.TCP), T0 + NEARBY_LIFETIME_MS / 2)
        roster.hear(announce(ANYA, 2, NODE, PeerLink.TCP), T0 + NEARBY_LIFETIME_MS - 1)
        roster.expire(T0 + NEARBY_LIFETIME_MS + NEARBY_LIFETIME_MS / 4)
        assertEquals("listed while its BLE link is up and it still announces", 1, roster.listed(ANYA))
        assertEquals(listOf(PeerLink.BLE), roster.peers().single().links)
        // Control: once its link is down, a relayed copy does not bring it back.
        roster.onDisconnected(BLE)
        roster.hear(announce(ANYA, 2, NODE, PeerLink.TCP), T0 + NEARBY_LIFETIME_MS * 2)
        assertEquals("listed after its link went down", 0, roster.listed(ANYA))
    }

    // --- TASK-473: a stopped transport sends no disconnects ---------------

    /**
     * Field 2026-10-26: BLE off in the app, and `bob`'s row kept «Wi-Fi ·
     * Bluetooth» for ≈9 min — the lifetime — because nothing took the BLE link off.
     */
    @Test
    fun a_transport_switched_off_takes_its_links_off_at_once() {
        val roster = NearbyRoster()
        roster.hear(announce(ANYA, 0, BLE, PeerLink.BLE), T0)
        roster.hear(announce(ANYA, 0, WIFI, PeerLink.WIFI), T0)
        roster.hear(announce(MISHA, 0, BLE_2, PeerLink.BLE), T0)
        assertEquals("execution proof: both listed", 2, roster.peers().size)
        assertTrue("the switch changed the list", roster.keepLinksOf(setOf(PeerLink.WIFI)))
        assertEquals("a neighbour on both keeps the Wi-Fi link", listOf(PeerLink.WIFI), roster.peers().single().links)
        assertEquals("a BLE-only neighbour is listed", 0, roster.listed(MISHA))
        assertEquals("a second call changes nothing", false, roster.keepLinksOf(setOf(PeerLink.WIFI)))
    }

    /** A card the old node emitted just before it stopped must not bring the link back. */
    @Test
    fun a_card_over_a_transport_not_up_lists_nothing() {
        val roster = NearbyRoster()
        roster.keepLinksOf(setOf(PeerLink.WIFI))
        roster.hear(announce(MISHA, 0, BLE_2, PeerLink.BLE), T0)
        assertEquals("listed over BLE while BLE is off", 0, roster.listed(MISHA))
        // Control: once BLE is up, the same card lists him.
        roster.keepLinksOf(setOf(PeerLink.WIFI, PeerLink.BLE))
        roster.hear(announce(MISHA, 0, BLE_2, PeerLink.BLE), T0 + 1)
        assertEquals(1, roster.listed(MISHA))
    }

    @Test
    fun a_contact_heard_through_a_node_leaves_when_tcp_stops() {
        val roster = NearbyRoster()
        roster.hearContact(announce(MISHA, 2, NODE, PeerLink.TCP), T0)
        assertEquals("execution proof: online through the node", setOf(MISHA), roster.farKeys)
        roster.keepLinksOf(setOf(PeerLink.WIFI, PeerLink.BLE))
        assertTrue("far after TCP stopped", roster.farKeys.isEmpty())
    }

    @Test
    fun the_links_up_follow_the_transport_toggles() {
        assertEquals(
            setOf(PeerLink.WIFI),
            linksUp(NodeUiState(wifiOn = true, bleOn = false, nodeRunning = true)),
        )
        assertEquals(
            setOf(PeerLink.BLE, PeerLink.TCP),
            linksUp(NodeUiState(bleOn = true, tcpOn = true, activeNodes = listOf(NODE), nodeRunning = true)),
        )
        assertEquals(
            "nothing while the node is off",
            emptySet<PeerLink>(),
            linksUp(NodeUiState(wifiOn = true, bleOn = true, nodeRunning = false)),
        )
    }

    /** TASK-821 K4: the departure lines this roster writes, as [DiagTree] passes them on. */
    private fun departures(body: () -> Unit): List<String> {
        val self = Thread.currentThread()
        val lines = mutableListOf<String>()
        val tree = DiagTree { _, _, text -> if (Thread.currentThread() === self) lines += text }
        Timber.plant(tree)
        try {
            body()
        } finally {
            Timber.uproot(tree)
        }
        return lines
    }

    /**
     * TASK-821 K4: each link a listed neighbour loses is one line with its
     * cause and how long after the last card it went; `links=0` is the
     * neighbour leaving the list.
     */
    @Test
    fun a_neighbour_losing_its_links_writes_one_line_per_link_with_the_cause() {
        val roster = NearbyRoster()
        roster.hear(announce(ANYA, 0, WIFI, PeerLink.WIFI), T0)
        roster.hear(announce(ANYA, 0, BLE, PeerLink.BLE), T0 + 1_000)
        val lines = departures {
            roster.onDisconnected(WIFI_GONE, T0 + 23_000)
            roster.expire(T0 + 1_000 + NEARBY_LIFETIME_MS)
        }
        assertEquals(
            listOf(
                "nearby left $ANYA link=WIFI reason=DISCONNECT after_ms=23000 links=1",
                "nearby left $ANYA link=BLE reason=LIFETIME after_ms=$NEARBY_LIFETIME_MS links=0",
            ),
            lines,
        )
        assertEquals("the lines and the list agree", 0, roster.listed(ANYA))
    }

    @Test
    fun a_transport_switched_off_and_a_pair_withdrawn_name_their_cause() {
        val roster = NearbyRoster()
        roster.hear(announce(ANYA, 0, BLE, PeerLink.BLE), T0)
        roster.onContactNearby(MISHA, "Миша", BLE_2, PeerLink.BLE, T0)
        val lines = departures {
            roster.onContactNotNearby(MISHA, BLE_2, T0 + 5)
            roster.keepLinksOf(setOf(PeerLink.WIFI), T0 + 7)
        }
        assertEquals(
            listOf(
                "nearby left $MISHA link=BLE reason=UNPAIRED after_ms=5 links=0",
                "nearby left $ANYA link=BLE reason=TRANSPORT_OFF after_ms=7 links=0",
            ),
            lines,
        )
    }

    /** Neither a stranger nor a contact heard through a node is on Nearby: no line. */
    @Test
    fun a_peer_not_on_nearby_writes_no_departure() {
        val roster = NearbyRoster()
        roster.hearContact(announce(MISHA, 2, NODE, PeerLink.TCP), T0)
        roster.hearStranger(announce(ANYA, 0, BLE, PeerLink.BLE), T0)
        assertEquals("execution proof: Misha is online through the node", setOf(MISHA), roster.farKeys)
        val lines = departures {
            assertTrue("the node link going down changed the list", roster.onDisconnected(NODE, T0 + 1))
            roster.onDisconnected(BLE, T0 + 1)
        }
        assertEquals(emptyList<String>(), lines)
    }
}
