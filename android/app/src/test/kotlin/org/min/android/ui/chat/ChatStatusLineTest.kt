// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.ui.nearby.Presence
import uniffi.min_ffi.PeerLink

/**
 * TASK-410: the chat header says where the peer is when it is heard — nearby
 * or on a live Link through the network. TASK-574: never how this phone is
 * connected. TASK-691: the line is always there, and an unreachable peer
 * reads "online N ago" from the time the peer itself was last heard.
 */
class ChatStatusLineTest {

    private val now = 1_790_685_240_000L

    @Test
    fun a_contact_on_a_live_link_reads_online() {
        assertEquals(PeerLine.Online, peerLine(Presence.Far, lastHeardMs = null, nowMs = now))
    }

    @Test
    fun a_direct_neighbour_reads_nearby_with_its_links_but_never_tcp() {
        assertEquals(
            PeerLine.Near(listOf(PeerLink.BLE)),
            peerLine(Presence.Near(listOf(PeerLink.BLE, PeerLink.TCP)), lastHeardMs = null, nowMs = now),
        )
    }

    @Test
    fun a_peer_not_heard_reads_seen_ago_from_the_last_signal() {
        assertEquals(
            PeerLine.Seen(Age(2, AgeUnit.HOUR)),
            peerLine(Presence.Away(0L), lastHeardMs = now - 2 * HOUR - 5 * MINUTE, nowMs = now),
        )
    }

    /**
     * TASK-574 named this test. Its line under the name was the green
     * "online"; a peer not heard must never get it, whatever this phone's own
     * links are. TASK-691 (decision 2026-12-12) put a quiet "not
     * online" where there was no line at all; it is neither green nor
     * reachable, so what TASK-574 pinned still holds.
     */
    @Test
    fun a_peer_not_heard_shows_no_line() {
        for (heard in listOf(null, now - MINUTE)) {
            val line = peerLine(Presence.Away(0L), lastHeardMs = heard, nowMs = now)
            assertTrue("a peer not heard reads as reachable: $line", line is PeerLine.Away || line is PeerLine.Seen)
        }
    }

    /**
     * The chat's last activity is `Away.lastMs`; it may be one's own message,
     * so it must not become "online N ago". Without a signal the line says
     * only "not online".
     */
    @Test
    fun the_last_message_time_never_reads_as_a_signal() {
        assertEquals(PeerLine.Away, peerLine(Presence.Away(now - MINUTE), lastHeardMs = null, nowMs = now))
        assertEquals(PeerLine.Away, peerLine(Presence.Away(now - MINUTE), lastHeardMs = 0L, nowMs = now))
    }

    @Test
    fun ages_round_down_to_the_largest_unit_and_never_read_zero() {
        assertEquals(Age(1, AgeUnit.MIN), ageOf(10_000L))
        assertEquals(Age(1, AgeUnit.MIN), ageOf(-5_000L))
        assertEquals(Age(59, AgeUnit.MIN), ageOf(HOUR - 1))
        assertEquals(Age(1, AgeUnit.HOUR), ageOf(HOUR))
        assertEquals(Age(23, AgeUnit.HOUR), ageOf(DAY - 1))
        assertEquals(Age(3, AgeUnit.DAY), ageOf(3 * DAY + 5 * HOUR))
    }

    private companion object {
        const val MINUTE = 60_000L
        const val HOUR = 60 * MINUTE
        const val DAY = 24 * HOUR
    }
}
