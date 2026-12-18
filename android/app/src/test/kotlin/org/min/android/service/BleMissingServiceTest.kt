// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-832: a central whose discovery finds no Min service. The phone run of
 * 2026-12-18 (Pixel 6a ↔ OnePlus 15) cut the link 197 times in 26 minutes,
 * each verdict 2–29 ms after the MTU exchange — faster than the one ATT
 * round trip of that exchange (33 ms at least), so the table came from the
 * Android GATT cache, not from the peer. The cure asks the peer again
 * (refresh, discovery once more) on the same link; a peer still missing the
 * service is dialled again after a pause that grows, never cut off for good.
 */
class BleMissingServiceTest {

    private val addr = "AA:BB:CC:DD:EE:01"
    private val other = "AA:BB:CC:DD:EE:02"

    @Test
    fun a_link_missing_the_service_asks_the_peer_again_once() {
        assertEquals(
            "the first miss on a link may be the cache: refresh and discover again",
            MissingServiceStep.REFRESH_AND_REDISCOVER,
            missingServiceStep(refreshedOnThisLink = false, refreshTaken = true),
        )
        assertEquals(
            "a miss after the refresh is the peer's own table: give way",
            MissingServiceStep.DISCONNECT_AND_BACK_OFF,
            missingServiceStep(refreshedOnThisLink = true, refreshTaken = true),
        )
        assertEquals(
            "a stack that refuses the refresh leaves nothing to ask again",
            MissingServiceStep.DISCONNECT_AND_BACK_OFF,
            missingServiceStep(refreshedOnThisLink = false, refreshTaken = false),
        )
    }

    @Test
    fun a_peer_missing_the_service_is_dialled_again_after_a_growing_pause() {
        val base = 30_000L
        val cap = 600_000L
        val b = MissingServiceBackoff(baseMs = base, capMs = cap)
        assertTrue("an address never missed is dialled", b.mayDial(addr, 0))

        b.missed(addr, nowMs = 0)
        assertFalse("inside the first pause", b.mayDial(addr, base - 1))
        assertTrue("after the first pause: dialled again, not cut off", b.mayDial(addr, base))
        assertTrue("another peer is not held by this one's pause", b.mayDial(other, 1))

        // The pause doubles with each miss in a row, up to the cap.
        val pauses = (1..8).map { i ->
            val at = 1_000_000L * i
            b.missed(addr, nowMs = at)
            var p = 0L
            while (!b.mayDial(addr, at + p)) p += 1_000
            p
        }
        assertEquals(listOf(60_000L, 120_000L, 240_000L, 480_000L, cap, cap, cap, cap), pauses)

        b.found(addr)
        assertTrue("a peer whose service was found is dialled at once", b.mayDial(addr, 8_000_001))
        b.missed(addr, nowMs = 9_000_000)
        assertFalse("and its next miss starts from the first pause", b.mayDial(addr, 9_000_000 + base - 1))
        assertTrue(b.mayDial(addr, 9_000_000 + base))
    }
}
