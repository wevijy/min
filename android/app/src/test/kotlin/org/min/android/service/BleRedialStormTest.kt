// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.min_ffi.BleEphemeralSignature

/**
 * TASK-867: a neighbour refused the handshake and was dialled again every ~0.25 s,
 * up to 240 times a minute (stand, 2026-12-23). A dial that ends short of a finished
 * handshake now pauses the next one, and an answer nobody asked for does not cut a
 * working link, which is how two of the storms began.
 */
class BleRedialStormTest {

    private val addr = "AA:BB:CC:DD:EE:01"

    private fun backoff() = MissingServiceBackoff(
        BleRadioManager.FAILED_HANDSHAKE_BASE_MS,
        BleRadioManager.FAILED_HANDSHAKE_CAP_MS,
    )

    /** Dials made in [forMs] when the scan offers the peer every 250 ms and each dial fails. */
    private fun dialsAgainstARefusingPeer(b: MissingServiceBackoff, fromMs: Long, forMs: Long): Int =
        (fromMs until fromMs + forMs step 250).count { now ->
            b.mayDial(addr, now).also { if (it) b.missed(addr, now) }
        }

    @Test
    fun a_refusing_peer_is_dialled_at_most_ten_times_in_any_minute() {
        val b = backoff()
        val perMinute = (0 until 10).map { dialsAgainstARefusingPeer(b, it * 60_000L, 60_000L) }
        assertTrue("dials per minute: $perMinute", perMinute.all { it in 1..10 })
    }

    @Test
    fun a_finished_handshake_frees_the_dials() {
        val b = backoff()
        dialsAgainstARefusingPeer(b, 0, 60_000L)
        assertFalse("control: paused", b.mayDial(addr, 60_000L))
        b.found(addr)
        assertTrue(b.mayDial(addr, 60_000L))
    }

    @Test
    fun a_second_answer_on_an_authenticated_link_is_not_a_reason_to_cut_it() {
        val sm = BleChallengeStateMachine(
            ephemeralSign = { BleEphemeralSignature(ByteArray(32), ByteArray(32), ByteArray(64)) },
            verifyCallback = { _, _, _, sig -> sig[0] == 1.toByte() },
        )
        val good = ByteArray(BleChallengeStateMachine.COMBINED_RESPONSE_LEN).also { it[0] = 1 }
        val forged = ByteArray(BleChallengeStateMachine.COMBINED_RESPONSE_LEN)

        sm.centralOnIdentityClaimed(addr, "ab")
        assertTrue(sm.centralOnResponse(addr, good) is BleChallengeStateMachine.AuthResult.Ok)
        val extra = sm.centralOnResponse(addr, forged) as BleChallengeStateMachine.AuthResult.Reject
        assertTrue("an answer nobody asked for: ignored", unaskedAnswer(extra))
        assertEquals("the link is still that peer's", "ab", sm.centralAuthedPeer(addr))

        sm.forgetCentral(addr)
        sm.centralOnIdentityClaimed(addr, "ab")
        val bad = sm.centralOnResponse(addr, forged) as BleChallengeStateMachine.AuthResult.Reject
        assertFalse("a forged answer to our challenge still cuts the link", unaskedAnswer(bad))
        val late = sm.centralOnResponse(addr, good) as BleChallengeStateMachine.AuthResult.Reject
        assertFalse("and nothing revives a failed handshake", unaskedAnswer(late))
    }

    /** TASK-887: a dial the radio failed is made again at once, a failed handshake still waits its 2 s. */
    @Test
    fun a_dial_that_never_connected_is_made_again_at_once() {
        val b = MissingServiceBackoff(BleRadioManager.UNREACHED_DIAL_BASE_MS, BleRadioManager.FAILED_HANDSHAKE_CAP_MS)
        b.missed("peer", 0)
        assertTrue(b.mayDial("peer", 250))
        repeat(20) { b.missed("peer", 0) }
        assertFalse("a row of them slows down", b.mayDial("peer", 59_999))

        val radio = java.io.File("src/main/kotlin/org/min/android/service/BleRadioManager.kt").readText()
        val gone = radio.substring(radio.indexOf("private fun centralGone("))
        val asked = gone.indexOf("val reached = centralConnects.isUp(")
        assertTrue("asked before it is forgotten", asked in 0 until gone.indexOf("centralConnects.gone("))
        assertTrue(gone.contains("if (reached) failedHandshakes else unreachedDials"))
    }
}
