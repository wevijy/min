// SPDX-License-Identifier: Apache-2.0
package org.min.android.policy

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-346: the stand's scene — the chat with B is open while B announces
 * three times, and C announces once in between. Counted: policy sends.
 */
class ScreenPolicyResendTest {

    private val announces = listOf("B", "C", "B", "B")

    /** Policy sends on [announces] with the chat of [open] open throughout. */
    private fun sends(open: String?): Int {
        var resent = false
        var sent = 0
        for (peer in announces) {
            if (screenPolicyResendDue(peer, open, resent)) {
                resent = true
                sent++
            }
        }
        return sent
    }

    /** One send after the chat opened, on the peer's first announce. */
    @Test
    fun the_open_chat_s_peer_gets_the_policy_again_once() {
        assertEquals(1, sends(open = "B"))
    }

    /** No chat open, or another chat open: the announce sends nothing. */
    @Test
    fun an_announce_of_another_peer_sends_nothing() {
        assertEquals(0, sends(open = null))
        assertEquals(1, sends(open = "C"))
    }

    /**
     * Counterfactual: without the memory of the resend (the rule before
     * TASK-346), the same scene sends on every announce of B.
     */
    @Test
    fun without_the_memory_every_announce_sends() {
        val sent = announces.count { screenPolicyResendDue(it, "B", resentSinceOpen = false) }
        assertEquals(3, sent)
    }
}
