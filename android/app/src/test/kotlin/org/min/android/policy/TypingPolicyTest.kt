// SPDX-License-Identifier: Apache-2.0
package org.min.android.policy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Unit 14 measurement: three arms of one scene. The scene — a person types text,
 * five key presses over 12 seconds, with the same debounce (5 s) as in the app.
 * We count how many markers would go out and whether a foreign indicator is visible.
 */
class TypingPolicyTest {

    private val debounce = 5_000L

    /** Five presses at seconds 0, 1, 6, 7 and 12. */
    private val keystrokes = listOf(0L, 1_000L, 6_000L, 7_000L, 12_000L)

    private fun markersSent(enabled: Boolean): Int {
        var last = -debounce // "never sent"
        var sent = 0
        for (t in keystrokes) {
            if (typingMarkerLeaves(enabled, t, last, debounce)) {
                last = t
                sent++
            }
        }
        return sent
    }

    /** ARM "BEFORE": there is no toggle — the marker always goes out, limited only by debounce. */
    @Test
    fun arm_before_markers_leave_on_every_debounce_window() {
        assertEquals(3, markersSent(enabled = true))
        assertTrue(peerTypingVisible(enabled = true, peerIsTyping = true, peerBlocked = false))
    }

    /** ARM "AFTER": toggle off — the same scene, zero goes out. */
    @Test
    fun arm_after_switch_off_sends_nothing_and_shows_nothing() {
        assertEquals(0, markersSent(enabled = false))
        assertFalse(
            "a disabled toggle is mutual: we do not show their indicator either",
            peerTypingVisible(enabled = false, peerIsTyping = true, peerBlocked = false),
        )
    }

    /** CONTROL: the toggle on did not change the previous debounce behaviour. */
    @Test
    fun control_switch_on_keeps_the_old_debounce() {
        assertFalse("a second press within the same window does not send a marker",
            typingMarkerLeaves(enabled = true, nowMs = 1_000L, lastSentMs = 0L, debounceMs = debounce))
        assertTrue("a press outside the window — sends",
            typingMarkerLeaves(enabled = true, nowMs = 5_000L, lastSentMs = 0L, debounceMs = debounce))
        assertFalse("nobody is typing — nothing to show",
            peerTypingVisible(enabled = true, peerIsTyping = false, peerBlocked = false))
    }

    /**
     * TASK-213 (AUDIT-3): a marker from a blocked contact reached the chat header —
     * the UI drops its messages (MSGR-BLOCK), yet it showed "typing…".
     */
    @Test
    fun a_blocked_peer_is_never_shown_typing() {
        assertFalse(
            "a blocked peer is not 'typing': its traffic does not reach the UI",
            peerTypingVisible(enabled = true, peerIsTyping = true, peerBlocked = true),
        )
        // Control: the same marker from a non-blocked contact is visible.
        assertTrue(peerTypingVisible(enabled = true, peerIsTyping = true, peerBlocked = false))
    }
}
