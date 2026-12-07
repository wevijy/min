// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-656: the threshold of swipe-to-reply, as the bubble sees a drag —
 * a run of deltas folded through [replyDrag], then [swipeReplies] on release.
 */
class SwipeToReplyTest {

    private val threshold = 64f
    private val max = 96f

    /** The bubble's offset after [deltas] (negative = toward the start edge). */
    private fun dragged(vararg deltas: Float) = deltas.fold(0f) { at, d -> replyDrag(at, d, max) }

    private fun replies(vararg deltas: Float) = swipeReplies(-dragged(*deltas), threshold)

    @Test
    fun a_swipe_past_the_threshold_replies() {
        assertTrue("70 px toward the start replies", replies(-20f, -20f, -30f))
        assertTrue("exactly the threshold replies", replies(-64f))
        // Live controls: the same drag cut short, or taken back, does not reply.
        assertFalse("40 px is short of the threshold", replies(-20f, -20f))
        assertFalse("past it and back below cancels", replies(-80f, 30f))
        // Toward the end the bubble does not move: that way is the system's back gesture.
        assertEquals(0f, dragged(50f, 80f), 0f)
        assertFalse("a drag toward the end never replies", replies(50f, 80f))
        // The bubble stops at the cap and still replies from there.
        assertEquals(-max, dragged(-200f), 0f)
        assertTrue("past the cap replies", replies(-200f))
    }
}
