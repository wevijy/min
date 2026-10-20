// SPDX-License-Identifier: Apache-2.0
package org.min.android.policy

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The measurement of unit 15: the same message in the same chat, only
 * the counterpart's policy changes. The quantity is discrete (the menu item is present or absent).
 */
class ForwardPolicyTest {

    /** ARM "BEFORE": there was no policy — a foreign message was taken out. */
    @Test
    fun arm_before_peer_message_could_be_taken_out() {
        assertTrue(saveOutOfChatAllowed(mine = false, peerAskedNoForward = false))
    }

    /** ARM "AFTER": the counterpart asked — the action is unavailable. */
    @Test
    fun arm_after_peer_asked_and_the_action_is_gone() {
        assertFalse(saveOutOfChatAllowed(mine = false, peerAskedNoForward = true))
    }

    /** CONTROL: the counterpart's request is not about MY messages. */
    @Test
    fun control_my_own_message_is_always_mine_to_keep() {
        assertTrue(saveOutOfChatAllowed(mine = true, peerAskedNoForward = true))
        assertTrue(saveOutOfChatAllowed(mine = true, peerAskedNoForward = false))
    }

    /**
     * TASK-429: "Share" and "Save to Downloads" of a file ask the same rule,
     * of the message that carries the file. ARM "AFTER": the peer asked.
     */
    @Test
    fun peer_file_stays_in_the_chat_when_the_peer_asked() {
        assertFalse(fileLeavesChatAllowed(mine = false, peerAskedNoForward = true))
    }

    /** CONTROL: without the request the peer's file leaves as before. */
    @Test
    fun control_peer_file_leaves_without_the_request() {
        assertTrue(fileLeavesChatAllowed(mine = false, peerAskedNoForward = false))
    }

    /** CONTROL: the user's own file always leaves. */
    @Test
    fun control_my_own_file_always_leaves() {
        assertTrue(fileLeavesChatAllowed(mine = true, peerAskedNoForward = true))
        assertTrue(fileLeavesChatAllowed(mine = true, peerAskedNoForward = false))
    }

    /** A file whose message this chat does not know (another chat's video) stays. */
    @Test
    fun file_of_an_unknown_message_stays() {
        assertFalse(fileLeavesChatAllowed(mine = null, peerAskedNoForward = false))
        assertFalse(fileLeavesChatAllowed(mine = null, peerAskedNoForward = true))
    }
}
