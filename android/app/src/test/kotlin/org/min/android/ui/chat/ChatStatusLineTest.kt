// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.R
import org.min.android.ui.nearby.Presence
import uniffi.min_ffi.PeerLink

/**
 * TASK-410: the chat header says where the peer is when it is heard — nearby
 * or on a live Link through the network. TASK-574: otherwise it says
 * nothing; how this phone is connected is not the peer's status.
 */
class ChatStatusLineTest {

    @Test
    fun a_contact_on_a_live_link_reads_online() {
        assertEquals(R.string.chat_conn_online, chatStatusRes(Presence.Far))
    }

    @Test
    fun a_direct_neighbour_reads_nearby() {
        assertEquals(
            R.string.nearby_presence_near,
            chatStatusRes(Presence.Near(listOf(PeerLink.BLE))),
        )
    }

    @Test
    fun a_peer_not_heard_shows_no_line() {
        assertEquals(null, chatStatusRes(Presence.Away(0L)))
    }
}
