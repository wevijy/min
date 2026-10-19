// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.R
import org.min.android.node.ConnStatus
import org.min.android.ui.nearby.Presence
import uniffi.min_ffi.PeerLink

/**
 * TASK-410: the chat header says where the peer is when it is heard — nearby
 * or online through a node — and how this phone is connected otherwise.
 */
class ChatStatusLineTest {

    @Test
    fun a_contact_heard_through_a_node_reads_online_via_a_node() {
        assertEquals(R.string.nearby_presence_far, chatStatusRes(ConnStatus.CONNECTED, Presence.Far))
    }

    @Test
    fun a_direct_neighbour_reads_nearby() {
        assertEquals(
            R.string.nearby_presence_near,
            chatStatusRes(ConnStatus.CONNECTED, Presence.Near(listOf(PeerLink.BLE))),
        )
    }

    @Test
    fun a_peer_not_heard_reads_the_link_status_as_before() {
        assertEquals(
            listOf(R.string.chat_conn_online, R.string.chat_conn_connecting, R.string.chat_conn_offline),
            listOf(ConnStatus.CONNECTED, ConnStatus.CONNECTING, ConnStatus.OFFLINE)
                .map { chatStatusRes(it, Presence.Away(0L)) },
        )
    }
}
