// SPDX-License-Identifier: Apache-2.0
package org.min.android.node

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * CONN-STATUS-1: a single source of truth for the connection status in the UI.
 * Pure logic — plain JVM. Previously ChatScreen showed a static
 * "via Wi-Fi" regardless of the real state (conflict with NetworkBanner).
 */
class ConnStatusTest {

    @Test
    fun peer_connected_is_connected() {
        assertEquals(ConnStatus.CONNECTED, connStatusOf(peers = 1, nodeRunning = true))
        // A peer exists → CONNECTED, even if the nodeRunning flag is somehow false.
        assertEquals(ConnStatus.CONNECTED, connStatusOf(peers = 3, nodeRunning = false))
    }

    @Test
    fun node_running_without_peer_is_connecting() {
        assertEquals(ConnStatus.CONNECTING, connStatusOf(peers = 0, nodeRunning = true))
    }

    @Test
    fun nothing_running_is_offline() {
        assertEquals(ConnStatus.OFFLINE, connStatusOf(peers = 0, nodeRunning = false))
    }
}
