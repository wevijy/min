// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * CONN-STATUS-1: единый источник истины статуса связи для UI.
 * Чистая логика — plain JVM. Раньше ChatScreen показывал статичное
 * «via Wi-Fi» независимо от реального состояния (конфликт с NetworkBanner).
 */
class ConnStatusTest {

    @Test
    fun peer_connected_is_connected() {
        assertEquals(ConnStatus.CONNECTED, connStatusOf(peers = 1, nodeRunning = true))
        // Пир есть → CONNECTED, даже если флаг nodeRunning почему-то false.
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
