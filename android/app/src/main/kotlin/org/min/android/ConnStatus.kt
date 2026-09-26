// SPDX-License-Identifier: Apache-2.0
package org.min.android

/**
 * Единый источник истины статуса связи для UI (ChatScreen sub-header и др.).
 *
 * Раньше `ChatScreen` показывал статичное «via Wi-Fi» независимо от
 * реального состояния — конфликтовало с `NetworkBanner` («Network
 * unavailable»). Источник правды = число подключённых пиров + флаг
 * запущенного FFI node-loop (`NodeUiState.peers` / `nodeRunning`).
 */
enum class ConnStatus { OFFLINE, CONNECTING, CONNECTED }

/**
 * @param peers число подключённых пиров (`NodeUiState.peers.size`)
 * @param nodeRunning запущен ли FFI node-loop (`NodeUiState.nodeRunning`)
 */
fun connStatusOf(peers: Int, nodeRunning: Boolean): ConnStatus = when {
    peers > 0 -> ConnStatus.CONNECTED
    nodeRunning -> ConnStatus.CONNECTING
    else -> ConnStatus.OFFLINE
}
