// SPDX-License-Identifier: Apache-2.0
package org.min.android.node

/**
 * The single source of truth for connection status in the UI (ChatScreen sub-header and others).
 *
 * Previously `ChatScreen` showed a static "via Wi-Fi" regardless of the
 * real state — it conflicted with `NetworkBanner` ("Network
 * unavailable"). The source of truth = the number of connected peers plus the flag of the
 * running FFI node-loop (`NodeUiState.peers` / `nodeRunning`).
 */
enum class ConnStatus { OFFLINE, CONNECTING, CONNECTED }

/**
 * @param peers number of connected peers (`NodeUiState.peers.size`)
 * @param nodeRunning whether the FFI node-loop is running (`NodeUiState.nodeRunning`)
 */
fun connStatusOf(peers: Int, nodeRunning: Boolean): ConnStatus = when {
    peers > 0 -> ConnStatus.CONNECTED
    nodeRunning -> ConnStatus.CONNECTING
    else -> ConnStatus.OFFLINE
}
