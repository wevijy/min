// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.uri.endpointHostPort
import org.min.android.uri.nodeEndpointOf

/** TASK-878: what a saved node's address answered. */
sealed interface NodePing {
    /** It answered in [ms]. */
    data class Answered(val ms: Int) : NodePing

    /** Nothing answered there. */
    data object Silent : NodePing
}

/** How long an address may keep silent. */
private const val PING_TIMEOUT_MS = 3_000

/**
 * TASK-878: the time to open a TCP connection to the saved node [entry] — one
 * trip there and back, the name lookup not counted. It says that something
 * listens at the address, not that it is the node: that is checked by the node
 * key when Min connects.
 */
suspend fun pingNode(entry: String, timeoutMs: Int = PING_TIMEOUT_MS): NodePing = withContext(Dispatchers.IO) {
    runCatching {
        val (host, port) = requireNotNull(nodeEndpointOf(entry)?.let(::endpointHostPort))
        val address = InetSocketAddress(InetAddress.getByName(host), port)
        Socket().use { socket ->
            val began = System.nanoTime()
            socket.connect(address, timeoutMs)
            NodePing.Answered(((System.nanoTime() - began) / 1_000_000).toInt().coerceAtLeast(1))
        }
    }.getOrDefault(NodePing.Silent)
}
