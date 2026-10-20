// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import uniffi.min_ffi.NodeEvent

/**
 * TASK-428: the transport links that are up now, owned by [MinService].
 *
 * The UI used to keep its own set, built from `PeerConnected` and
 * `PeerDisconnected` alone. A stopped node emits no disconnects (the
 * service stops reading events with it), so after "Stop" in the shade the
 * "Network" screen kept saying "Connected" over a closed socket — and a
 * fresh service after the app reopened inherited the dead set too. Only
 * the service sees the node stop, so it owns the set and clears it there;
 * the UI shows [flow].
 */
internal class LivePeers {
    private val links = MutableStateFlow<Set<String>>(emptySet())

    /** The links that are up, for the UI. */
    val flow: StateFlow<Set<String>> = links

    val size: Int get() = links.value.size

    /** Follow a node event; everything but a connect or a disconnect is ignored. */
    fun onEvent(event: NodeEvent) {
        when (event) {
            is NodeEvent.PeerConnected -> links.update { it + event.addr }
            is NodeEvent.PeerDisconnected -> links.update { it.withoutLink(event.addr) }
            else -> {}
        }
    }

    /** The node stopped or is switching: no link survives it. */
    fun clear() {
        links.value = emptySet()
    }
}
