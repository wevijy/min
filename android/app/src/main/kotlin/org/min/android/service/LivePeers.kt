// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import uniffi.min_ffi.NodeEvent
import uniffi.min_ffi.NodeEventMore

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
            is NodeEvent.PeerDisconnected -> {
                links.update { it.withoutLink(event.addr) }
                val gone = peerLinkKey(event.addr)
                forget { it is NodeEvent.ContactNearby && peerLinkKey(it.addr) == gone }
            }
            is NodeEvent.ContactNearby -> keep(event)
            is NodeEvent.SecureSessionEstablished -> {
                forget { it.isSessionWith(event.destHex) }
                keep(event)
            }
            is NodeEvent.SecureSessionDetached -> forget { it.isSessionWith(event.destHex) }
            is NodeEvent.More -> (event.event as? NodeEventMore.ContactNotNearby)?.let { left ->
                forget {
                    it is NodeEvent.ContactNearby && it.peerHashHex == left.peerHashHex &&
                        peerLinkKey(it.addr) == peerLinkKey(left.addr)
                }
            }
            else -> {}
        }
    }

    private val standing = MutableStateFlow<List<NodeEvent>>(emptyList())

    /**
     * TASK-896: the contacts next to the phone and the sessions on a live
     * Link, as the core told of them. It tells once, and the screen that heard
     * may be closed while the links stay up; the next one starts from these.
     */
    fun told(): List<NodeEvent> = standing.value

    private fun keep(event: NodeEvent) = standing.update { if (event in it) it else it + event }

    private fun forget(ended: (NodeEvent) -> Boolean) = standing.update { it.filterNot(ended) }

    private fun NodeEvent.isSessionWith(peer: String) =
        this is NodeEvent.SecureSessionEstablished && destHex == peer

    /** The node stopped or is switching: no link survives it. */
    fun clear() {
        links.value = emptySet()
        standing.value = emptyList()
    }

    private val downs = MutableStateFlow(0L)

    /**
     * TASK-473: how many times the node went down without a switch ("Stop",
     * a lost node). Nearby drops every link when it changes; a switch only
     * [clear]s, and Nearby keeps the links of the transports still up.
     */
    val nodeDowns: StateFlow<Long> = downs

    /** The node stopped or was lost, and no switch brings it back. */
    fun nodeDown() {
        clear()
        downs.update { it + 1 }
    }
}
