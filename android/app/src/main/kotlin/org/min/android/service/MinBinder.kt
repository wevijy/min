// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.os.Binder
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import uniffi.min_ffi.NodeApi
import uniffi.min_ffi.NodeEvent

/**
 * IPC boundary Activity↔MinService. `nodeApi` — an app-scoped singleton (MinApp),
 * the Service does NOT own it (decision A). `events` — a single-consumer FFI
 * recvEvent fan-out into a SharedFlow (Phase 2 hardening contract).
 *
 * `transportError` — NET-RENDEZVOUS item 3: a fail-closed refusal of `start_combined`
 * (e.g. "node not confirmed") is caught BEFORE the node gets an event channel,
 * so `events`/`NodeEvent` does not carry this case — a separate stream of strings is
 * dedicated to synchronous errors of applying the transport
 * in [MinService].
 *
 * `peers` — TASK-428: the transport links up now, owned by the service
 * ([LivePeers]); the UI shows this set instead of keeping its own.
 * `nodeDowns` — TASK-473: [LivePeers.nodeDowns].
 * `contentLost` — TASK-536: [EventFanout.lost] of `events`.
 * `toldNow` — TASK-896: [LivePeers.told], for a screen that opens now.
 */
class MinBinder(
    val nodeApi: NodeApi,
    val events: SharedFlow<NodeEvent>,
    val transportError: SharedFlow<String>,
    val peers: StateFlow<Set<String>>,
    val nodeDowns: StateFlow<Long>,
    val contentLost: StateFlow<Int>,
    val toldNow: () -> List<NodeEvent>,
    private val service: MinService,
) : Binder() {
    fun service(): MinService = service

    /** `FFI-CALLS-SCATTERED-INTO-UI`: UI-side facade — see `MinApp.nodeRepository`. */
    val nodeRepository: NodeRepository
        get() = NodeRepository(nodeApi)
}
