package org.min.android.service

import android.os.Binder
import kotlinx.coroutines.flow.SharedFlow
import uniffi.min_ffi.NodeApi
import uniffi.min_ffi.NodeEvent

/**
 * IPC-граница Activity↔MinService. `nodeApi` — app-scoped singleton (MinApp),
 * Service им НЕ владеет (decision A). `events` — fan-out single-consumer FFI
 * recvEvent в SharedFlow (Phase 2 hardening контракт).
 */
class MinBinder(
    val nodeApi: NodeApi,
    val events: SharedFlow<NodeEvent>,
    private val service: MinService,
) : Binder() {
    fun service(): MinService = service

    /** `FFI-CALLS-SCATTERED-INTO-UI`: UI-side facade — see `MinApp.nodeRepository`. */
    val nodeRepository: NodeRepository
        get() = NodeRepository(nodeApi)
}
