// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.os.Binder
import kotlinx.coroutines.flow.SharedFlow
import uniffi.min_ffi.NodeApi
import uniffi.min_ffi.NodeEvent

/**
 * IPC-граница Activity↔MinService. `nodeApi` — app-scoped singleton (MinApp),
 * Service им НЕ владеет (decision A). `events` — fan-out single-consumer FFI
 * recvEvent в SharedFlow (Phase 2 hardening контракт).
 *
 * `transportError` — NET-RENDEZVOUS item 3: fail-closed отказ `start_combined`
 * (например "узел не подтверждён") ловится ДО того, как у узла появляется
 * событийный канал, поэтому `events`/`NodeEvent` этот случай не переносит —
 * отдельный поток строк специально под синхронные ошибки применения
 * транспорта в [MinService].
 */
class MinBinder(
    val nodeApi: NodeApi,
    val events: SharedFlow<NodeEvent>,
    val transportError: SharedFlow<String>,
    private val service: MinService,
) : Binder() {
    fun service(): MinService = service

    /** `FFI-CALLS-SCATTERED-INTO-UI`: UI-side facade — see `MinApp.nodeRepository`. */
    val nodeRepository: NodeRepository
        get() = NodeRepository(nodeApi)
}
