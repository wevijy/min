// SPDX-License-Identifier: Apache-2.0
package org.min.android.coroutine

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import timber.log.Timber

/**
 * REFACTOR-3: общий fire-and-forget шов для FFI-вызовов из VM/Service.
 *
 * Паттерн «launch(Dispatchers.IO) { runCatching { … }.onFailure { Timber.w(…) } }»
 * повторялся в [org.min.android.service.NodeViewModel] и
 * [org.min.android.service.MinService] ~20 раз. Здесь — единая точка:
 * IO-диспетчер + log-only error policy (best-effort UX-side effects;
 * для блоков с state-rollback / markFailed / on-success UI-update
 * вызов остаётся «жирным» launch — это не fire-and-forget).
 *
 * @param label короткое имя FFI-операции для лога (`"%s failed"`).
 * @param block приостанавливаемый блок с FFI-вызовом.
 */
internal fun CoroutineScope.launchFfi(label: String, block: suspend () -> Unit): Job =
    launch(Dispatchers.IO) {
        runCatching { block() }.onFailure { Timber.w(it, "%s failed", label) }
    }
