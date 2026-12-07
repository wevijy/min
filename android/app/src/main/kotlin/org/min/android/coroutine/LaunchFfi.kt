// SPDX-License-Identifier: Apache-2.0
package org.min.android.coroutine

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import timber.log.Timber

/**
 * REFACTOR-3: a shared fire-and-forget seam for FFI calls from VM/Service.
 *
 * The pattern "launch(Dispatchers.IO) { runCatching { … }.onFailure { Timber.w(…) } }"
 * was repeated in [org.min.android.service.NodeViewModel] and
 * [org.min.android.service.MinService] about 20 times. Here is the single point:
 * the IO dispatcher + a log-only error policy (best-effort UX-side effects;
 * for blocks with state rollback / markFailed / an on-success UI update the
 * call stays a "fat" launch — that is not fire-and-forget).
 *
 * @param label short name of the FFI operation; TASK-464: it is the log
 *   line's tag, since a string argument reaches the journal as `<arg>`.
 * @param block suspendable block with the FFI call.
 */
internal fun CoroutineScope.launchFfi(label: String, block: suspend () -> Unit): Job =
    launch(Dispatchers.IO) {
        try {
            block()
        } catch (e: CancellationException) {
            // TASK-641 14e: cancellation is the scope going away, not a failure.
            throw e
        } catch (e: Throwable) {
            Timber.tag(label).w(e, "FFI call failed")
        }
    }
