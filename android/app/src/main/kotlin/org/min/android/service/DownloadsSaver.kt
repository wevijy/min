// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import timber.log.Timber

/** What leaves the chat: its name, type and size, and its bytes by range. */
class ExportItem(
    val name: String,
    val mime: String,
    val size: Long,
    val read: suspend (offset: Long, len: Int) -> ByteArray,
)

/**
 * TASK-447: "Save to Downloads" outlives the screen that asked for it. A big
 * video takes a while to copy, and the copy used to run in the chat's
 * `rememberCoroutineScope`: leaving the chat cancelled it
 * (`ForgottenCoroutineScopeException`, Redmi log 2026-10-21) and the
 * half-written copy was removed. The copy runs in [scope], which lives as
 * long as the process; [done] says how it ended, once.
 */
class DownloadsSaver(
    private val scope: CoroutineScope,
    private val write: suspend (ExportItem) -> Unit,
    private val done: (saved: Boolean) -> Unit,
) {
    /** Look the item up and copy it; `null` from [item] is "not saved". */
    fun save(item: suspend () -> ExportItem?): Job = scope.launch {
        val saved = runCatching { item()?.let { write(it) } != null }
            .onFailure { Timber.w(it, "save to downloads failed") }
            .getOrDefault(false)
        done(saved)
    }
}
