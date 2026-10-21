// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import org.min.android.security.DekHold
import timber.log.Timber

/**
 * TASK-447: "Save to Downloads" outlives the screen that asked for it. A big
 * video takes a while to copy, and the copy used to run in the chat's
 * `rememberCoroutineScope`: leaving the chat cancelled it
 * (`ForgottenCoroutineScopeException`, Redmi log 2026-10-21) and the
 * half-written copy was removed. The copy runs in [scope], which lives as
 * long as the process; [done] says how it ended, once.
 *
 * TASK-443: a sealed file is read through the core, and going to the
 * background locks the key mid-copy. Its copy holds the key ([hold]) until
 * it ends, or for [SealedFileHandOut.HOLD_MS] at most, as the APK install
 * does.
 */
class DownloadsSaver(
    private val scope: CoroutineScope,
    private val write: suspend (ExportItem) -> Unit,
    private val hold: DekHold? = null,
    private val done: (saved: Boolean) -> Unit,
) {
    /**
     * Look the item up and copy it; `null` from [item] is "not saved".
     * [sealed]: it is read from the store, so the key is held for the copy.
     */
    fun save(sealed: Boolean = false, item: suspend () -> ExportItem?): Job = scope.launch {
        val lease = if (sealed) hold?.acquire(SealedFileHandOut.HOLD_MS) else null
        val saved = try {
            runCatching { item()?.let { write(it) } != null }
                .onFailure { Timber.w(it, "save to downloads failed") }
                .getOrDefault(false)
        } finally {
            lease?.release()
        }
        done(saved)
    }
}
