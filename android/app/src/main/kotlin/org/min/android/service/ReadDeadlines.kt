// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * TASK-894: how long the central waits for the peer's Identity char, per address.
 *
 * A dial made just after Min restarted can land on the physical connection of the
 * process that is gone, and the read then gets no answer: Android gives it up after
 * its own 30 s (8 reads of 100 on a Pixel 6a, 2026-12-27; the other 92 ended within
 * 1.9 s, cache refresh included). Until then the address counts as being dialled.
 *
 * Thread-safe: GATT callbacks come on binder threads, the timer on a coroutine.
 */
internal class ReadDeadlines(private val scope: CoroutineScope, private val waitMs: Long) {
    private val waiting = ConcurrentHashMap<String, Job>()

    /** A read went out to [addr]; [late] runs once if nothing ends it in time. */
    fun asked(addr: String, late: () -> Unit) {
        val job = scope.launch {
            delay(waitMs)
            late()
        }
        waiting.put(addr, job)?.cancel()
    }

    /** The read ended, either way, or the link is gone. */
    fun ended(addr: String) {
        waiting.remove(addr)?.cancel()
    }

    fun clear() {
        waiting.keys.forEach(::ended)
    }
}
