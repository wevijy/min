// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.atomic.AtomicLong

/**
 * TASK-641 14c, the service side: transport requests reach [MinService] in
 * the order they were sent (`onStartCommand` runs on the main thread), but
 * each is applied in a coroutine of its own on an IO thread, and two of
 * them can take the lock in the other order. Each request takes a ticket
 * as it arrives; under the lock, a request that is no longer the latest is
 * dropped. The later one carries the whole set (the screen sends the full
 * combination each time), so the last request sent wins.
 */
internal class TransportOrder {
    private val latest = AtomicLong()

    /** The ticket of a request just received; taken in the order requests arrive. */
    fun take(): Long = latest.incrementAndGet()

    /** [apply] under [lock], unless a request later than [ticket] came; then `null`. */
    suspend fun <T> applyLatest(lock: Mutex, ticket: Long, apply: suspend () -> T): T? =
        lock.withLock { if (ticket == latest.get()) apply() else null }
}
