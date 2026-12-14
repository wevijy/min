// SPDX-License-Identifier: Apache-2.0
package org.min.android.security

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import timber.log.Timber
import java.util.concurrent.atomic.AtomicBoolean

/**
 * TASK-420 (b): the one narrow exception to SEC-9's "lock the device DEK when
 * the process goes to the background". While a received APK is streamed into
 * a `PackageInstaller` session, the core reads the sealed file block by
 * block and needs the key; a Home press mid-write used to lock it and kill
 * the install (`DekLocked` after 14 of 100 MB, 2026-10-20).
 *
 * A [Lease] defers only that lock: [lockOrDefer] (the ON_STOP hook) records
 * the lock as owed, and the end of the last lease does it. A lease ends on
 * [Lease.release] (the writer's `finally`) or at its time limit, whichever
 * comes first, so the key never stays open past the limit even if the
 * writer hangs. A legitimate unlock ([onUnlocked]: the UI came back) clears
 * the owed lock, because locking then would break the foreground.
 *
 * TASK-443 takes the same lease while another app reads a sealed file
 * handed to it by "Open", plus a short one until it starts
 * ([org.min.android.service.SealedFileHandOut]), and for a sealed file's
 * copy into Downloads ([org.min.android.service.DownloadsSaver]).
 */
class DekHold(
    private val scope: CoroutineScope,
    private val lockNow: () -> Unit,
) {
    private val guard = Any()
    private var leases = 0
    private var owed = false

    /** ON_STOP: lock now, or once the last lease ends. */
    fun lockOrDefer() {
        synchronized(guard) {
            if (leases > 0) {
                owed = true
                Timber.i("DEK lock deferred: %d lease(s) held", leases)
                return
            }
        }
        lockNow()
    }

    /** The UI unlocked the key itself: a lock owed to the background is void. */
    fun onUnlocked() {
        synchronized(guard) { owed = false }
    }

    /** Hold the key open until [Lease.release] or [limitMillis], whichever is first. */
    fun acquire(limitMillis: Long): Lease {
        synchronized(guard) { leases++ }
        return Lease(limitMillis)
    }

    private fun end() {
        val lock = synchronized(guard) {
            leases--
            (leases == 0 && owed).also { if (it) owed = false }
        }
        if (lock) {
            Timber.i("deferred DEK lock done")
            lockNow()
        }
    }

    /** One writer's hold on the key. */
    inner class Lease internal constructor(limitMillis: Long) {
        private val ended = AtomicBoolean(false)
        private val expiry: Job = scope.launch {
            delay(limitMillis)
            Timber.w("DEK hold expired after %d ms", limitMillis)
            finish()
        }

        /** Idempotent; the writer calls it from `finally`. */
        fun release() {
            expiry.cancel()
            finish()
        }

        private fun finish() {
            if (ended.compareAndSet(false, true)) end()
        }
    }
}

/**
 * TASK-500: run [start], a node start, then lock the key if the process is in
 * the background ([foreground] `false`) — whether the start went through or
 * not. A process the system restarts in the background (`START_STICKY`, the NFC
 * card service) never reaches `ON_START`, so the `ON_STOP` lock never comes;
 * the start needs the key to unseal the identity, so it locks after, through
 * [hold] (a lease such as an install's still puts it off).
 */
internal suspend fun <T> lockedAfterBackgroundStart(
    foreground: () -> Boolean,
    hold: DekHold,
    start: suspend () -> T,
): T = try {
    start()
} finally {
    if (!foreground()) hold.lockOrDefer()
}
