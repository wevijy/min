// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.applock

/**
 * TASK-567: a system picker (files, photos, camera) is another app, so the
 * process goes to the background while it is open and the relock on that
 * backgrounding replaced the screen waiting for the result — the result was
 * lost, and a backup saved under the app lock came out 0 bytes in silence.
 *
 * [launched] when Min starts an activity for a result, [returned] when Min is
 * back on screen; [takeAtStop] tells the process backgrounding whether it is
 * that picker's, once, and only if it follows the launch within
 * [LAUNCH_TO_STOP_MAX_MS] (a launch that never left the screen holds nothing
 * later). Only the PIN screen is deferred, by at most
 * [PICKER_RELOCK_GRACE_MS]: the keys and the NFC card go at once.
 * Times are `SystemClock.elapsedRealtime()`.
 */
class ExternalResultHold {
    private var launchedAt = NONE

    @Synchronized
    fun launched(nowMs: Long) {
        launchedAt = nowMs
    }

    @Synchronized
    fun returned() {
        launchedAt = NONE
    }

    @Synchronized
    fun takeAtStop(nowMs: Long): Boolean {
        val at = launchedAt
        launchedAt = NONE
        return at != NONE && nowMs - at in 0..LAUNCH_TO_STOP_MAX_MS
    }

    companion object {
        private const val NONE = Long.MIN_VALUE

        /** The process goes to the background ~0.7 s after the picker covers Min. */
        const val LAUNCH_TO_STOP_MAX_MS = 10_000L

        /** How long a picker may stay open before the PIN screen it deferred shows anyway. */
        const val PICKER_RELOCK_GRACE_MS = 2 * 60_000L
    }
}
