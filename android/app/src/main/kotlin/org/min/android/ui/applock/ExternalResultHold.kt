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
 * that picker's, once. The relock is then deferred, not dropped
 * ([PICKER_RELOCK_GRACE_MS]): a person who leaves from the picker is locked
 * out all the same.
 */
class ExternalResultHold {
    @Volatile private var pending = false

    fun launched() {
        pending = true
    }

    fun returned() {
        pending = false
    }

    fun takeAtStop(): Boolean {
        val held = pending
        pending = false
        return held
    }

    companion object {
        /** How long a picker may stay open before the relock it deferred happens anyway. */
        const val PICKER_RELOCK_GRACE_MS = 5 * 60_000L
    }
}
