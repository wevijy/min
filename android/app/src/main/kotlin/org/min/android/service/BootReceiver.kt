// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import org.min.android.MinApp
import timber.log.Timber

/** Whether [action] brings the node up: "Stop" (TASK-428) holds until Min is opened. */
internal fun startsAfter(action: String?, canRunNode: Boolean, stoppedByUser: Boolean): Boolean =
    (action == Intent.ACTION_BOOT_COMPLETED || action == Intent.ACTION_MY_PACKAGE_REPLACED) &&
        canRunNode && !stoppedByUser

/**
 * TASK-895: a start of the node with no Min on screen; `false` when Android refuses it
 * (`ForegroundServiceStartNotAllowedException`, API 31+). A process woken by a broadcast is
 * refused until the broadcast reaches its receiver, so the start in `MinApp.onCreate` used
 * to crash it; the receiver then starts the node, or the next opening of Min does.
 */
internal fun startedUnlessRefused(start: () -> Unit): Boolean = try {
    start()
    true
} catch (e: IllegalStateException) {
    Timber.i("node start refused in the background: %s", e.javaClass.simpleName)
    false
}

/**
 * TASK-895: the node comes up after a reboot and after an update of Min; without
 * it no message arrives until Min is opened, and nothing says so. Both broadcasts
 * allow a foreground service started from the background; after a reboot Android 15
 * bars the type `dataSync`, and Min runs as `connectedDevice` ([foregroundTypeFor]).
 * `BOOT_COMPLETED` comes once the phone is unlocked, so the storage is open.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val app = MinApp.from(context)
        val starts = startsAfter(intent.action, app.canRunNode(), app.nodeStoppedByUser)
        Timber.i("woken by %s start=%b", intent.action?.substringAfterLast('.'), starts)
        if (!starts) return
        startedUnlessRefused(app::startNodeService)
    }
}
