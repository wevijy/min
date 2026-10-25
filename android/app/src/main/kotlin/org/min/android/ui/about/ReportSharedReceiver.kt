// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import kotlin.concurrent.thread
import org.min.android.MinApp
import org.min.android.diag.DiagJournal

/**
 * TASK-464 bug 1: the share sheet's answer that the user chose a target for
 * the bug report ([reportChooser]). Only then has the report left, and the
 * journal starts anew under a new secret; a cancelled sheet keeps it.
 *
 * Not exported: only Min's own PendingIntent reaches it. The chosen app is
 * not read: which app took the report is nobody's business.
 */
class ReportSharedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val app = MinApp.from(context)
        val pending = goAsync()
        // Keystore and file I/O: off the main thread.
        thread(name = "min-diag-rotate") {
            try {
                runCatching { DiagJournal.rotate(app, app.prefs) }
            } finally {
                pending.finish()
            }
        }
    }
}
