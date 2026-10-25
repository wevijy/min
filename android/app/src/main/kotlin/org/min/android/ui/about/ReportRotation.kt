// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import android.content.SharedPreferences
import org.min.android.MinApp
import org.min.android.diag.DiagJournal

/**
 * TASK-464: when the journal starts anew after a bug report.
 *
 * A report handed to the share sheet leaves a durable mark. The sheet's
 * answer that a target was chosen ([ReportSharedReceiver]) rotates at once;
 * a cancelled sheet keeps the journal. Without an answer — a vendor sheet
 * that never sends it, the process killed — the mark stays, and the next
 * report rotates before it is built: two reports never share a journal or
 * its pseudonym secret (fail closed), at the price of the journal of a
 * cancelled share. A failed rotation keeps the mark.
 *
 * Every call does Keystore or file I/O: call it off the main thread.
 */
internal class ReportRotation(
    private val prefs: SharedPreferences,
    private val rotate: () -> Unit,
) {
    /** The report file went to the share sheet. */
    fun handedOut() {
        prefs.edit().putBoolean(KEY_HANDED_OUT, true).commit()
    }

    /** The share sheet says a target was chosen. */
    fun chosen() = rotateNow()

    /** A report is about to be built: rotate first if one left unconfirmed. */
    fun beforeBuild() {
        if (prefs.getBoolean(KEY_HANDED_OUT, false)) rotateNow()
    }

    private fun rotateNow() {
        rotate()
        prefs.edit().remove(KEY_HANDED_OUT).commit()
    }

    companion object {
        /** Plain pref: a report was handed out and the journal not yet rotated. */
        const val KEY_HANDED_OUT = "diag_report_handed_out"

        fun of(app: MinApp): ReportRotation =
            ReportRotation(app.prefs) { DiagJournal.rotate(app, app.prefs) }
    }
}
