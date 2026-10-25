// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Process
import android.os.SystemClock
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.diag.DiagJournal

/**
 * TASK-361: a bug report to show and send. [code] is null for a plain
 * report; a pair report carries the code of the request (`min:diag_pair`),
 * sent by the asker or received from them.
 */
internal class BugReportRequest(val code: ByteArray? = null)

/**
 * The report for [request], shown exactly as it will leave (TASK-213); on
 * Share it goes to the share sheet, and once a target is chosen the journal
 * starts anew under a new secret ([ReportSharedReceiver]), so the next
 * report does not link to this one. [onDone] closes it.
 */
@Composable
internal fun BugReportHost(request: BugReportRequest?, onDone: () -> Unit) {
    val ctx = LocalContext.current
    val resources = LocalResources.current
    // Remembered before the early return: the share outlives the dialog.
    val scope = rememberCoroutineScope()
    val report by produceState<Diagnostics?>(null, request) {
        value = request?.let { withContext(Dispatchers.IO) { load(MinApp.from(ctx), it.code) } }
    }
    val shown = report ?: return
    if (request == null) return
    DiagnosticsPreviewDialog(
        report = shown,
        paired = request.code != null,
        onShare = {
            onDone()
            scope.launch { share(MinApp.from(ctx), shown, resources.getString(R.string.about_log_chooser)) }
        },
        onDismiss = onDone,
    )
}

private fun load(app: MinApp, code: ByteArray?): Diagnostics {
    // TASK-464: a report handed out without the sheet's answer rotates now;
    // if that fails, the old journal stays out of this one (fail closed).
    val fresh = runCatching { ReportRotation.of(app).beforeBuild() }.isSuccess
    val metrics = runCatching { app.nodeRepository.metrics() }.getOrNull()
    val journal = if (fresh) runCatching { DiagJournal.journal(app, app.prefs, code) }.getOrDefault("") else ""
    val counters = metrics?.let { DiagJournal.metricsLine(it) + "\n" + DiagJournal.txCtxLine(it) }
    val uptimeMs = SystemClock.elapsedRealtime() - Process.getStartElapsedRealtime()
    val header = DiagJournal.header(app.prefs, counters, code != null, journal, uptimeMs)
    return Diagnostics(header = header, journal = journal)
}

private suspend fun share(app: MinApp, report: Diagnostics, chooserTitle: String) {
    val file = withContext(Dispatchers.IO) {
        runCatching {
            DiagJournal.reportFile(app, report.text).also { ReportRotation.of(app).handedOut() }
        }.getOrNull()
    } ?: return
    runCatching {
        val uri = FileProvider.getUriForFile(app, "${app.packageName}.fileprovider", file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        app.startActivity(reportChooser(app, send, chooserTitle).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}

/**
 * The share sheet for the report [send]. TASK-464: it tells
 * [ReportSharedReceiver] when a target is chosen, and the journal rotates
 * then; a cancelled sheet keeps it until the next report ([ReportRotation]).
 */
internal fun reportChooser(context: Context, send: Intent, title: String): Intent {
    val chosen = PendingIntent.getBroadcast(
        context,
        0,
        Intent(context, ReportSharedReceiver::class.java),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )
    return Intent.createChooser(send, title, chosen.intentSender)
}
