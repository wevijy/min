// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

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
import org.min.android.service.notice
import org.min.android.MinApp
import org.min.android.R
import org.min.android.diag.DiagJournal
import org.min.android.ui.components.GlassDiagnostics

/**
 * TASK-361: the code of a pair request (`min:diag_pair`), sent by the asker
 * or received from them, and the peer on the other end. TASK-497: only the
 * peer and the Links bound to it are named under the code.
 */
internal class PairCode(val code: ByteArray, val peerHashHex: String)

/** TASK-361: a bug report to show and send; [pair] is null for a plain one. */
internal class BugReportRequest(val pair: PairCode? = null)

/**
 * The report for [request], shown exactly as it will leave (TASK-213); on
 * Share it goes to the share sheet. [onDone] closes it.
 *
 * TASK-464, decision 2026-10-25: sharing never clears the journal; it
 * starts anew under a new secret only on the About screen's Clear button.
 * Until then two reports from one phone share their pseudonyms.
 */
@Composable
internal fun BugReportHost(request: BugReportRequest?, onDone: () -> Unit) {
    val ctx = LocalContext.current
    val resources = LocalResources.current
    // Remembered before the early return: the share outlives the dialog.
    val scope = rememberCoroutineScope()
    val report by produceState<Diagnostics?>(null, request) {
        value = request?.let { withContext(Dispatchers.IO) { load(MinApp.from(ctx), it.pair) } }
    }
    val shown = report ?: return
    if (request == null) return
    DiagnosticsPreviewDialog(
        report = shown,
        paired = request.pair != null,
        onShare = {
            onDone()
            scope.launch { share(MinApp.from(ctx), shown, resources.getString(R.string.about_log_chooser)) }
        },
        onDismiss = onDone,
    )
}

/** The report as it will leave; internal for the test that reads its header (TASK-644). */
internal fun load(app: MinApp, pair: PairCode?): Diagnostics {
    val metrics = runCatching { app.nodeRepository.metrics() }.getOrNull()
    val journal = runCatching { DiagJournal.journal(app, app.prefs, pair?.code, pair?.peerHashHex) }.getOrDefault("")
    val counters = metrics?.let { DiagJournal.metricsLine(it) + "\n" + DiagJournal.txCtxLine(it) }
    val uptimeMs = SystemClock.elapsedRealtime() - Process.getStartElapsedRealtime()
    val glass = runCatching { GlassDiagnostics.line(app) }.getOrNull()
    val header = DiagJournal.header(app.prefs, counters, pair != null, journal, uptimeMs, glass, app.sendReadReceipts)
    return Diagnostics(header = header, journal = journal)
}

private suspend fun share(app: MinApp, report: Diagnostics, chooserTitle: String) {
    // TASK-554: a report that could not be written or handed over is said, not dropped.
    val file = withContext(Dispatchers.IO) {
        runCatching { DiagJournal.reportFile(app, report.text) }.getOrNull()
    } ?: return app.notice(R.string.about_share_failed)
    runCatching {
        val uri = FileProvider.getUriForFile(app, "${app.packageName}.fileprovider", file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_STREAM, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        app.startActivity(Intent.createChooser(send, chooserTitle).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }.onFailure { app.notice(R.string.about_share_failed) }
}
