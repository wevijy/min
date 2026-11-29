// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.produceState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.service.toast
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import org.min.android.BuildConfig
import org.min.android.diag.DiagJournal
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.settings.ToggleRow
import org.min.android.ui.theme.minColors

/**
 * U6 FT-8: the "About the app" screen. It shows the name, the build version
 * (`VERSION_NAME (VERSION_CODE)`) and the short git SHA of the build — so as to
 * tell an installed build apart (a stale sideload is indistinguishable by a static
 * versionCode). `BuildConfig` is imported explicitly (`org.min.android` — `:min-core` has its own
 * BuildConfig).
 */
@Composable
fun AboutScreen(onBack: () -> Unit, onOpenLicenses: () -> Unit) {
    val ctx = LocalContext.current

    // PROD-OBS-CRASH Part 2: a snapshot of the node's lifetime counters (rx/tx/dropped/
    // spooled) for on-device diagnosis of silent loss (FT-net4-2/7). The read is
    // cheap (atomics, no I/O) — a snapshot at the moment the screen opens.
    // TASK-213: but the first FFI touch can build the whole NodeApi, so the
    // snapshot is taken off the main thread.
    val metrics by produceState<uniffi.min_ffi.NodeMetrics?>(null) {
        value = withContext(Dispatchers.IO) {
            runCatching {
                (ctx.applicationContext as org.min.android.MinApp).nodeRepository.metrics()
            }.getOrNull()
        }
    }

    // TASK-361: the bug-report journal with a header, shown first exactly as
    // it will leave (TASK-213); see [BugReportHost].
    val app = ctx.applicationContext as org.min.android.MinApp
    val scope = rememberCoroutineScope()
    var report by remember { mutableStateOf<BugReportRequest?>(null) }
    var journalOn by remember { mutableStateOf(DiagJournal.isEnabled(app.prefs)) }

    // TASK-464, decision 2026-10-25: the only way the journal starts
    // anew (new journal, secret and start time) while it stays on.
    // TASK-554: clearing erases what the journal holds, so it asks first and
    // says how it went; a switch the store refused goes back and says so.
    var confirmClear by remember { mutableStateOf(false) }

    fun clearJournal() {
        scope.launch {
            val ok = withContext(Dispatchers.IO) { runCatching { DiagJournal.rotate(app, app.prefs) }.isSuccess }
            app.toast(if (ok) R.string.about_log_cleared else R.string.about_log_clear_failed)
        }
    }

    fun switchJournal(on: Boolean) {
        journalOn = on
        scope.launch {
            val ok = withContext(Dispatchers.IO) { runCatching { DiagJournal.setEnabled(app, app.prefs, on) }.isSuccess }
            if (!ok) {
                journalOn = !on
                app.toast(R.string.about_log_switch_failed)
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        org.min.android.ui.components.ScreenHeader(
            title = stringResource(R.string.about_title),
            onBack = onBack,
        )
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .padding(MinSpacing.s16),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Icon(
                MinIcons.Shield,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(56.dp),
            )
            Spacer(Modifier.height(MinSpacing.s12))
            Text(
                stringResource(R.string.app_name),
                color = MaterialTheme.colorScheme.onBackground,
                style = MaterialTheme.typography.headlineSmall,
            )
            Text(
                stringResource(R.string.about_tagline),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
            )
            Spacer(Modifier.height(MinSpacing.s20))

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surface)
                    .padding(MinSpacing.s16),
                verticalArrangement = Arrangement.spacedBy(MinSpacing.s12),
            ) {
                InfoRow(
                    label = stringResource(R.string.about_version),
                    value = "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
                )
                InfoRow(
                    label = stringResource(R.string.about_build),
                    value = BuildConfig.GIT_SHA,
                )
                // PROD-OBS-CRASH Part 2: lifetime counters (diagnosis of silent
                // loss). `null` (NodeApi unavailable) ⇒ the block is hidden.
                metrics?.let { m ->
                    InfoRow(
                        label = stringResource(R.string.about_metric_rx),
                        value = m.rxMessages.toString(),
                    )
                    InfoRow(
                        label = stringResource(R.string.about_metric_tx),
                        value = m.txMessages.toString(),
                    )
                    InfoRow(
                        label = stringResource(R.string.about_metric_spooled),
                        value = m.spooledMessages.toString(),
                    )
                    InfoRow(
                        label = stringResource(R.string.about_metric_dropped),
                        value = m.droppedEvents.toString(),
                    )
                    InfoRow(
                        label = stringResource(R.string.about_metric_ble_dropped),
                        value = m.bleChunksDropped.toString(),
                    )
                }
            }

            Spacer(Modifier.height(MinSpacing.s16))
            LicenceSection(onOpenLicenses)

            Spacer(Modifier.height(MinSpacing.s16))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                ToggleRow(
                    title = stringResource(R.string.about_journal_title),
                    subtitle = stringResource(R.string.about_journal_sub),
                    on = journalOn,
                    onChange = ::switchJournal,
                )
            }

            Spacer(Modifier.height(MinSpacing.s16))
            OutlinedButton(
                onClick = { report = BugReportRequest() },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.about_share_log))
            }
            Spacer(Modifier.height(MinSpacing.s8))
            OutlinedButton(
                onClick = { confirmClear = true },
                enabled = journalOn,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.about_clear_log))
            }
        }
    }

    BugReportHost(report, onDone = { report = null })
    if (confirmClear) {
        org.min.android.ui.components.MinDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text(stringResource(R.string.about_clear_log_title)) },
            text = { Text(stringResource(R.string.about_clear_log_body)) },
            confirmButton = {
                org.min.android.ui.components.DialogPrimaryButton(stop = true, onClick = {
                    confirmClear = false
                    clearJournal()
                }) { Text(stringResource(R.string.about_clear_log_confirm)) }
            },
            dismissButton = {
                org.min.android.ui.components.DialogGhostButton(onClick = { confirmClear = false }) {
                    Text(stringResource(android.R.string.cancel))
                }
            },
        )
    }
}

/** A "label — value" row (the value monospaced for the version/SHA). */
@Composable
private fun InfoRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            label,
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
        )
        Text(
            value,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyMedium,
            fontFamily = FontFamily.Monospace,
        )
    }
}

/**
 * Licences: the way into the full list of bundled components with their
 * texts ([org.min.android.ui.licenses.LicensesScreen]).
 * BSD-3-Clause and Apache-2.0 §4 want the notices inside the distribution, and
 * what we distribute is the APK, so the texts ship as an asset.
 */
@Composable
private fun LicenceSection(onOpenLicenses: () -> Unit) {
    MinRow(
        title = stringResource(R.string.about_license_title),
        subtitle = stringResource(R.string.about_license_sub),
        onClick = onOpenLicenses,
        modifier = Modifier.background(MaterialTheme.colorScheme.surface),
        right = { Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3) },
    )
}
