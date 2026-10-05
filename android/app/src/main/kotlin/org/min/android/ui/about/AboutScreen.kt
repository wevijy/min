// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import android.content.Intent
import androidx.compose.foundation.background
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.core.content.FileProvider
import java.io.File
import org.min.android.BuildConfig
import org.min.android.CrashLog
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.theme.minColors

/**
 * U6 FT-8: экран «О приложении». Показывает имя, версию билда
 * (`VERSION_NAME (VERSION_CODE)`) и короткий git-SHA сборки — чтобы
 * различать установленный билд (stale sideload неразличим по статичному
 * versionCode). `BuildConfig` импортируется явно (`org.min.android` — у
 * `:min-core` свой BuildConfig).
 */
@Composable
fun AboutScreen(onBack: () -> Unit, onOpenLicenses: () -> Unit) {
    val ctx = LocalContext.current
    val resources = LocalResources.current

    // PROD-OBS-CRASH Part 2: snapshot lifetime-счётчиков узла (rx/tx/dropped/
    // spooled) для on-device диагностики тихой потери (FT-net4-2/7). Чтение
    // дешёвое (атомики, без I/O) — снимок на момент открытия экрана.
    // TASK-213: but the first FFI touch can build the whole NodeApi, so the
    // snapshot is taken off the main thread.
    val metrics by produceState<uniffi.min_ffi.NodeMetrics?>(null) {
        value = withContext(Dispatchers.IO) {
            runCatching {
                (ctx.applicationContext as org.min.android.MinApp).nodeRepository.metrics()
            }.getOrNull()
        }
    }

    // PROD-OBS-CRASH: отдать crash-лог + metrics-снимок в системный chooser.
    // TASK-213: сначала предпросмотр ровно того, что уйдёт; пустой отчёт —
    // сообщение, а не молчаливый no-op.
    val scope = rememberCoroutineScope()
    var preview by remember { mutableStateOf<Diagnostics?>(null) }

    fun openPreview() {
        val summary = metrics?.let { m ->
            "min metrics — rx=${m.rxMessages} tx=${m.txMessages} " +
                "spooled=${m.spooledMessages} dropped=${m.droppedEvents}"
        }
        scope.launch {
            preview = withContext(Dispatchers.IO) {
                runCatching { readDiagnostics(CrashLog.logFile(ctx), summary) }
                    .getOrElse { Diagnostics(summary = summary, logText = null) }
            }
        }
    }

    fun shareDiagnostics(report: Diagnostics) {
        runCatching {
            val log = CrashLog.logFile(ctx)
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                if (report.summary != null) putExtra(Intent.EXTRA_TEXT, report.summary)
                if (report.logText != null) {
                    val uri = FileProvider.getUriForFile(
                        ctx,
                        "${ctx.packageName}.fileprovider",
                        File(log.parentFile, log.name),
                    )
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
            }
            ctx.startActivity(
                Intent.createChooser(send, resources.getString(R.string.about_log_chooser))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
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
                .padding(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Icon(
                MinIcons.Shield,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(56.dp),
            )
            Spacer(Modifier.height(12.dp))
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
            Spacer(Modifier.height(20.dp))

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surface)
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                InfoRow(
                    label = stringResource(R.string.about_version),
                    value = "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
                )
                InfoRow(
                    label = stringResource(R.string.about_build),
                    value = BuildConfig.GIT_SHA,
                )
                // PROD-OBS-CRASH Part 2: lifetime-счётчики (диагностика тихой
                // потери). `null` (NodeApi недоступен) ⇒ блок скрыт.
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
                }
            }

            Spacer(Modifier.height(16.dp))
            LicenceSection(onOpenLicenses)

            Spacer(Modifier.height(16.dp))
            OutlinedButton(
                onClick = ::openPreview,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.about_share_log))
            }
        }
    }

    preview?.let { report ->
        DiagnosticsPreviewDialog(
            report = report,
            onShare = {
                preview = null
                shareDiagnostics(report)
            },
            onDismiss = { preview = null },
        )
    }
}

/** Строка «метка — значение» (значение моноширинным для версии/SHA). */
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
