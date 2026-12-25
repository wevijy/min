// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.about

import org.min.android.ui.theme.TabularFigures
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.BuildConfig
import org.min.android.R
import org.min.android.diag.Counters
import org.min.android.diag.DiagJournal
import org.min.android.service.notice
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.GlassProbe
import org.min.android.ui.components.InfoCard
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinLogo
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.SecretCopyButton
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.TonalButton
import org.min.android.ui.components.Trailing
import org.min.android.ui.settings.Setting
import org.min.android.ui.settings.settingTag
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import org.min.android.ui.verify.addressLines

/**
 * U6 FT-8, TASK-674 (7.1): "About". The name, a plain tagline, the build
 * version (`VERSION_NAME (VERSION_CODE)`) and the short git SHA of the build
 * — to tell an installed build apart (a stale sideload is indistinguishable
 * by a static versionCode) — the node's counters (decision 8: they stay),
 * the licences, and the bug-report journal, where "Share" leads and "Clear"
 * is quiet. `BuildConfig` is `org.min.android`'s (`:min-core` has its own).
 */
@Composable
fun AboutScreen(onBack: () -> Unit, onOpenLicenses: () -> Unit) {
    val ctx = LocalContext.current

    // PROD-OBS-CRASH Part 2: the node's lifetime counters (rx/tx/dropped/
    // spooled) for on-device diagnosis of silent loss (FT-net4-2/7).
    // TASK-875: totals across restarts, re-read while the screen is in view.
    // TASK-213: the first FFI touch can build the whole NodeApi, so the
    // read is off the main thread.
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val counters by produceState<Counters?>(null, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                withContext(Dispatchers.IO) {
                    runCatching {
                        val app = ctx.applicationContext as org.min.android.MinApp
                        app.counterTotals.take(Counters.of(app.nodeRepository.metrics()))
                    }.getOrNull()
                }?.let { value = it }
                delay(COUNTERS_REFRESH_MS)
            }
        }
    }

    // TASK-809: the permanent address, read off the main thread like the
    // counters; `null` (no account, NodeApi unavailable) hides its group.
    val address by produceState<String?>(null) {
        value = withContext(Dispatchers.IO) {
            runCatching {
                val app = ctx.applicationContext as org.min.android.MinApp
                app.activeIdentity?.let { app.nodeRepository.identityLoad(it).destinationHashHex }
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
            app.notice(if (ok) R.string.about_log_cleared else R.string.about_log_clear_failed)
        }
    }

    fun switchJournal(on: Boolean) {
        journalOn = on
        scope.launch {
            val ok = withContext(Dispatchers.IO) { runCatching { DiagJournal.setEnabled(app, app.prefs, on) }.isSuccess }
            if (!ok) {
                journalOn = !on
                app.notice(R.string.about_log_switch_failed)
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.about_title), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            AboutHeader()
            SettingsGroup(modifier = Modifier.settingTag(Setting.VERSION), dividerInset = MinSpacing.s16) {
                InfoRow(stringResource(R.string.about_version), "${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})", mono = true)
                InfoRow(stringResource(R.string.about_build), BuildConfig.GIT_SHA, mono = true)
            }
            // PROD-OBS-CRASH Part 2: lifetime counters (diagnosis of silent
            // loss). `null` (NodeApi unavailable) ⇒ the block is hidden.
            counters?.let { m ->
                SettingsGroup(
                    modifier = Modifier.settingTag(Setting.COUNTERS),
                    label = stringResource(R.string.about_counters),
                    footer = stringResource(R.string.about_counters_note),
                    dividerInset = MinSpacing.s16,
                ) {
                    InfoRow(stringResource(R.string.about_metric_rx), m.rx.toString())
                    InfoRow(stringResource(R.string.about_metric_tx), m.tx.toString())
                    InfoRow(stringResource(R.string.about_metric_spooled), m.spooled.toString())
                    InfoRow(stringResource(R.string.about_metric_dropped), m.dropped.toString())
                    InfoRow(stringResource(R.string.about_metric_ble_dropped), m.bleDropped.toString())
                }
            }
            // Licences: the way into the full list of bundled components with their
            // texts. BSD-3-Clause and Apache-2.0 §4 want the notices inside the
            // distribution, and what we distribute is the APK, so the texts ship as an asset.
            SettingsGroup {
                SettingsRow(
                    title = stringResource(R.string.about_license_title),
                    modifier = Modifier.settingTag(Setting.LICENSES),
                    subtitle = stringResource(R.string.about_license_sub),
                    icon = MinIcons.Book,
                    trailing = Trailing.Chevron,
                    onClick = onOpenLicenses,
                )
            }
            SettingsGroup(label = stringResource(R.string.about_report_label)) {
                SettingsRow(
                    title = stringResource(R.string.about_journal_title),
                    modifier = Modifier.settingTag(Setting.JOURNAL),
                    subtitle = stringResource(R.string.about_journal_sub),
                    icon = MinIcons.Notebook,
                    trailing = Trailing.Switch(journalOn),
                    info = InfoCard(MinIcons.Notebook, R.string.about_journal_title, listOf(R.string.about_journal_info)),
                    onToggle = ::switchJournal,
                )
                Column(
                    modifier = Modifier.fillMaxWidth().padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s12, bottom = MinSpacing.s4),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    // TASK-719 (design audit №20): while the journal is read the
                    // button says so and takes no second tap.
                    TonalButton(
                        stringResource(if (report != null) R.string.about_share_log_busy else R.string.about_share_log),
                        onClick = { report = BugReportRequest() },
                        enabled = report == null,
                        wide = true,
                        icon = MinIcons.Share,
                        modifier = Modifier.settingTag(Setting.SHARE_DIAGNOSTICS),
                    )
                    // TASK-674 (7.1): clearing is the quiet one — a text button under "Share".
                    TextButton(
                        onClick = { confirmClear = true },
                        enabled = journalOn,
                        modifier = Modifier.settingTag(Setting.CLEAR_JOURNAL),
                    ) {
                        Text(
                            stringResource(R.string.about_clear_log),
                            color = if (journalOn) MaterialTheme.minColors.text2 else MaterialTheme.minColors.text3,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
            }
            // TASK-644: debug builds only — tells "the shaders break the glass on this GPU" from "no blur".
            if (BuildConfig.DEBUG) GlassProbeGroup()
            address?.let { PermanentAddressGroup(it) }
            Spacer(Modifier.height(MinSpacing.s24))
        }
    }

    BugReportHost(report, onDone = { report = null })
    if (confirmClear) {
        MinDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text(stringResource(R.string.about_clear_log_title)) },
            text = { Text(stringResource(R.string.about_clear_log_body)) },
            confirmButton = {
                DialogPrimaryButton(stop = true, onClick = {
                    confirmClear = false
                    clearJournal()
                }) { Text(stringResource(R.string.about_clear_log_confirm)) }
            },
            dismissButton = {
                DialogGhostButton(onClick = { confirmClear = false }) {
                    Text(stringResource(R.string.cancel))
                }
            },
        )
    }
}

/**
 * TASK-809 (decided 2026-12-16): the permanent address of this account, kept
 * only for troubleshooting. Hidden until asked for, the warning in view
 * before the reveal; the copy is marked sensitive and leaves the clipboard
 * like the recovery phrase does.
 */
@Composable
private fun PermanentAddressGroup(hex: String) {
    // Not saveable: a recreated screen hides the address again.
    var shown by remember { mutableStateOf(false) }
    SettingsGroup(
        modifier = Modifier.settingTag(Setting.OWN_ID),
        label = stringResource(R.string.about_address_label),
        footer = stringResource(R.string.about_address_warning),
    ) {
        if (!shown) {
            SettingsRow(
                title = stringResource(R.string.about_address_show),
                icon = MinIcons.Eye,
                onClick = { shown = true },
            )
        } else {
            Column(modifier = Modifier.fillMaxWidth().padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s12)) {
                Text(
                    addressLines(hex),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = TabularFigures),
                )
                Row {
                    SecretCopyButton(hex)
                    TextButton(onClick = { shown = false }) {
                        Text(stringResource(R.string.about_address_hide), color = MaterialTheme.minColors.text2)
                    }
                }
            }
        }
    }
}

/**
 * TASK-644, debug builds only: the glass of the bars without the lens and the
 * highlight (the two runtime shaders), blur and tint kept. Off by default and
 * kept across restarts; a release build neither shows nor reads it.
 */
@Composable
private fun GlassProbeGroup() {
    val app = LocalContext.current.applicationContext as org.min.android.MinApp
    val on = GlassProbe.isOn(app.prefs)
    SettingsGroup {
        SettingsRow(
            title = stringResource(R.string.about_glass_probe),
            subtitle = stringResource(R.string.about_glass_probe_sub),
            icon = MinIcons.Palette,
            trailing = Trailing.Switch(on),
            onToggle = { GlassProbe.set(app.prefs, it) },
        )
    }
}

/** The app's mark (not the shield: that one is Privacy's), its name and what it is, in plain words. */
@Composable
private fun AboutHeader() {
    Column(
        modifier = Modifier.fillMaxWidth().padding(top = MinSpacing.s8, bottom = MinSpacing.s4),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier.size(LogoTile).clip(MinShapes.qrCard).background(MaterialTheme.colorScheme.surface),
            contentAlignment = Alignment.Center,
        ) { MinLogo(size = LogoMark) }
        Text(
            stringResource(R.string.app_name),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
            modifier = Modifier.padding(top = MinSpacing.s12),
        )
        Text(
            stringResource(R.string.about_tagline),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            // Two lines at a large text size.
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = MinSpacing.s2, start = MinSpacing.s16, end = MinSpacing.s16),
        )
    }
}

/** How often the counters are read again while "About" is open: seldom, to spare the battery. */
private const val COUNTERS_REFRESH_MS = 10_000L

private val LogoTile = 68.dp
private val LogoMark = 52.dp

/** A "label — value" row; [mono] for the version and the SHA, digits in a table otherwise. */
@Composable
private fun InfoRow(label: String, value: String, mono: Boolean = false) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, color = MaterialTheme.minColors.text2, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
        Text(
            value,
            color = MaterialTheme.colorScheme.onSurface,
            // TASK-719 (design audit №50): figures of one width, in the app's font.
            style = if (mono) MaterialTheme.typography.bodyMedium.copy(fontFeatureSettings = TabularFigures)
            else MaterialTheme.typography.bodyMedium,
        )
    }
}
