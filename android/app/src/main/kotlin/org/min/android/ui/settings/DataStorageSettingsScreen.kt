// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.min.android.MinApp
import org.min.android.R
import org.min.android.store.FileLimitsStore
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * TASK-334: "Data and storage" — the file limits. Auto-download is a switch
 * over a size, as in Telegram; the caps on sending and downloading and the
 * "ask when slower than" bound follow. Each change is stored and pushed to
 * the running node at once. The storage half (space used, clear cache,
 * keep files) is TASK-338's, on this same screen.
 */
@Composable
fun DataStorageSettingsScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val app = remember(ctx) { MinApp.from(ctx) }
    val store = app.fileLimitsStore
    val changed: () -> Unit = { app.pushFileLimitsAsync() }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.data_title), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            SectionLabel(stringResource(R.string.data_auto_download))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                ToggleRow(
                    title = stringResource(R.string.data_auto_download_on),
                    subtitle = stringResource(R.string.data_auto_download_on_sub),
                    on = store.autoDownload,
                    onChange = { store.setAutoDownload(it); changed() },
                )
                ChoiceRow(
                    title = stringResource(R.string.data_auto_download_up_to),
                    labels = FileLimitsStore.AUTO_DOWNLOAD_CHOICES.map { sizeLabel(it) },
                    selected = FileLimitsStore.AUTO_DOWNLOAD_CHOICES.indexOf(store.autoDownloadBytes),
                    enabled = store.autoDownload,
                    onSelect = { store.setAutoDownloadBytes(FileLimitsStore.AUTO_DOWNLOAD_CHOICES[it]); changed() },
                )
            }
            SectionLabel(stringResource(R.string.data_limits))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                val sizes = FileLimitsStore.MAX_FILE_CHOICES.map { sizeLabel(it) }
                ChoiceRow(
                    title = stringResource(R.string.data_max_send),
                    labels = sizes,
                    selected = FileLimitsStore.MAX_FILE_CHOICES.indexOf(store.limits.maxSendBytes),
                    onSelect = { store.setMaxSendBytes(FileLimitsStore.MAX_FILE_CHOICES[it]); changed() },
                )
                ChoiceRow(
                    title = stringResource(R.string.data_max_download),
                    labels = sizes,
                    selected = FileLimitsStore.MAX_FILE_CHOICES.indexOf(store.limits.maxDownloadBytes),
                    onSelect = { store.setMaxDownloadBytes(FileLimitsStore.MAX_FILE_CHOICES[it]); changed() },
                )
                ChoiceRow(
                    title = stringResource(R.string.data_slow_eta),
                    subtitle = stringResource(R.string.data_slow_eta_sub),
                    labels = FileLimitsStore.SLOW_ETA_CHOICES.map { durationLabel(it) },
                    selected = FileLimitsStore.SLOW_ETA_CHOICES.indexOf(store.limits.slowEtaSecs),
                    onSelect = { store.setSlowEtaSecs(FileLimitsStore.SLOW_ETA_CHOICES[it]); changed() },
                )
            }
            Spacer(modifier = Modifier.height(24.dp))
        }
    }
}

@Composable
private fun sizeLabel(bytes: ULong): String {
    val mib = bytes shr 20
    return if (mib >= 1024uL && mib % 1024uL == 0uL) {
        stringResource(R.string.data_size_gb, (mib / 1024uL).toInt())
    } else {
        stringResource(R.string.data_size_mb, mib.toInt())
    }
}

@Composable
private fun durationLabel(secs: ULong): String {
    val min = (secs / 60uL).toInt()
    return if (min >= 60 && min % 60 == 0) {
        stringResource(R.string.data_hours, min / 60)
    } else {
        stringResource(R.string.data_minutes, min)
    }
}

/**
 * A title over a strip of choices: [SegmentRow]'s strip, but under its title
 * so five sizes fit a phone's width. `selected = -1` marks none.
 */
@Composable
private fun ChoiceRow(
    title: String,
    labels: List<String>,
    selected: Int,
    onSelect: (Int) -> Unit,
    subtitle: String? = null,
    enabled: Boolean = true,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .alpha(if (enabled) 1f else 0.4f)
            .padding(horizontal = 16.dp, vertical = 12.dp),
    ) {
        Text(title, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.bodyLarge)
        if (subtitle != null) {
            Text(
                subtitle,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = 2.dp),
            )
        }
        Row(
            modifier = Modifier
                .padding(top = 8.dp)
                .fillMaxWidth()
                .clip(MinShapes.segment)
                .background(MaterialTheme.minColors.surface2)
                .selectableGroup(),
        ) {
            labels.forEachIndexed { i, label ->
                val active = i == selected
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .heightIn(min = MinDimens.touchTarget)
                        .selectable(
                            selected = active,
                            enabled = enabled,
                            role = Role.RadioButton,
                            onClick = { onSelect(i) },
                        )
                        .padding(3.dp)
                        .clip(MinShapes.segmentButton)
                        .background(if (active) MaterialTheme.colorScheme.surface else Color.Transparent),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        label,
                        color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                        maxLines = 1,
                    )
                }
            }
        }
    }
}
