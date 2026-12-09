// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import org.min.android.MinApp
import org.min.android.R
import org.min.android.store.FileLimitsStore
import org.min.android.ui.components.Choice
import org.min.android.ui.components.ChoiceValueRow
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.theme.MinSpacing
import uniffi.min_ffi.FileUploadMode

/**
 * TASK-674 (5.2): the file limits that are good by default and rarely
 * changed (principle 6 of the research report) — sending through a mail
 * node and the size caps — out of the way of "Data and storage". Each
 * change is stored and pushed to the running node at once, as before.
 */
@Composable
fun DataMoreSettingsScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val app = remember(ctx) { MinApp.from(ctx) }
    val store = app.fileLimitsStore
    val changed: () -> Unit = { app.pushFileLimitsAsync() }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.data_more), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            SettingsGroup(label = stringResource(R.string.data_upload), footer = stringResource(R.string.data_upload_footer)) {
                ChoiceValueRow(
                    title = stringResource(R.string.data_upload_mode),
                    modifier = Modifier.settingTag(Setting.UPLOAD_MODE),
                    icon = MinIcons.Mail,
                    sheetSubtitle = stringResource(R.string.data_upload_sheet),
                    choices = FileLimitsStore.UPLOAD_CHOICES.map { uploadChoice(it) },
                    selected = FileLimitsStore.UPLOAD_CHOICES.indexOf(store.limits.upload),
                    onSelect = { store.setUpload(FileLimitsStore.UPLOAD_CHOICES[it]); changed() },
                )
            }
            SettingsGroup(label = stringResource(R.string.data_limits), dividerInset = MinSpacing.s16) {
                val sizes = FileLimitsStore.MAX_FILE_CHOICES.map { Choice(sizeLabel(it)) }
                ChoiceValueRow(
                    title = stringResource(R.string.data_max_send),
                    modifier = Modifier.settingTag(Setting.MAX_SEND),
                    choices = sizes,
                    selected = FileLimitsStore.MAX_FILE_CHOICES.indexOf(store.limits.maxSendBytes),
                    onSelect = { store.setMaxSendBytes(FileLimitsStore.MAX_FILE_CHOICES[it]); changed() },
                )
                ChoiceValueRow(
                    title = stringResource(R.string.data_max_download),
                    modifier = Modifier.settingTag(Setting.MAX_DOWNLOAD),
                    choices = sizes,
                    selected = FileLimitsStore.MAX_FILE_CHOICES.indexOf(store.limits.maxDownloadBytes),
                    onSelect = { store.setMaxDownloadBytes(FileLimitsStore.MAX_FILE_CHOICES[it]); changed() },
                )
            }
            SettingsGroup {
                ChoiceValueRow(
                    title = stringResource(R.string.data_slow_eta),
                    modifier = Modifier.settingTag(Setting.SLOW_ETA),
                    subtitle = stringResource(R.string.data_slow_eta_sub),
                    sheetSubtitle = stringResource(R.string.data_slow_eta_sheet),
                    choices = FileLimitsStore.SLOW_ETA_CHOICES.map { Choice(durationLabel(it)) },
                    selected = FileLimitsStore.SLOW_ETA_CHOICES.indexOf(store.limits.slowEtaSecs),
                    onSelect = { store.setSlowEtaSecs(FileLimitsStore.SLOW_ETA_CHOICES[it]); changed() },
                )
            }
            Spacer(Modifier.height(MinSpacing.s24))
        }
    }
}

/** The way a file goes to the mail node, with what it means in one line (5.3). */
@Composable
private fun uploadChoice(mode: FileUploadMode): Choice = when (mode) {
    FileUploadMode.AUTO -> Choice(stringResource(R.string.data_upload_auto), stringResource(R.string.data_upload_auto_sub))
    FileUploadMode.NOT_OVER_BLE -> Choice(stringResource(R.string.data_upload_not_ble), stringResource(R.string.data_upload_not_ble_sub))
    FileUploadMode.BUTTON_ONLY -> Choice(stringResource(R.string.data_upload_button), stringResource(R.string.data_upload_button_sub))
    FileUploadMode.NEVER -> Choice(stringResource(R.string.data_upload_never), stringResource(R.string.data_upload_never_sub))
}
