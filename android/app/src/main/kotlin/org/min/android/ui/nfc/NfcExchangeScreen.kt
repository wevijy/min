package org.min.android.ui.nfc

import android.app.Activity
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.R
import org.min.android.nfc.NfcState
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.minColors

/**
 * ONBOARD-1-NFC: экран обмена визитками по касанию.
 *
 * Экран намеренно тонкий: вся логика в [NfcExchangeViewModel], здесь только
 * роли и текст. UI мигрирует отдельной веткой (`ui-redesign`), и NFC-состояние,
 * размазанное по composable'ам, пришлось бы писать заново после переезда.
 *
 * Разбит на под-composable'ы не ради красоты: большой `@Composable` вылезает
 * за dex-лимит в 256 регистров и падает `VerifyError` при загрузке класса.
 *
 * `safeDrawingPadding`/`imePadding` тут НЕ ставятся — корень `MainActivity`
 * уже инсетит, дубль даёт пустую полосу.
 */
@Composable
fun NfcExchangeScreen(
    onBack: () -> Unit,
    onOpenChat: (hash: String, name: String) -> Unit,
    vm: NfcExchangeViewModel = viewModel(),
) {
    val ui by vm.state.collectAsState()
    val activity = LocalContext.current as Activity

    // Доступность NFC меняется из системных настроек, пока мы открыты ⇒
    // пересчёт при входе, а не один раз при создании VM. Уход с экрана
    // обязан снять ОБЕ роли: иначе телефон продолжит раздавать визитку.
    DisposableEffect(Unit) {
        vm.refreshAvailability()
        onDispose { vm.releaseAll(activity) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.nfc_title), onBack = onBack)
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                stringResource(R.string.nfc_intro),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
            )

            when (ui.nfc) {
                NfcState.NO_HARDWARE -> NfcUnavailable(
                    message = stringResource(R.string.nfc_no_hardware),
                    action = null,
                )

                NfcState.DISABLED -> NfcUnavailable(
                    message = stringResource(R.string.nfc_disabled),
                    action = stringResource(R.string.nfc_open_settings) to {
                        activity.startActivity(Intent(Settings.ACTION_NFC_SETTINGS))
                    },
                )

                NfcState.READY -> NfcRoles(ui = ui, vm = vm, activity = activity)
            }

            ui.notice?.let { NfcNoticeRow(notice = it, onOpenChat = onOpenChat) }
        }
    }
}

/** Кнопки ролей и подсказка про жест. */
@Composable
private fun NfcRoles(
    ui: NfcExchangeUi,
    vm: NfcExchangeViewModel,
    activity: Activity,
) {
    Text(
        stringResource(R.string.nfc_role_hint),
        color = MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.bodySmall,
    )
    Spacer(Modifier.height(4.dp))

    when (ui.role) {
        NfcRole.IDLE -> Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Button(
                onClick = {
                    vm.dismissNotice()
                    vm.startShowing()
                },
                modifier = Modifier.weight(1f),
            ) {
                Text(stringResource(R.string.nfc_show))
            }
            Button(
                onClick = {
                    vm.dismissNotice()
                    vm.startReading(activity)
                },
                modifier = Modifier.weight(1f),
            ) {
                Text(stringResource(R.string.nfc_read))
            }
        }

        NfcRole.SHOWING -> NfcActiveRole(
            status = stringResource(R.string.nfc_showing),
            onStop = { vm.stopShowing() },
        )

        NfcRole.READING -> NfcActiveRole(
            status = ui.progress?.let { (received, total) ->
                stringResource(R.string.nfc_reading_progress, received, total)
            } ?: stringResource(R.string.nfc_reading),
            onStop = { vm.stopReading(activity) },
        )
    }
}

/** Активная роль: что делать руками + выход из режима. */
@Composable
private fun NfcActiveRole(status: String, onStop: () -> Unit) {
    Text(
        status,
        color = MaterialTheme.colorScheme.onBackground,
        style = MaterialTheme.typography.bodyLarge,
    )
    Spacer(Modifier.height(8.dp))
    OutlinedButton(onClick = onStop, modifier = Modifier.fillMaxWidth()) {
        Text(stringResource(R.string.nfc_stop))
    }
}

/** NFC недоступен — деградация на QR/ссылку, а не отказ экрана. */
@Composable
private fun NfcUnavailable(message: String, action: Pair<String, () -> Unit>?) {
    Text(
        message,
        color = MaterialTheme.colorScheme.onBackground,
        style = MaterialTheme.typography.bodyMedium,
    )
    if (action != null) {
        Spacer(Modifier.height(8.dp))
        OutlinedButton(onClick = action.second, modifier = Modifier.fillMaxWidth()) {
            Text(action.first)
        }
    }
}

/** Исход последнего касания. Строки резолвятся здесь, а не в VM. */
@Composable
private fun NfcNoticeRow(notice: NfcNotice, onOpenChat: (String, String) -> Unit) {
    when (notice) {
        is NfcNotice.Added -> {
            val label = notice.name.ifBlank { notice.hashHex.take(8) }
            Button(
                onClick = { onOpenChat(notice.hashHex, label) },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.nfc_added, label))
            }
        }

        is NfcNotice.NotArmed -> NoticeText(stringResource(R.string.nfc_err_not_armed))
        is NfcNotice.NotOurCard -> NoticeText(stringResource(R.string.nfc_err_not_ours))
        is NfcNotice.Interrupted -> NoticeText(stringResource(R.string.nfc_err_interrupted))
        is NfcNotice.Rejected -> NoticeText(stringResource(R.string.nfc_err_rejected))
        is NfcNotice.ExportFailed -> NoticeText(stringResource(R.string.nfc_err_export))
    }
}

@Composable
private fun NoticeText(text: String) {
    Text(
        text,
        color = MaterialTheme.colorScheme.error,
        style = MaterialTheme.typography.bodyMedium,
    )
}
