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
import androidx.compose.runtime.remember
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
import org.min.android.ui.theme.minColors

/**
 * U6 FT-8: экран «О приложении». Показывает имя, версию билда
 * (`VERSION_NAME (VERSION_CODE)`) и короткий git-SHA сборки — чтобы
 * различать установленный билд (stale sideload неразличим по статичному
 * versionCode). `BuildConfig` импортируется явно (`org.min.android` — у
 * `:min-core` свой BuildConfig).
 */
@Composable
fun AboutScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val resources = LocalResources.current

    // PROD-OBS-CRASH Part 2: snapshot lifetime-счётчиков узла (rx/tx/dropped/
    // spooled) для on-device диагностики тихой потери (FT-net4-2/7). Чтение
    // дешёвое (атомики, без I/O); `remember` — снимок на момент открытия экрана.
    val metrics = remember {
        runCatching {
            (ctx.applicationContext as org.min.android.MinApp).nodeRepository.metrics()
        }.getOrNull()
    }

    // PROD-OBS-CRASH: отдать crash-лог + metrics-снимок в системный chooser.
    // Если нет ни лога, ни метрик — кнопка no-op (не плодим пустой share).
    fun shareDiagnostics() {
        runCatching {
            val log = CrashLog.logFile(ctx)
            val hasLog = log.exists() && log.length() > 0L
            val summary = metrics?.let { m ->
                "min metrics — rx=${m.rxMessages} tx=${m.txMessages} " +
                    "spooled=${m.spooledMessages} dropped=${m.droppedEvents}"
            }
            if (!hasLog && summary == null) return
            val send = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                if (summary != null) putExtra(Intent.EXTRA_TEXT, summary)
                if (hasLog) {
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
            LicenceSection()

            Spacer(Modifier.height(16.dp))
            OutlinedButton(
                onClick = ::shareDiagnostics,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(stringResource(R.string.about_share_log))
            }
        }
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
 * LICENSE-ATTRIBUTION-IN-APP: атрибуция встроенных библиотек.
 *
 * **Почему в приложении, а не только в `NOTICE`.** BSD-3-Clause требует
 * воспроизводить copyright **в дистрибутиве**, а раздаём мы APK. Файл в
 * репозитории это обязательство не закрывает: человек, установивший
 * приложение, репозитория не видел. Все три библиотеки линкуются статически
 * в `libmin_ffi.so`, то есть едут внутри APK.
 *
 * **Почему список руками и без итогового числа.** Машинный вывод
 * (`cargo deny list`) закрывает граф КРЕЙТОВ, а не граф исходников:
 * вендоренный C внутри `*-sys` ему не виден. По `zstd-sys` он сказал бы
 * «MIT, Apache-2.0» — правду про Rust-обёртку и молчание про libzstd под
 * BSD-3, то есть напечатал бы всё, кроме той самой атрибуции, ради которой
 * экран и заводится. Поэтому здесь ручной оверлей.
 *
 * Итоговое число («N библиотек») сознательно НЕ печатается: это было бы
 * заявлением о полноте, а полноты у ручного списка нет — ровно та ошибка,
 * которую пришлось править в `NOTICE` (там стояло «все 345 пакетов под
 * MIT/Apache/BSD/CC0/Zlib/MPL», опровергнутое одним `libbz2-rs-sys`).
 * Вместо числа — честная пометка, что список ведётся вручную.
 *
 * Постоянное решение — генератор из `cargo deny list` плюс сторож, падающий
 * при появлении в графе крейта с вендоренным C вне оверлея; спецификация
 * ведётся внутри как задача `LICENSE-ATTRIBUTION-IN-APP`. Пока сторожа нет,
 * пометка «ведётся вручную» и есть работающая часть защиты: она оставляет
 * читателю подозрение, которого сгенерированный список его лишил бы.
 */
@Composable
private fun LicenceSection() {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            stringResource(R.string.about_license_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.titleSmall,
        )
        Text(
            stringResource(R.string.about_license_app),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
        )
        Text(
            stringResource(R.string.about_license_bundled),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
        )
        for (line in listOf(
            R.string.about_license_zstd,
            R.string.about_license_sqlite,
            R.string.about_license_bzip2,
        )) {
            Text(
                stringResource(line),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Text(
            stringResource(R.string.about_license_manual),
            color = MaterialTheme.minColors.text3,
            style = MaterialTheme.typography.bodySmall,
        )
    }
}
