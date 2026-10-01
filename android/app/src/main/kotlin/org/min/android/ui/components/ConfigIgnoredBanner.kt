// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.min.android.ConfigFallbackReason
import org.min.android.R
import org.min.android.configFallbackReason
import uniffi.min_ffi.ConfigFallback

/**
 * `FFI-CONFIG-ERRORS-SWALLOWED`: «узел работает, но не на ваших настройках».
 *
 * Форма выбрана по решению автора 2026-09-01 (вариант 3) и по его же границе:
 * молчать нельзя, но и модальный диалог, который не закрыть, — тоже неверно,
 * потому что узел РАБОТАЕТ, просто не так, как просили. Отсюда полоса, которую
 * можно скрыть, а не блокирующее окно.
 *
 * Скрытие живёт в [remember], привязанном к самому [fallback]: та же причина
 * скрыта до ухода с экрана, а НОВАЯ (пользователь поправил файл и промахнулся
 * иначе) покажется снова. Хранить «скрыто навсегда» в prefs было бы ровно тем
 * молчанием, ради снятия которого строка и заведена.
 */
@Composable
fun ConfigIgnoredBanner(fallback: ConfigFallback, modifier: Modifier = Modifier) {
    var hidden by remember(fallback) { mutableStateOf(false) }
    var detailOpen by remember(fallback) { mutableStateOf(false) }
    if (hidden) return

    val body = when (configFallbackReason(fallback.kind)) {
        ConfigFallbackReason.READ -> R.string.cfg_ignored_read
        ConfigFallbackReason.MALFORMED -> R.string.cfg_ignored_malformed
        ConfigFallbackReason.UNSUPPORTED -> R.string.cfg_ignored_unsupported
        ConfigFallbackReason.UNKNOWN -> R.string.cfg_ignored_unknown
    }
    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.error.copy(alpha = 0.14f))
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(
            text = stringResource(R.string.cfg_ignored_title),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.titleSmall,
        )
        Text(
            text = stringResource(body),
            color = MaterialTheme.colorScheme.onSurface,
            fontSize = 13.sp,
        )
        if (detailOpen) {
            // Техническая причина от загрузчика. Секретов не несёт: `Display`
            // у `ConfigError` печатает путь и (для `unsupported`) перечень
            // сегментов по имени — passphrase туда не попадает по построению
            // (`min-node/src/config.rs`, `IfacUnsupported`).
            Text(
                text = fallback.detail,
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 12.sp,
                maxLines = 6,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = 4.dp),
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            // TASK-190: a button (role, 48 dp target), not bare clickable text.
            TextButton(onClick = { detailOpen = !detailOpen }) {
                Text(
                    text = stringResource(R.string.cfg_ignored_detail),
                    color = MaterialTheme.colorScheme.primary,
                    fontSize = 13.sp,
                )
            }
            TextButton(onClick = { hidden = true }) {
                Text(stringResource(R.string.cfg_ignored_dismiss), fontSize = 13.sp)
            }
        }
    }
}
