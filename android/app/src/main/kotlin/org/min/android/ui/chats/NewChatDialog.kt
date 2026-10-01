// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.res.stringResource
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import org.min.android.ContactHash
import org.min.android.PortraitCaptureActivity
import org.min.android.ContactUri
import org.min.android.InviteUri
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.PillButton
import org.min.android.ui.theme.minColors

/**
 * Диалог старта нового 1-on-1 чата по LXMF destination-hash контакта.
 *
 * Hash нормализуется «на лету» ([ContactHash]): принимает grouped-формат
 * из `IdentityScreen`, `0x`-префикс, whitespace. Кнопка активна только при
 * валидном адресе. Имя опционально — пустое подставит fallback вызывающий.
 */
@Composable
fun NewChatDialog(
    onDismiss: () -> Unit,
    onConfirm: (hash: String, name: String, verified: Boolean) -> Unit,
    onAcceptInvite: (InviteUri) -> Unit = {},
) {
    var hashInput by remember { mutableStateOf("") }
    var nameInput by remember { mutableStateOf("") }
    // MSGR-VERIFY: hash, пришедший из QR-скана (личная встреча = trusted
    // out-of-band). Ручной ввод НЕ trusted. Правка поля после скана рвёт
    // равенство → авто-verify не сработает.
    var scannedHash by remember { mutableStateOf<String?>(null) }
    // `GROUP-FABRICATED-IN-OWNERS-NAME`: приглашение старого формата (без
    // `key`) больше не разбирается. Без этого флага оно доехало бы до общей
    // ветки «сырой текст в поле» и человек прочёл бы «нужен 32-символьный
    // hex-адрес» — то есть про адрес, а не про то, что случилось.
    var staleInvite by remember { mutableStateOf(false) }
    val normalized = ContactHash.normalize(hashInput)
    val showInvalid = hashInput.isNotBlank() && normalized == null && !staleInvite
    val scanPrompt = stringResource(R.string.newchat_scan_prompt)
    val scanLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        val scanned = result.contents ?: return@rememberLauncherForActivityResult
        // F10 S4b: invite-QR имеет приоритет — если scanner отсканировал
        // приглашение в группу (а не контакт), пробрасываем в host без подмены
        // hashInput (новый чат ≠ accept-invite-в-группу). Host закрывает диалог.
        val invite = InviteUri.parse(scanned)
        if (invite != null) {
            staleInvite = false
            onAcceptInvite(invite)
            return@rememberLauncherForActivityResult
        }
        if (InviteUri.looksLikeInvite(scanned)) {
            // Это приглашение, но не того формата: разбирать его нечем, а
            // угадывать ключ подписи нельзя — ради этой сверки поле и заведено.
            staleInvite = true
            hashInput = ""
            return@rememberLauncherForActivityResult
        }
        staleInvite = false
        val parsed = ContactUri.parse(scanned)
        if (parsed != null) {
            hashInput = parsed.hash
            scannedHash = parsed.hash // QR-скан = trusted источник
            // Пустое/отсутствующее name в QR НЕ затирает уже введённое
            // пользователем имя (ContactUri.parse → "" при name=/без name).
            if (parsed.name.isNotEmpty()) nameInput = parsed.name
        } else {
            // Не контакт-QR → сырой текст в поле: сработает existing
            // showInvalid-путь (newchat_invalid), без нового toast/строки.
            hashInput = scanned
        }
    }

    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            // TASK-190: in landscape or at font scale 1.3 the dialog is taller
            // than the window; it scrolls instead of cutting off its buttons.
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
            ) {
                Text(
                    stringResource(R.string.newchat_title),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                )
                Spacer(Modifier.height(16.dp))
                OutlinedTextField(
                    value = hashInput,
                    onValueChange = { typed ->
                        // UX-D: вставка `min://contact?...` URI извлекает hash
                        // как скан, НО не делает verified (paste = ручной ввод,
                        // не trusted out-of-band — MSGR-VERIFY).
                        val parsed = ContactUri.parse(typed)
                        if (parsed != null) {
                            hashInput = parsed.hash
                            if (parsed.name.isNotEmpty() && nameInput.isBlank()) {
                                nameInput = parsed.name
                            }
                        } else {
                            hashInput = typed
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    isError = showInvalid,
                    placeholder = { Text(stringResource(R.string.newchat_hash_hint)) },
                    textStyle = MaterialTheme.typography.bodyMedium
                        .copy(fontFamily = FontFamily.Monospace),
                    trailingIcon = {
                        IconButton(onClick = {
                            scanLauncher.launch(
                                ScanOptions()
                                    .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                                    .setBeepEnabled(false)
                                    // FT-2: портретный capture + lock — иначе
                                    // дефолтная CaptureActivity переворачивает
                                    // экран в landscape (даже без автоповорота).
                                    .setCaptureActivity(PortraitCaptureActivity::class.java)
                                    .setOrientationLocked(true)
                                    .setPrompt(scanPrompt),
                            )
                        }) {
                            Icon(
                                MinIcons.Qr,
                                contentDescription = stringResource(R.string.newchat_scan),
                                tint = MaterialTheme.colorScheme.primary,
                            )
                        }
                    },
                )
                if (showInvalid) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        stringResource(R.string.newchat_invalid),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                if (staleInvite) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        stringResource(R.string.invite_stale_format),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(
                    value = nameInput,
                    onValueChange = { nameInput = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    placeholder = { Text(stringResource(R.string.newchat_name_hint)) },
                )
                Spacer(Modifier.height(20.dp))
                PillButton(
                    text = stringResource(R.string.newchat_start),
                    onClick = {
                        normalized?.let {
                            // verified только если подтверждаемый hash в
                            // точности равен сканированному (не правлен).
                            onConfirm(it, nameInput.trim(), scannedHash == it)
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    primary = true,
                    enabled = normalized != null,
                )
                Spacer(Modifier.height(4.dp))
                TextButton(
                    onClick = onDismiss,
                    modifier = Modifier.align(Alignment.CenterHorizontally),
                ) {
                    Text(
                        stringResource(R.string.close),
                        color = MaterialTheme.minColors.text2,
                    )
                }
            }
        }
    }
}
