package org.min.android.ui.identity

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.background
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.window.Dialog
import android.net.Uri
import org.min.android.ui.components.QrImage
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.R
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.minColors

/**
 * Экран идентификатора (Min.html Identity, Variant A): аватар + имя, карточка
 * с hex destination-hash, backup-фраза. QR/backup/change-name — заглушки
 * (реализация — Phase 4e/5).
 */
@Composable
fun IdentityScreen(
    onBack: () -> Unit,
    vm: IdentityViewModel = viewModel(),
) {
    val ui by vm.state.collectAsState()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.id_title), onBack = onBack)
        when (val s = ui) {
            is IdentityUi.Loading ->
                Text(
                    "…",
                    modifier = Modifier.padding(16.dp),
                    color = MaterialTheme.minColors.text2,
                )
            is IdentityUi.Error ->
                Text(
                    s.message,
                    modifier = Modifier.padding(16.dp),
                    color = MaterialTheme.colorScheme.error,
                )
            is IdentityUi.Ready -> {
                val mnem by vm.mnemonic.collectAsState()
                val renameState by vm.rename.collectAsState()
                val clipboard = LocalClipboardManager.current
                IdentityBody(
                    name = s.name,
                    hash = s.hashGrouped,
                    mnem = mnem,
                    renameState = renameState,
                    onShow = { vm.revealMnemonic() },
                    onHide = { vm.hideMnemonic() },
                    onCopy = { clipboard.setText(AnnotatedString(it)) },
                    onRename = { vm.renameProfile(it) },
                    onDismissRename = { vm.dismissRename() },
                )
            }
        }
    }
}

@Composable
private fun IdentityBody(
    name: String,
    hash: String,
    mnem: MnemonicUi,
    renameState: RenameUi,
    onShow: () -> Unit,
    onHide: () -> Unit,
    onCopy: (String) -> Unit,
    onRename: (String) -> Unit,
    onDismissRename: () -> Unit,
) {
    // FT-2(a): scan-QR уводит в внешнюю CaptureActivity → MainActivity может
    // быть пересоздан («Don't keep activities»/memory-pressure), и обычный
    // remember сбрасывал showQr → свой QR пропадал после возврата. saveable
    // переживает recreate.
    var showQr by rememberSaveable { mutableStateOf(false) }
    var showEditName by rememberSaveable { mutableStateOf(false) }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(vertical = 20.dp),
    ) {
        if (showQr) {
            QrContactDialog(
                name = name,
                rawHash = hash.replace(" ", ""),
                onDismiss = { showQr = false },
            )
        }
        if (mnem is MnemonicUi.Shown) {
            MnemonicDialog(phrase = mnem.phrase, onCopy = onCopy, onDismiss = onHide)
        }
        if (showEditName) {
            // FT-4: успешный rename → закрыть диалог и сбросить состояние.
            androidx.compose.runtime.LaunchedEffect(renameState) {
                if (renameState is RenameUi.Saved) {
                    showEditName = false
                    onDismissRename()
                }
            }
            EditNameDialog(
                currentName = name,
                renameState = renameState,
                onSave = onRename,
                onDismiss = {
                    showEditName = false
                    onDismissRename()
                },
            )
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Avatar(name = name, size = 92.dp)
            Spacer(Modifier.height(14.dp))
            Text(
                name,
                color = MaterialTheme.colorScheme.onBackground,
                style = MaterialTheme.typography.headlineSmall,
            )
            TextButton(onClick = { showEditName = true }) {
                Text(
                    stringResource(R.string.id_change_name),
                    color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
        Spacer(Modifier.height(12.dp))

        // карточка: идентификатор
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surface)
                .padding(16.dp),
        ) {
            Text(
                stringResource(R.string.id_your_id).uppercase(),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.labelMedium,
            )
            Spacer(Modifier.height(6.dp))
            Text(
                hash,
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 17.sp,
                fontFamily = FontFamily.Monospace,
            )
            TextButton(
                onClick = { showQr = true },
                contentPadding = androidx.compose.foundation.layout.PaddingValues(0.dp),
            ) {
                Icon(
                    MinIcons.Qr,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.height(16.dp),
                )
                Spacer(Modifier.width(6.dp))
                Text(
                    stringResource(R.string.id_show_qr),
                    color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
        Spacer(Modifier.height(12.dp))

        // карточка: backup-фраза
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surface)
                .padding(16.dp),
        ) {
            Text(
                stringResource(R.string.id_backup_phrase).uppercase(),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.labelMedium,
            )
            Spacer(Modifier.height(8.dp))
            Button(
                onClick = onShow,
                modifier = Modifier.fillMaxWidth(),
                shape = androidx.compose.foundation.shape.RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.minColors.surface2,
                    contentColor = MaterialTheme.colorScheme.onSurface,
                ),
            ) {
                Icon(MinIcons.Eye, contentDescription = null, modifier = Modifier.height(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(stringResource(R.string.id_show), style = MaterialTheme.typography.labelLarge)
            }
            if (mnem is MnemonicUi.Unavailable) {
                Spacer(Modifier.height(8.dp))
                Text(
                    stringResource(R.string.id_backup_unavailable),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        Spacer(Modifier.height(16.dp))

        Row(
            modifier = Modifier.padding(horizontal = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text("⚠️", style = MaterialTheme.typography.bodySmall)
            Text(
                stringResource(R.string.id_backup_warn),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Spacer(Modifier.height(20.dp))
    }
}

@Composable
private fun MnemonicDialog(
    phrase: String,
    onCopy: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val words = phrase.split(" ").filter { it.isNotBlank() }
    val half = (words.size + 1) / 2
    Dialog(onDismissRequest = onDismiss) {
        androidx.compose.material3.Surface(
            shape = androidx.compose.foundation.shape.RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(
                modifier = Modifier.padding(20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(
                    stringResource(R.string.id_backup_phrase),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                )
                Spacer(Modifier.height(14.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    listOf(words.take(half), words.drop(half)).forEachIndexed { col, group ->
                        Column {
                            group.forEachIndexed { i, w ->
                                Text(
                                    text = "${col * half + i + 1}. $w",
                                    color = MaterialTheme.colorScheme.onSurface,
                                    fontFamily = FontFamily.Monospace,
                                    // SEC-17 UI: 24-слов фраза = меньший размер чтобы влезло.
                                    style = if (words.size > 12) MaterialTheme.typography.bodyMedium
                                            else MaterialTheme.typography.bodyLarge,
                                    modifier = Modifier.padding(vertical = 3.dp),
                                )
                            }
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                Text(
                    stringResource(R.string.id_backup_warn),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    textAlign = TextAlign.Center,
                )
                Spacer(Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { onCopy(phrase) }) {
                        Text(
                            stringResource(R.string.id_copy),
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                    TextButton(onClick = onDismiss) {
                        Text(
                            stringResource(R.string.close),
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                }
            }
        }
    }
}

/**
 * FT-4: смена имени профиля. Имя редактируется, но сохранение упирается в
 * отсутствие FFI-метода переименования (см. [IdentityViewModel.renameProfile]).
 * При [RenameUi.Blocked] показываем честное сообщение, что сохранение пока
 * недоступно — не имитируем успешный сейв.
 */
@Composable
private fun EditNameDialog(
    currentName: String,
    renameState: RenameUi,
    onSave: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var draft by rememberSaveable { mutableStateOf(currentName) }
    val trimmed = draft.trim()
    val canSave = trimmed.isNotEmpty() && trimmed != currentName
    Dialog(onDismissRequest = onDismiss) {
        androidx.compose.material3.Surface(
            shape = androidx.compose.foundation.shape.RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(modifier = Modifier.padding(20.dp)) {
                Text(
                    stringResource(R.string.id_change_name),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                )
                Spacer(Modifier.height(16.dp))
                OutlinedTextField(
                    value = draft,
                    onValueChange = { draft = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    placeholder = { Text(stringResource(R.string.id_name_hint)) },
                )
                if (renameState is RenameUi.Blocked) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        stringResource(R.string.id_rename_unavailable),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                Spacer(Modifier.height(16.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                ) {
                    TextButton(onClick = onDismiss) {
                        Text(
                            stringResource(R.string.close),
                            color = MaterialTheme.minColors.text2,
                        )
                    }
                    Spacer(Modifier.width(8.dp))
                    TextButton(
                        onClick = { onSave(trimmed) },
                        enabled = canSave && renameState != RenameUi.Saving,
                    ) {
                        Text(
                            stringResource(R.string.id_save),
                            color = if (canSave) MaterialTheme.colorScheme.primary
                                    else MaterialTheme.minColors.text2,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun QrContactDialog(name: String, rawHash: String, onDismiss: () -> Unit) {
    val content = "min://contact?hash=$rawHash&name=${Uri.encode(name)}"
    Dialog(onDismissRequest = onDismiss) {
        androidx.compose.material3.Surface(
            shape = androidx.compose.foundation.shape.RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surface,
        ) {
            Column(
                modifier = Modifier.padding(20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(
                    stringResource(R.string.qr_title),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                )
                Spacer(Modifier.height(14.dp))
                QrImage(content = content, modifier = Modifier.size(240.dp))
                Spacer(Modifier.height(12.dp))
                Text(
                    rawHash,
                    color = MaterialTheme.minColors.text2,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    stringResource(R.string.qr_hint),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                )
                Spacer(Modifier.height(12.dp))
                TextButton(onClick = onDismiss) {
                    Text(
                        stringResource(R.string.close),
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }
        }
    }
}
