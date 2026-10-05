// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.window.Dialog
import android.content.Context
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import org.min.android.ui.components.QrImage
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.ContactPrefs
import org.min.android.encodeAvatar
import org.min.android.MinApp
import org.min.android.PrefSealer
import org.min.android.ProfileStore
import org.min.android.R
import org.min.android.SealingContactPrefs
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.AvatarColor
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * Экран идентификатора (Min.html Identity, Variant A): аватар + имя, карточка
 * с hex destination-hash, backup-фраза. QR/backup/change-name — заглушки
 * (реализация — Phase 4e/5).
 */
@Composable
fun IdentityScreen(
    onBack: () -> Unit,
    onOpenNfc: () -> Unit,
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
                    stringResource(s.message),
                    modifier = Modifier.padding(16.dp),
                    color = MaterialTheme.colorScheme.error,
                )
            is IdentityUi.Ready -> {
                val renameState by vm.rename.collectAsState()
                IdentityBody(
                    name = s.name,
                    hash = s.hashGrouped,
                    renameState = renameState,
                    onRename = { vm.renameProfile(it) },
                    onDismissRename = { vm.dismissRename() },
                    onOpenNfc = onOpenNfc,
                )
            }
        }
    }
}

@Composable
private fun IdentityBody(
    name: String,
    hash: String,
    renameState: RenameUi,
    onRename: (String) -> Unit,
    onDismissRename: () -> Unit,
    onOpenNfc: () -> Unit,
) {
    // FT-2(a): scan-QR уводит в внешнюю CaptureActivity → MainActivity может
    // быть пересоздан («Don't keep activities»/memory-pressure), и обычный
    // remember сбрасывал showQr → свой QR пропадал после возврата. saveable
    // переживает recreate.
    var showQr by rememberSaveable { mutableStateOf(false) }
    var showEditName by rememberSaveable { mutableStateOf(false) }

    // MSGR-PROFILE: локальный профиль (статус/акцент/фото) активной identity.
    // Ключ — имя identity (= MinApp.activeIdentity). Store читается синхронно из
    // sealed-prefs; re-init при смене identity (remember(name)).
    val profileStore = rememberProfileStore()
    val appContext = LocalContext.current.applicationContext
    var statusDraft by remember(name) { mutableStateOf(profileStore.statusText(name) ?: "") }
    var savedStatus by remember(name) { mutableStateOf(profileStore.statusText(name)) }
    val hueOverride = remember(name) { profileStore.avatarHueOverride(name) }
    var avatarColor by remember(name) { mutableStateOf(profileStore.avatarColor(name)) }
    var showColorSheet by remember { mutableStateOf(false) }
    // Единица 16: фото живёт БАЙТАМИ. Прежняя схема (сохранить content-URI)
    // измерена и опровергнута: грант photo-picker'а исчезает вместе с
    // процессом, и после перезапуска фото молча становилось инициалом.
    var avatarPhoto by remember(name) { mutableStateOf(profileStore.avatarPhoto(name)) }
    var avatarTooBig by remember(name) { mutableStateOf(false) }
    val photoScope = rememberCoroutineScope()
    val pickPhoto = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent(),
    ) { uri: Uri? ->
        if (uri != null) photoScope.launch {
            // Читаем байты СРАЗУ, пока грант жив, и сжимаем под потолок
            // провода: тот же аватар уезжает пиру (`min:avatar`).
            // TASK-190: read and re-encode off the main thread.
            val encoded = withContext(Dispatchers.IO) {
                // TASK-213: the ceiling is an FFI call — here, not in composition.
                val avatarCap = MinApp.from(appContext).nodeRepository.avatarMaxBytes().toInt()
                runCatching {
                    appContext.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                }.getOrNull()?.let { encodeAvatar(it, avatarCap) }
            }
            if (encoded != null) {
                avatarPhoto = encoded
                avatarTooBig = false
                profileStore.setAvatarPhoto(name, encoded)
            } else {
                // Честный отказ вместо тихого «ничего не произошло».
                avatarTooBig = true
            }
        }
    }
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
        ProfileHeader(
            name = name,
            status = savedStatus,
            hueOverride = hueOverride,
            photo = avatarPhoto,
            color = avatarColor,
            onEditName = { showEditName = true },
        )
        Spacer(Modifier.height(12.dp))

        // карточка: локальный профиль (статус, акцент аватара, фото)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surface)
                .padding(16.dp),
        ) {
            Text(
                stringResource(R.string.profile_status).uppercase(),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.labelMedium,
            )
            Spacer(Modifier.height(6.dp))
            OutlinedTextField(
                value = statusDraft,
                onValueChange = { statusDraft = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                placeholder = { Text(stringResource(R.string.profile_status_hint)) },
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
            ) {
                TextButton(
                    onClick = {
                        val trimmed = statusDraft.trim()
                        profileStore.setStatusText(name, trimmed)
                        savedStatus = trimmed.ifEmpty { null }
                        // MSGR-PROFILE: сразу протолкнуть статус в живой узел →
                        // следующий announce несёт его пирам (без рестарта).
                        MinApp.from(appContext).setProfileStatusAsync(trimmed)
                    },
                    enabled = statusDraft.trim() != (savedStatus ?: ""),
                ) {
                    Text(
                        stringResource(R.string.id_save),
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }

            Spacer(Modifier.height(8.dp))
            AvatarColorRow(
                name = name,
                hueOverride = hueOverride,
                color = avatarColor,
                onClick = { showColorSheet = true },
            )
            if (showColorSheet) {
                AvatarColorSheet(
                    name = name,
                    hueOverride = hueOverride,
                    saved = avatarColor,
                    onSave = {
                        avatarColor = it
                        profileStore.setAvatarColor(name, it)
                        showColorSheet = false
                    },
                    onDismiss = { showColorSheet = false },
                )
            }

            Spacer(Modifier.height(8.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                TextButton(onClick = { pickPhoto.launch("image/*") }) {
                    Text(
                        stringResource(R.string.profile_set_photo),
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                if (avatarPhoto != null) {
                    Spacer(Modifier.width(4.dp))
                    TextButton(
                        onClick = {
                            avatarPhoto = null
                            profileStore.setAvatarPhoto(name, null)
                        },
                    ) {
                        Text(
                            stringResource(R.string.profile_clear_photo),
                            color = MaterialTheme.minColors.text2,
                        )
                    }
                }
            }
            // Единица 16: честный отказ. Аватар обязан уехать ОДНИМ пакетом,
            // и если даже 24×24 не влезло — молчать нельзя, иначе «нажал, а
            // ничего не произошло».
            if (avatarTooBig) {
                Text(
                    stringResource(R.string.profile_photo_too_big),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.labelMedium,
                    modifier = Modifier.padding(top = 6.dp),
                )
            }
        }
        Spacer(Modifier.height(12.dp))

        // карточка: идентификатор
        IdCard(hash = hash, onShowQr = { showQr = true }, onOpenNfc = onOpenNfc)
        Spacer(Modifier.height(20.dp))
    }
}

/** Avatar, name, status and "change name" at the top of the profile. */
@Composable
private fun ProfileHeader(
    name: String,
    status: String?,
    hueOverride: Int?,
    photo: ByteArray?,
    color: AvatarColor?,
    onEditName: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Avatar(name = name, size = 92.dp, hueOverride = hueOverride, photo = photo, color = color)
        Spacer(Modifier.height(14.dp))
        Text(
            name,
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
        )
        status?.let { line ->
            Spacer(Modifier.height(2.dp))
            Text(
                line,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center,
            )
        }
        TextButton(onClick = onEditName) {
            Text(
                stringResource(R.string.id_change_name),
                color = MaterialTheme.colorScheme.primary,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}

/** The card with this identity's address, its QR and the NFC exchange. */
@Composable
private fun IdCard(hash: String, onShowQr: () -> Unit, onOpenNfc: () -> Unit) {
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
            onClick = onShowQr,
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
        // ONBOARD-1-NFC: its own composable, like this card (TASK-190: split
        // out of `IdentityBody`, 163 registers before the split).
        NfcEntryButton(onClick = onOpenNfc)
    }
}

/**
 * ONBOARD-1-NFC: вход в обмен по касанию. Рядом с QR намеренно — это тот же
 * жест знакомства, только несущий визитку целиком (QR потолок ёмкости не
 * пускает: визитка 7058 Б + до 64 Б имени против 2953 Б у QR v40 в binary/L).
 * 7058 — это `INTRO_CARD_FIXED_LEN` (`crates/min-node/src/pq_bundle_session.rs:622`);
 * 6915 Б, стоявшие здесь раньше, — размер МОНОЛИТНОГО PQ-бандла ДО его
 * деления на части А/Б (`crates/min-ratchet/src/pq_bundle.rs:168`), то есть
 * не то, что везёт визитка.
 */
@Composable
private fun NfcEntryButton(onClick: () -> Unit) {
    TextButton(
        onClick = onClick,
        contentPadding = androidx.compose.foundation.layout.PaddingValues(0.dp),
    ) {
        Text(
            stringResource(R.string.nfc_title),
            color = MaterialTheme.colorScheme.primary,
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}

/**
 * FT-4: смена имени профиля (см. [IdentityViewModel.renameProfile]).
 * При [RenameUi.Blocked] говорим, что имя сменить не удалось — не имитируем
 * успешный сейв.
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
            shape = MinShapes.dialog,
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
                        stringResource(R.string.id_rename_failed),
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

/**
 * MSGR-PROFILE: [ProfileStore] поверх того же sealed prefs-шва, что
 * [org.min.android.service.NodeViewModel] строит для ContactStore/GroupStore
 * (Keystore AES-256-GCM, namespace "profile.*" — без коллизий с "contact."/
 * "group."). Создаётся один раз на композицию.
 */
@Composable
private fun rememberProfileStore(): ProfileStore {
    val ctx = LocalContext.current.applicationContext
    return remember {
        ProfileStore(
            SealingContactPrefs(
                object : ContactPrefs {
                    private val p =
                        ctx.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)
                    override fun getString(key: String): String? = p.getString(key, null)
                    override fun putString(key: String, value: String) {
                        p.edit().putString(key, value).apply()
                    }
                    override fun remove(key: String) {
                        p.edit().remove(key).apply()
                    }
                },
                PrefSealer,
            ),
        )
    }
}

/** Row that opens [AvatarColorSheet]: title, the current avatar, a chevron. */
@Composable
private fun AvatarColorRow(name: String, hueOverride: Int?, color: AvatarColor?, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .clickable(onClick = onClick),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            stringResource(R.string.profile_avatar_color),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.weight(1f),
        )
        Avatar(name = name, size = 32.dp, hueOverride = hueOverride, color = color)
        Icon(
            MinIcons.Chevron,
            contentDescription = null,
            tint = MaterialTheme.minColors.text3,
            modifier = Modifier.size(18.dp),
        )
    }
}

@Composable
private fun QrContactDialog(name: String, rawHash: String, onDismiss: () -> Unit) {
    val content = "min://contact?hash=$rawHash&name=${Uri.encode(name)}"
    Dialog(onDismissRequest = onDismiss) {
        androidx.compose.material3.Surface(
            shape = MinShapes.dialog,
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
