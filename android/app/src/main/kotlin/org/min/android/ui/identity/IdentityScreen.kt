// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import androidx.compose.foundation.layout.Arrangement
import org.min.android.ui.theme.MinSpacing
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
import android.content.Context
import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.media.AvatarEncoding
import org.min.android.media.encodeAvatar
import org.min.android.MinApp
import org.min.android.store.ProfileStore
import org.min.android.R
import org.min.android.security.sealedContactPrefs
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.AvatarColor
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.minColors
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.takeWithoutSplitting

/**
 * Identity screen (Min.html Identity, Variant A): avatar + name, a card
 * with the hex destination-hash, backup phrase. QR/backup/change-name are stubs
 * (implementation — Phase 4e/5).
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
                    modifier = Modifier.padding(MinSpacing.s16),
                    color = MaterialTheme.minColors.text2,
                )
            is IdentityUi.Error ->
                Text(
                    stringResource(s.message),
                    modifier = Modifier.padding(MinSpacing.s16),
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
) {
    var showEditName by rememberSaveable { mutableStateOf(false) }

    // MSGR-PROFILE: the local profile (status/accent/photo) of the active identity.
    // The key is the identity name (= MinApp.activeIdentity). The store is read synchronously from
    // sealed prefs; re-init on identity change (remember(name)).
    val profileStore = rememberProfileStore()
    val appContext = LocalContext.current.applicationContext
    var statusDraft by remember(name) { mutableStateOf(profileStore.statusText(name) ?: "") }
    var savedStatus by remember(name) { mutableStateOf(profileStore.statusText(name)) }
    val hueOverride = remember(name) { profileStore.avatarHueOverride(name) }
    var avatarColor by remember(name) { mutableStateOf(profileStore.avatarColor(name)) }
    var showColorSheet by remember { mutableStateOf(false) }
    // Unit 16: the photo lives as BYTES. The former scheme (keep the content URI)
    // was measured and refuted: the photo-picker grant disappears together with the
    // process, and after a restart the photo silently became an initial.
    var avatarPhoto by remember(name) { mutableStateOf(profileStore.avatarPhoto(name)) }
    // TASK-400: a string resource for the refusal, or null. "Too big" and "cannot read"
    // are different troubles and get different words.
    var avatarError by remember(name) { mutableStateOf<Int?>(null) }
    val photoScope = rememberCoroutineScope()
    val pickPhoto = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent(),
    ) { uri: Uri? ->
        if (uri != null) photoScope.launch {
            // Read the BYTES RIGHT AWAY, while the grant is alive, and compress them under the
            // wire cap: the same avatar goes to the peer (`min:avatar`).
            // TASK-190: read and re-encode off the main thread.
            val encoded = withContext(Dispatchers.IO) {
                // TASK-213: the ceiling is an FFI call — here, not in composition.
                val avatarCap = MinApp.from(appContext).nodeRepository.avatarMaxBytes().toInt()
                runCatching {
                    appContext.contentResolver.openInputStream(uri)?.use { encodeAvatar(it, avatarCap) }
                }.getOrNull() ?: AvatarEncoding.Unreadable
            }
            // An honest refusal instead of a silent "nothing happened".
            avatarError = when (encoded) {
                is AvatarEncoding.Fits -> {
                    avatarPhoto = encoded.bytes
                    profileStore.setAvatarPhoto(name, encoded.bytes)
                    null
                }
                AvatarEncoding.Unreadable -> R.string.profile_photo_unreadable
                AvatarEncoding.TooBig -> R.string.profile_photo_too_big
            }
        }
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(vertical = MinSpacing.s20),
    ) {
        if (showEditName) {
            // FT-4: successful rename → close the dialog and reset the state.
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
        Spacer(Modifier.height(MinSpacing.s12))

        // card: the local profile (status, avatar accent, photo)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surface)
                .padding(MinSpacing.s16),
        ) {
            Text(
                stringResource(R.string.profile_status).uppercase(),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.labelMedium,
            )
            Spacer(Modifier.height(MinSpacing.s8))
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
                        // MSGR-PROFILE: immediately push the status to the live node →
                        // the next announce carries it to peers (no restart needed).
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

            Spacer(Modifier.height(MinSpacing.s8))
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

            Spacer(Modifier.height(MinSpacing.s8))
            Row(verticalAlignment = Alignment.CenterVertically) {
                TextButton(onClick = { pickPhoto.launch("image/*") }) {
                    Text(
                        stringResource(R.string.profile_set_photo),
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
                if (avatarPhoto != null) {
                    Spacer(Modifier.width(MinSpacing.s4))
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
            // Unit 16: an honest refusal, otherwise "pressed, and nothing happened".
            // TASK-400: any readable picture fits now, so this is almost always "cannot read".
            avatarError?.let { message ->
                Text(
                    stringResource(message),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.labelMedium,
                    modifier = Modifier.padding(top = MinSpacing.s8),
                )
            }
        }
        Spacer(Modifier.height(MinSpacing.s12))

        // card: identifier
        IdCard(hash = hash)
        Spacer(Modifier.height(MinSpacing.s20))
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
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Avatar(name = name, size = 92.dp, hueOverride = hueOverride, photo = photo, color = color)
        Spacer(Modifier.height(MinSpacing.s16))
        Text(
            name,
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
        )
        status?.let { line ->
            Spacer(Modifier.height(MinSpacing.s2))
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

/**
 * The card with this identity's address. TASK-396: the QR and the tap moved
 * to the contact card on Nearby ("Add contact"); the address stays here.
 */
@Composable
private fun IdCard(hash: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(MinSpacing.s16),
    ) {
        Text(
            stringResource(R.string.id_your_id).uppercase(),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.labelMedium,
        )
        Spacer(Modifier.height(MinSpacing.s8))
        Text(
            hash,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.titleLarge,
            fontFamily = FontFamily.Monospace,
        )
    }
}

/**
 * FT-4: change of the profile name (see [IdentityViewModel.renameProfile]).
 * On [RenameUi.Blocked] we say that the name could not be changed — we do not imitate a
 * successful save.
 */
@Composable
private fun EditNameDialog(
    currentName: String,
    renameState: RenameUi,
    onSave: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var draft by rememberSaveable { mutableStateOf(currentName) }
    var tried by rememberSaveable { mutableStateOf(false) }
    val trimmed = draft.trim()
    val saving = renameState == RenameUi.Saving
    val nameMissing = tried && trimmed.isEmpty()
    // TASK-558: the dialog of the app's system (stray tap asks once something
    // changed, Cancel not Close), a live button with the reason at the field,
    // and the node restart of a rename shown as work, not silence.
    MinDialog(
        onDismissRequest = onDismiss,
        dismissible = !saving,
        discardGuard = draft != currentName,
        title = { Text(stringResource(R.string.id_change_name)) },
        text = {
            Column {
                OutlinedTextField(
                    value = draft,
                    onValueChange = { draft = it.takeWithoutSplitting(64) },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    enabled = !saving,
                    label = { Text(stringResource(R.string.onb_name_label)) },
                    placeholder = { Text(stringResource(R.string.id_name_hint)) },
                    isError = nameMissing,
                    supportingText = if (nameMissing) {
                        { Text(stringResource(R.string.form_name_required)) }
                    } else {
                        null
                    },
                )
                if (renameState is RenameUi.Blocked) {
                    Spacer(Modifier.height(MinSpacing.s8))
                    Text(
                        stringResource(R.string.id_rename_failed),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                enabled = !saving,
                onClick = {
                    tried = true
                    when {
                        trimmed.isEmpty() -> Unit
                        trimmed == currentName -> onDismiss()
                        else -> onSave(trimmed)
                    }
                },
            ) {
                Text(stringResource(if (saving) R.string.form_saving else R.string.id_save))
            }
        },
        dismissButton = {
            DialogGhostButton(enabled = !saving, onClick = onDismiss) {
                Text(stringResource(android.R.string.cancel))
            }
        },
    )
}

/**
 * MSGR-PROFILE: [ProfileStore] on top of the same sealed prefs seam that
 * [org.min.android.service.NodeViewModel] builds for ContactStore/GroupStore
 * (Keystore AES-256-GCM, namespace "profile.*" — no collisions with "contact."/
 * "group."). Created once per composition.
 */
@Composable
private fun rememberProfileStore(): ProfileStore {
    val ctx = LocalContext.current.applicationContext
    return remember {
        ProfileStore(
            sealedContactPrefs(ctx.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE)),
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
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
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
