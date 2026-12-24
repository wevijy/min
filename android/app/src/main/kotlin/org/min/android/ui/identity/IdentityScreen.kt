// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.identity

import android.graphics.Bitmap
import timber.log.Timber
import android.content.Context
import org.min.android.ui.components.MinTextField
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.viewmodel.compose.viewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.MinApp
import org.min.android.R
import org.min.android.recovery.clearDownloadsFolder
import org.min.android.recovery.wipeAllData
import org.min.android.ui.recovery.WipeAllDialog
import uniffi.min_ffi.NameRefusal
import uniffi.min_ffi.identityNameRefusal
import org.min.android.media.AvatarEncoding
import org.min.android.media.cutSquare
import org.min.android.media.decodeForCrop
import org.min.android.media.encodeAvatarSquare
import org.min.android.media.encodeFullPhoto
import org.min.android.security.sealedContactPrefs
import org.min.android.store.ProfilePhotoStore
import org.min.android.store.ProfileStore
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.AvatarColor
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.SettingsTextInset
import org.min.android.ui.components.Trailing
import org.min.android.ui.onboarding.PhraseCheckFlag
import org.min.android.ui.settings.Setting
import org.min.android.ui.settings.settingTag
import org.min.android.ui.takeWithoutSplitting
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import org.min.android.media.encodeLargePhoto
import org.min.android.ui.chat.ProfilePhotoViewerDialog
import androidx.compose.ui.platform.LocalDensity
import org.min.android.store.OwnAvatarLook

/**
 * TASK-674 (1.1, decision 4), TASK-764: "Account" — the profile and all a
 * move to a new phone needs (the recovery phrase, the account password, the
 * backup), merged with what was "Recovery & backup"; then logging out and
 * erasing everything (TASK-720). Every row is labelled as the screen it
 * opens is titled. TASK-809 (decided 2026-12-16): the permanent address is not
 * here — people are added by card; About keeps it behind a reveal.
 */
@Composable
fun IdentityScreen(
    onBack: () -> Unit,
    onOpenPhrase: () -> Unit = {},
    onOpenPassword: () -> Unit = {},
    onOpenBackup: () -> Unit = {},
    onLogout: () -> Unit = {},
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
                Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                    ProfileSection(
                        name = s.name,
                        renameState = renameState,
                        onRename = { vm.renameProfile(it) },
                        onDismissRename = { vm.dismissRename() },
                    )
                    RecoveryGroup(onOpenPhrase = onOpenPhrase, onOpenPassword = onOpenPassword, onOpenBackup = onOpenBackup)
                    SettingsGroup {
                        SettingsRow(
                            title = stringResource(R.string.recovery_logout),
                            modifier = Modifier.settingTag(Setting.LOGOUT),
                            subtitle = stringResource(R.string.account_logout_sub),
                            icon = MinIcons.Logout,
                            trailing = Trailing.Chevron,
                            onClick = onLogout,
                        )
                        // TASK-720 (decided 2026-12-13): the eraser stands by
                        // "Log out", not on the first screen of Settings.
                        DeleteAllDataRow(Modifier.settingTag(Setting.DELETE_ALL))
                    }
                    Spacer(Modifier.height(MinSpacing.s24))
                }
            }
        }
    }
}

/**
 * The profile: the header (avatar, name, status) and its rows. MSGR-PROFILE:
 * status, colour and photo are the active identity's local profile, read
 * from sealed prefs and re-read when the name changes (`remember(name)`).
 */
@Composable
private fun ProfileSection(
    name: String,
    renameState: RenameUi,
    onRename: (String) -> Unit,
    onDismissRename: () -> Unit,
) {
    var showEditName by rememberSaveable { mutableStateOf(false) }
    var showStatus by rememberSaveable { mutableStateOf(false) }
    var showPhoto by rememberSaveable { mutableStateOf(false) }
    var showColorSheet by remember { mutableStateOf(false) }
    val profileStore = rememberProfileStore()
    val appContext = LocalContext.current.applicationContext
    var savedStatus by remember(name) { mutableStateOf(profileStore.statusText(name)) }
    val hueOverride = remember(name) { profileStore.avatarHueOverride(name) }
    var avatarColor by remember(name) { mutableStateOf(profileStore.avatarColor(name)) }
    // Unit 16: the photo lives as BYTES. The former scheme (keep the content URI)
    // was measured and refuted: the photo-picker grant disappears together with the
    // process, and after a restart the photo silently became an initial.
    var avatarPhoto by remember(name) { mutableStateOf(profileStore.avatarPhoto(name)) }
    // TASK-400: a string resource for the refusal, or null. "Too big" and "cannot read"
    // are different troubles and get different words.
    var avatarError by remember(name) { mutableStateOf<Int?>(null) }
    val photoScope = rememberCoroutineScope()
    // TASK-830: the full photo and the large one, read from their sealed
    // files off the main thread; with them the avatar opens full screen.
    var ownPhoto by remember(name) { mutableStateOf<Pair<ByteArray, ByteArray?>?>(null) }
    var viewingOwn by rememberSaveable(name) { mutableStateOf(false) }
    LaunchedEffect(name) {
        ownPhoto = withContext(Dispatchers.IO) {
            val photos = ProfilePhotoStore.of(appContext, profileStore)
            photos.photo(name)?.let { it to photos.large(name) }
        }
    }
    // TASK-402: the picked picture on the crop screen; not saveable — a
    // bitmap, and the grant to re-read it dies with the process.
    var cropping by remember(name) { mutableStateOf<Bitmap?>(null) }
    val pickPhoto = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        if (uri != null) photoScope.launch {
            // Read the picture RIGHT AWAY, while the grant is alive.
            // TASK-190: read and decode off the main thread.
            val picture = withContext(Dispatchers.IO) {
                runCatching { appContext.contentResolver.openInputStream(uri)?.use { decodeForCrop(it) } }.getOrNull()
            }
            // An honest refusal instead of a silent "nothing happened".
            if (picture == null) avatarError = R.string.profile_photo_unreadable else cropping = picture
        }
    }

    /**
     * TASK-402: «Готово» on the crop screen. One square, two encodings: the
     * micro-avatar under the wire cap (the same avatar goes to the peer,
     * `min:avatar`) and the full photo, kept on this phone for now.
     */
    fun framed(picture: Bitmap, framing: PhotoFraming) {
        cropping = null
        photoScope.launch {
            val (micro, full, large) = withContext(Dispatchers.IO) {
                // TASK-213: the ceiling is an FFI call — here, not in composition.
                val avatarCap = MinApp.from(appContext).nodeRepository.avatarMaxBytes().toInt()
                val square = framing.square
                val cut = cutSquare(picture, framing.quarterTurns, square.left, square.top, square.side)
                val micro = encodeAvatarSquare(cut, avatarCap)
                val full = if (micro is AvatarEncoding.Fits) encodeFullPhoto(cut) else null
                // TASK-830: the large photo, of the same square, opened full screen.
                val large = if (full != null) encodeLargePhoto(cut) else null
                val photos = ProfilePhotoStore.of(appContext, profileStore)
                if (full != null) {
                    photos.setPhoto(name, full.bytes)
                    photos.setLarge(name, large?.bytes)
                } else {
                    photos.remove(name)
                }
                // TASK-402: contacts of a pair pull it from the node.
                MinApp.from(appContext).setProfilePhotoAsync(name, full?.bytes, large?.bytes)
                Triple(micro, full, large)
            }
            ownPhoto = full?.let { it.bytes to large?.bytes }
            avatarError = when (micro) {
                is AvatarEncoding.Fits -> {
                    avatarPhoto = micro.bytes
                    profileStore.setAvatarPhoto(name, micro.bytes)
                    null
                }
                AvatarEncoding.Unreadable -> R.string.profile_photo_unreadable
                AvatarEncoding.TooBig -> R.string.profile_photo_too_big
            }
            if (micro is AvatarEncoding.Fits && full == null) Timber.w("TASK-402: no full photo under the ceiling")
        }
    }
    // No photo yet: straight to the picker; with one, the choice of two.
    fun openPhoto() {
        if (avatarPhoto == null) pickPhoto.launch("image/*") else showPhoto = true
    }
    val onPhoto: () -> Unit = ::openPhoto

    // TASK-833: the header is 88 dp; drawn from a version no smaller than that.
    val headerPx = with(LocalDensity.current) { HeaderAvatar.roundToPx() }
    val headerPhoto = remember(avatarPhoto, ownPhoto, headerPx) {
        OwnAvatarLook(avatarPhoto, null, null, ownPhoto?.first, ownPhoto?.second).photoFor(headerPx)
    }
    ProfileHeader(
        name = name,
        status = savedStatus,
        hueOverride = hueOverride,
        photo = headerPhoto,
        color = avatarColor,
        onPhoto = onPhoto,
        onOpen = ownPhoto?.let { { viewingOwn = true } },
    )
    SettingsGroup(label = stringResource(R.string.account_profile)) {
        SettingsRow(
            title = stringResource(R.string.account_name),
            modifier = Modifier.settingTag(Setting.NAME),
            icon = MinIcons.Person,
            trailing = Trailing.Value(name),
            onClick = { showEditName = true },
        )
        SettingsRow(
            title = stringResource(R.string.profile_status),
            modifier = Modifier.settingTag(Setting.STATUS),
            icon = MinIcons.Smile,
            trailing = Trailing.Value(savedStatus ?: stringResource(R.string.account_status_none)),
            onClick = { showStatus = true },
        )
        SettingsRow(
            title = stringResource(R.string.account_photo),
            modifier = Modifier.settingTag(Setting.PHOTO),
            icon = MinIcons.Camera,
            trailing = Trailing.Value(
                stringResource(if (avatarPhoto == null) R.string.account_photo_none else R.string.account_photo_set),
            ),
            onClick = onPhoto,
        )
        SettingsRow(
            title = stringResource(R.string.profile_avatar_color),
            modifier = Modifier.settingTag(Setting.AVATAR_COLOR),
            icon = MinIcons.Drop,
            trailing = Trailing.Chevron,
            end = { Avatar(name = name, size = 28.dp, hueOverride = hueOverride, color = avatarColor) },
            onClick = { showColorSheet = true },
        )
    }
    // Unit 16: an honest refusal, otherwise "pressed, and nothing happened".
    // TASK-400: any readable picture fits now, so this is almost always "cannot read".
    avatarError?.let { message ->
        Text(
            stringResource(message),
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(start = MinSpacing.s28, end = MinSpacing.s28, top = MinSpacing.s8),
        )
    }

    if (showEditName) {
        // FT-4: successful rename → close the dialog and reset the state.
        LaunchedEffect(renameState) {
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
    if (showStatus) {
        StatusDialog(
            saved = savedStatus.orEmpty(),
            onSave = { trimmed ->
                profileStore.setStatusText(name, trimmed)
                savedStatus = trimmed.ifEmpty { null }
                // MSGR-PROFILE: immediately push the status to the live node →
                // the next announce carries it to peers (no restart needed).
                MinApp.from(appContext).setProfileStatusAsync(trimmed)
                showStatus = false
            },
            onDismiss = { showStatus = false },
        )
    }
    if (showPhoto) {
        PhotoDialog(
            onPick = {
                showPhoto = false
                pickPhoto.launch("image/*")
            },
            onRemove = {
                showPhoto = false
                avatarPhoto = null
                profileStore.setAvatarPhoto(name, null)
                // TASK-402: the full photo goes with the micro one.
                photoScope.launch { withContext(Dispatchers.IO) { ProfilePhotoStore.of(appContext, profileStore).remove(name) } }
                ownPhoto = null
                MinApp.from(appContext).setProfilePhotoAsync(name, null, null)
            },
            onDismiss = { showPhoto = false },
        )
    }
    cropping?.let { picture ->
        PhotoCropDialog(picture, onDone = { framed(picture, it) }, onCancel = { cropping = null })
    }
    val own = ownPhoto
    if (viewingOwn && own != null) {
        ProfilePhotoViewerDialog(
            name,
            photo = own.first,
            large = own.second,
            onClose = { viewingOwn = false },
            onChange = {
                viewingOwn = false
                showPhoto = true
            },
        )
    }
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
}

/** Avatar with the camera mark (it opens the photo), the name and the status under it. */
@Composable
private fun ProfileHeader(
    name: String,
    status: String?,
    hueOverride: Int?,
    photo: ByteArray?,
    color: AvatarColor?,
    onPhoto: () -> Unit,
    onOpen: (() -> Unit)? = null,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        // TASK-830: with a full photo the avatar opens it, as in Telegram;
        // changing it is the viewer's camera, and the «Фото профиля» row.
        val photoLabel = stringResource(if (onOpen != null) R.string.profile_photo_open else R.string.account_photo)
        // The camera mark sits on the avatar's lower right edge, inside its box.
        Box(modifier = Modifier.size(HeaderAvatar + CameraOverhang)) {
            Box(
                modifier = Modifier
                    .clip(CircleShape)
                    .clickable(role = Role.Button, onClickLabel = photoLabel, onClick = onOpen ?: onPhoto),
            ) {
                Avatar(name = name, size = HeaderAvatar, hueOverride = hueOverride, photo = photo, color = color)
            }
            Box(
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .size(CameraBadge)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.surface)
                    .border(1.dp, MaterialTheme.minColors.border, CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(MinIcons.Camera, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
            }
        }
        Text(
            name,
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = MinSpacing.s8),
        )
        Text(
            status ?: stringResource(R.string.account_status_no_line),
            color = if (status == null) MaterialTheme.minColors.text3 else MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
    }
}

private val HeaderAvatar = 88.dp
private val CameraBadge = 30.dp

// How far the camera mark reaches past the avatar's edge.
private val CameraOverhang = 4.dp

/**
 * The recovery rows, each with its state: whether the phrase was checked
 * (TASK-561), whether an account password is set; both re-read on resume —
 * they change on the screens these rows open.
 */
@Composable
private fun RecoveryGroup(onOpenPhrase: () -> Unit, onOpenPassword: () -> Unit, onOpenBackup: () -> Unit) {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val flag = remember { PhraseCheckFlag(app.prefs) }
    var pending by remember { mutableStateOf(flag.pending) }
    var passwordSet by remember { mutableStateOf(app.recoverySession.isSet()) }
    LifecycleResumeEffect(Unit) {
        pending = flag.pending
        passwordSet = app.recoverySession.isSet()
        onPauseOrDispose {}
    }
    SettingsGroup(label = stringResource(R.string.account_recovery), footer = stringResource(R.string.account_recovery_footer)) {
        SettingsRow(
            title = stringResource(R.string.id_backup_phrase),
            modifier = Modifier.settingTag(Setting.PHRASE_ENTRY),
            subtitle = stringResource(if (pending) R.string.account_phrase_unchecked else R.string.account_phrase_checked),
            subtitleColor = if (pending) MaterialTheme.minColors.warn else MaterialTheme.minColors.okInk,
            icon = MinIcons.Words,
            trailing = Trailing.Chevron,
            onClick = onOpenPhrase,
        )
        SettingsRow(
            title = stringResource(R.string.s_recovery),
            modifier = Modifier.settingTag(Setting.PASSWORD_ENTRY),
            subtitle = stringResource(if (passwordSet) R.string.account_password_set else R.string.account_password_unset),
            icon = MinIcons.Key,
            trailing = Trailing.Chevron,
            onClick = onOpenPassword,
        )
        SettingsRow(
            title = stringResource(R.string.s_backup),
            modifier = Modifier.settingTag(Setting.BACKUP_ENTRY),
            subtitle = stringResource(R.string.s_backup_sub),
            icon = MinIcons.Archive,
            trailing = Trailing.Chevron,
            onClick = onOpenBackup,
        )
    }
}

/**
 * TASK-674 (1.1): the status is edited in a dialog with "Save", so it is
 * clear when it applies (it was a field in the middle of the screen).
 */
@Composable
private fun StatusDialog(saved: String, onSave: (String) -> Unit, onDismiss: () -> Unit) {
    var draft by remember { mutableStateOf(saved) }
    MinDialog(
        onDismissRequest = onDismiss,
        discardGuard = draft.trim() != saved,
        title = { Text(stringResource(R.string.profile_status)) },
        text = {
            MinTextField(
                value = draft,
                onValueChange = { draft = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                placeholder = { Text(stringResource(R.string.profile_status_hint)) },
            )
        },
        confirmButton = {
            DialogPrimaryButton(onClick = { onSave(draft.trim()) }) { Text(stringResource(R.string.id_save)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        },
    )
}

/** "Profile photo" with a photo set: choose another or remove it. */
@Composable
private fun PhotoDialog(onPick: () -> Unit, onRemove: () -> Unit, onDismiss: () -> Unit) {
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.account_photo)) },
        confirmButton = {
            DialogPrimaryButton(onClick = onPick) { Text(stringResource(R.string.profile_set_photo)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onRemove) { Text(stringResource(R.string.profile_clear_photo)) }
        },
    )
}

/**
 * FT-4: change of the profile name (see [IdentityViewModel.renameProfile]).
 * On [RenameUi.Blocked] we say that the name could not be changed — we do not imitate a
 * successful save.
 */
@Composable
internal fun EditNameDialog(
    currentName: String,
    renameState: RenameUi,
    onSave: (String) -> Unit,
    onDismiss: () -> Unit,
    nameRule: (String) -> NameRefusal? = ::identityNameRefusal,
) {
    var draft by rememberSaveable { mutableStateOf(currentName) }
    var tried by rememberSaveable { mutableStateOf(false) }
    val trimmed = draft.trim()
    // TASK-731: why the core would refuse the new name, said while it is typed.
    // The current name is not a new one: an earlier build may have taken it.
    val refusal = rememberNameRefusal(draft, nameRule).takeUnless { trimmed == currentName }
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
                MinTextField(
                    value = draft,
                    onValueChange = { draft = it.takeWithoutSplitting(64) },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    enabled = !saving,
                    label = { Text(stringResource(R.string.onb_name_label)) },
                    placeholder = { Text(stringResource(R.string.id_name_hint)) },
                    isError = nameMissing || refusal != null,
                    supportingText = when {
                        nameMissing -> {
                            { Text(stringResource(R.string.form_name_required)) }
                        }
                        // TASK-731: why the core refuses the new name, before «Save».
                        refusal != null -> {
                            {
                                Text(
                                    nameRefusalText(refusal),
                                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                                )
                            }
                        }
                        else -> null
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
                        // Said at the field already; the press saves nothing.
                        refusal != null -> Unit
                        else -> onSave(trimmed)
                    }
                },
            ) {
                Text(stringResource(if (saving) R.string.form_saving else R.string.id_save))
            }
        },
        dismissButton = {
            DialogGhostButton(enabled = !saving, onClick = onDismiss) {
                Text(stringResource(R.string.cancel))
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

/**
 * TASK-563 / TASK-720: "Delete all data", red, in the group of "Log out"
 * (decided 2026-12-13: by logging out, not on the first screen of Settings).
 * It erases only after [WipeAllDialog]; a refusal from the system is
 * said in place. A test hands in a counter as [wipeAll].
 */
@Composable
internal fun DeleteAllDataRow(
    modifier: Modifier = Modifier,
    wipeAll: (Context, Boolean) -> Boolean = ::wipeAllData,
    clearDownloads: (Context) -> Boolean = ::clearDownloadsFolder,
) {
    val ctx = LocalContext.current
    var asking by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf(false) }
    Column(modifier = modifier) {
        SettingsRow(
            title = stringResource(R.string.s_delete_all),
            icon = MinIcons.Trash,
            titleColor = MaterialTheme.colorScheme.error,
            iconTint = MaterialTheme.colorScheme.error,
            onClick = { asking = true },
        )
        if (failed) {
            Text(
                stringResource(R.string.wipe_all_failed),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(start = SettingsTextInset, end = MinSpacing.s16, bottom = MinSpacing.s12),
            )
        }
    }
    if (asking) {
        WipeAllDialog(
            onConfirm = { eraseDownloads ->
                asking = false
                failed = !wipeAll(ctx, eraseDownloads)
            },
            onDismiss = { asking = false },
            clearDownloads = clearDownloads,
        )
    }
}
