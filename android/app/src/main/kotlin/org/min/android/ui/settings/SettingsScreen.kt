// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.background
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.lifecycle.compose.LifecycleResumeEffect
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import android.content.Context
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import org.min.android.ui.onboarding.PhraseCheckFlag
import org.min.android.MinApp
import org.min.android.R
import org.min.android.recovery.wipeAllData
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.service.MinNotifications
import org.min.android.store.OwnAvatarLook
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

@Composable
fun SettingsScreen(
    onOpenIdentity: () -> Unit,
    onOpenNet: () -> Unit,
    onOpenPrivacy: () -> Unit,
    onOpenInterface: () -> Unit,
    onOpenData: () -> Unit,
    onOpenRecoveryBackup: () -> Unit,
    onOpenAbout: () -> Unit,
    /** TASK-563: the eraser; a test hands in a counter instead of the real one. */
    wipeAll: (Context) -> Boolean = ::wipeAllData,
    /** TASK-656: the height of the tab bar the pager floats over this screen. */
    barHeight: Dp = 0.dp,
) {
    val ctx = LocalContext.current
    val name = MinApp.from(ctx).activeIdentity ?: "—"
    // Unit 16 / TASK-394: my own avatar — photo, hue and colour, read whenever the
    // screen enters composition, so it comes back from Account already changed.
    // TASK-213: it lives in sealed prefs — unsealing is a Keystore call, so it is
    // read off the main thread.
    val myAvatar by produceState<OwnAvatarLook?>(null, name) {
        value = withContext(Dispatchers.IO) { MinApp.from(ctx).myAvatar() }
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        Text(
            stringResource(R.string.settings_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.displaySmall,
            modifier = Modifier.padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s8, bottom = MinSpacing.s20),
        )
        // TASK-453: wrapped subtitles make the hub taller than a 360 dp screen
        // at font 1.3; it scrolls, so the last rows stay reachable.
        Column(modifier = Modifier.weight(1f).verticalScroll(rememberScrollState())) {
            SettingsProfileHeader(name = name, own = myAvatar, onClick = onOpenIdentity)
            NotificationsOffRow()
            PhraseCheckReminderRow(onOpen = onOpenRecoveryBackup)
            Column(modifier = Modifier.padding(top = MinSpacing.s12).background(MaterialTheme.colorScheme.surface)) {
                SettingsRow(MinIcons.Sliders, MaterialTheme.minColors.ok, R.string.s_net, R.string.s_net_sub, onOpenNet)
                SettingsRow(MinIcons.Shield, MaterialTheme.colorScheme.primary, R.string.s_privacy, R.string.s_privacy_sub, onOpenPrivacy)
                SettingsRow(MinIcons.Eye, MaterialTheme.minColors.accent, R.string.s_interface, R.string.s_interface_sub, onOpenInterface)
                SettingsRow(MinIcons.File, MaterialTheme.minColors.ok, R.string.s_data, R.string.s_data_sub, onOpenData)
                SettingsRow(
                    MinIcons.Copy,
                    MaterialTheme.colorScheme.primary,
                    R.string.s_recovery_backup,
                    R.string.s_recovery_backup_sub,
                    onOpenRecoveryBackup,
                )
                SettingsRow(MinIcons.Info, MaterialTheme.minColors.text2, R.string.s_about, R.string.s_about_sub, onOpenAbout)
            }
            DeleteAllDataRow(wipeAll)
        }
        Spacer(Modifier.height(barHeight))
    }
}

/**
 * TASK-428: while Min may not post notifications (permission refused, app or
 * messages channel switched off) new messages arrive unseen, and nothing in
 * the app said so. The row leads to the system screen that turns them on;
 * it is re-read on every resume, so it goes once they are back.
 */
@Composable
private fun NotificationsOffRow() {
    val ctx = LocalContext.current
    var blocked by remember { mutableStateOf(MinNotifications.messagesBlocked(ctx)) }
    LifecycleResumeEffect(Unit) {
        blocked = MinNotifications.messagesBlocked(ctx)
        onPauseOrDispose {}
    }
    if (!blocked) return
    Column(modifier = Modifier.padding(top = MinSpacing.s12).background(MaterialTheme.colorScheme.surface)) {
        SettingsRow(MinIcons.BellOff, MaterialTheme.minColors.warn, R.string.s_notif_off, R.string.s_notif_off_sub) {
            ctx.startActivity(MinNotifications.settingsIntent(ctx))
        }
    }
}

/**
 * TASK-561: the phrase check was put off (or onboarding was left before it),
 * so the reminder stays here until a check passes. Re-read on every resume:
 * the check is passed on the backup screen this row leads to.
 */
@Composable
internal fun PhraseCheckReminderRow(onOpen: () -> Unit) {
    val ctx = LocalContext.current
    val flag = remember { PhraseCheckFlag(MinApp.from(ctx).prefs) }
    var pending by remember { mutableStateOf(flag.pending) }
    LifecycleResumeEffect(Unit) {
        pending = flag.pending
        onPauseOrDispose {}
    }
    if (!pending) return
    Column(modifier = Modifier.padding(top = MinSpacing.s12).background(MaterialTheme.colorScheme.surface)) {
        SettingsRow(MinIcons.Warning, MaterialTheme.minColors.warn, R.string.phrase_check_reminder, R.string.phrase_check_reminder_sub, onOpen)
    }
}

/** Test tag of the own avatar in [SettingsProfileHeader]. */
internal const val OWN_AVATAR_TAG = "settings-own-avatar"

/**
 * The profile row on top of Settings: own avatar, name, what is behind it,
 * chevron. The only way into Account (decided 2026-12-07: a second "Account &
 * identity" row did the same, as Telegram has one).
 */
@Composable
internal fun SettingsProfileHeader(name: String, own: OwnAvatarLook?, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .clickable(onClick = onClick)
            .padding(MinSpacing.s16),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16),
    ) {
        Box(modifier = Modifier.testTag(OWN_AVATAR_TAG)) {
            Avatar(name = name, size = 56.dp, hueOverride = own?.hueOverride, photo = own?.photo, color = own?.color)
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                name,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.titleLarge,
            )
            Text(
                stringResource(R.string.s_account_sub),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = MinSpacing.s2),
            )
        }
        Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3)
    }
}

@Composable
private fun SettingsRow(icon: ImageVector, tile: Color, title: Int, sub: Int, onClick: () -> Unit) {
    MinRow(
        title = stringResource(title),
        subtitle = stringResource(sub),
        onClick = onClick,
        left = {
            Box(
                modifier = Modifier
                    .size(MinDimens.rowTile)
                    .clip(MinShapes.rowTile)
                    .background(tile.copy(alpha = 0.15f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, null, tint = tile, modifier = Modifier.size(20.dp))
            }
        },
        right = { Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3) },
    )
}

/**
 * TASK-563 (layout approved by the decided 2026-11-02): "Delete all data" at
 * the bottom of the hub, a group of its own, red text and no tile. It
 * erases only after [ConfirmStopDialog]; a refusal from the system is said
 * in place.
 */
@Composable
private fun DeleteAllDataRow(wipeAll: (Context) -> Boolean) {
    val ctx = LocalContext.current
    var asking by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf(false) }
    Column(modifier = Modifier.padding(top = MinSpacing.s24, bottom = MinSpacing.s16).background(MaterialTheme.colorScheme.surface)) {
        Text(
            stringResource(R.string.s_delete_all),
            color = MaterialTheme.colorScheme.error,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = MinDimens.touchTarget)
                .clickable(role = Role.Button) { asking = true }
                .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s16),
        )
        if (failed) {
            Text(
                stringResource(R.string.wipe_all_failed),
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(start = MinSpacing.s16, end = MinSpacing.s16, bottom = MinSpacing.s12),
            )
        }
    }
    if (asking) {
        ConfirmStopDialog(
            title = stringResource(R.string.wipe_all_title),
            body = stringResource(R.string.wipe_all_body),
            confirmLabel = stringResource(R.string.wipe_all_confirm),
            onConfirm = {
                asking = false
                failed = !wipeAll(ctx)
            },
            onDismiss = { asking = false },
        )
    }
}
