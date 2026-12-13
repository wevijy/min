// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.Context
import androidx.annotation.StringRes
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.BuildConfig
import org.min.android.MinApp
import org.min.android.R
import org.min.android.recovery.wipeAllData
import org.min.android.service.MinNotifications
import org.min.android.store.OwnAvatarLook
import org.min.android.ui.chat.humanSize
import org.min.android.ui.components.AttentionCard
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.Trailing
import org.min.android.ui.onboarding.PhraseCheckFlag
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import timber.log.Timber

/**
 * TASK-674 (0.1/0.2): the Settings tab. The profile card on top opens
 * Account (it took in "Recovery & backup"); then the sections, each with one
 * short line under it — a state where there is one (space used, version);
 * "Delete all data" last, apart. What needs attention (notifications off, a
 * recovery phrase never checked) stands as a card with one button.
 */
@Composable
fun SettingsScreen(
    onOpenIdentity: () -> Unit,
    onOpenNet: () -> Unit,
    onOpenPrivacy: () -> Unit,
    onOpenInterface: () -> Unit,
    onOpenData: () -> Unit,
    /** TASK-561/674: the reminder card's "Check" — the recovery phrase's screen. */
    onCheckPhrase: () -> Unit,
    onOpenAbout: () -> Unit,
    onOpenNotifications: () -> Unit = {},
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
            modifier = Modifier.padding(start = MinSpacing.s20, end = MinSpacing.s16, top = MinSpacing.s8, bottom = MinSpacing.s12),
        )
        // TASK-453: wrapped subtitles make the hub taller than a 360 dp screen
        // at font 1.3; it scrolls, so the last rows stay reachable.
        Column(modifier = Modifier.weight(1f).verticalScroll(rememberScrollState())) {
            SettingsProfileHeader(name = name, own = myAvatar, onClick = onOpenIdentity)
            NotificationsOffCard()
            PhraseCheckCard(onOpen = onCheckPhrase)
            SettingsGroup {
                SectionRow(
                    Modifier.settingTag(Setting.PRIVACY_ENTRY),
                    MinIcons.Shield,
                    R.string.s_privacy,
                    stringResource(R.string.s_privacy_sub),
                    onOpenPrivacy,
                )
                SectionRow(
                    Modifier.settingTag(Setting.NOTIFICATIONS_ENTRY),
                    MinIcons.Bell,
                    R.string.s_notifications,
                    stringResource(R.string.s_notifications_sub),
                    onOpenNotifications,
                )
                SectionRow(
                    Modifier.settingTag(Setting.NETWORK_ENTRY),
                    MinIcons.Mesh,
                    R.string.s_net,
                    stringResource(R.string.s_net_sub),
                    onOpenNet,
                )
                SectionRow(Modifier.settingTag(Setting.DATA_ENTRY), MinIcons.Folder, R.string.s_data, rememberDataLine(), onOpenData)
                SectionRow(
                    Modifier.settingTag(Setting.APPEARANCE_ENTRY),
                    MinIcons.Palette,
                    R.string.s_interface,
                    stringResource(R.string.s_interface_sub),
                    onOpenInterface,
                )
            }
            SettingsGroup {
                SectionRow(
                    Modifier.settingTag(Setting.ABOUT_ENTRY),
                    MinIcons.MinMark,
                    R.string.s_about,
                    stringResource(R.string.s_about_sub_version, BuildConfig.VERSION_NAME),
                    onOpenAbout,
                )
            }
            DeleteAllDataRow(wipeAll)
        }
        Spacer(Modifier.height(barHeight))
    }
}

/** One section of the hub: glyph, name, one line, chevron. */
@Composable
private fun SectionRow(modifier: Modifier, icon: ImageVector, @StringRes title: Int, sub: String, onClick: () -> Unit) {
    SettingsRow(
        title = stringResource(title),
        modifier = modifier,
        subtitle = sub,
        icon = icon,
        trailing = Trailing.Chevron,
        onClick = onClick,
    )
}

/**
 * "Data and storage" says how much the files take (0.1: a state, not a
 * table of contents); read off the main thread, the plain line until then
 * or when it cannot be read.
 */
@Composable
private fun rememberDataLine(): String {
    val ctx = LocalContext.current
    val used by produceState<Long?>(null) {
        value = withContext(Dispatchers.IO) {
            val app = MinApp.from(ctx)
            val identity = app.activeIdentity ?: return@withContext null
            runCatching { app.nodeRepository.filesUsage(identity, app.fileLimitsStore.limits).held.bytes.toLong() }
                .onFailure { Timber.w(it, "filesUsage failed") }
                .getOrNull()
        }
    }
    return used?.let { stringResource(R.string.s_data_sub_used, humanSize(ctx, it)) } ?: stringResource(R.string.s_data_sub)
}

/**
 * TASK-428: while Min may not post notifications (permission refused, app or
 * messages channel switched off) new messages arrive unseen, and nothing in
 * the app said so. The card's button leads to the system screen that turns
 * them on; it is re-read on every resume, so it goes once they are back.
 */
@Composable
private fun NotificationsOffCard() {
    val ctx = LocalContext.current
    var blocked by remember { mutableStateOf(MinNotifications.messagesBlocked(ctx)) }
    LifecycleResumeEffect(Unit) {
        blocked = MinNotifications.messagesBlocked(ctx)
        onPauseOrDispose {}
    }
    if (!blocked) return
    Box(modifier = Modifier.settingTag(Setting.NOTIFICATIONS_OFF_CARD)) {
        AttentionCard(
            icon = MinIcons.BellOff,
            title = stringResource(R.string.s_notif_off),
            body = stringResource(R.string.s_notif_off_sub),
            action = stringResource(R.string.s_notif_off_action),
        ) { ctx.startActivity(MinNotifications.settingsIntent(ctx)) }
    }
}

/**
 * TASK-561: the phrase check was put off (or onboarding was left before it),
 * so the reminder stays here until a check passes. Re-read on every resume:
 * the check is passed on the phrase's screen this card leads to.
 */
@Composable
internal fun PhraseCheckCard(onOpen: () -> Unit) {
    val ctx = LocalContext.current
    val flag = remember { PhraseCheckFlag(MinApp.from(ctx).prefs) }
    var pending by remember { mutableStateOf(flag.pending) }
    LifecycleResumeEffect(Unit) {
        pending = flag.pending
        onPauseOrDispose {}
    }
    if (!pending) return
    Box(modifier = Modifier.settingTag(Setting.PHRASE_CHECK_CARD)) {
        AttentionCard(
            icon = MinIcons.Words,
            title = stringResource(R.string.phrase_check_reminder),
            body = stringResource(R.string.phrase_check_reminder_sub),
            action = stringResource(R.string.phrase_check_action),
            onAction = onOpen,
        )
    }
}

/** Test tag of the own avatar in [SettingsProfileHeader]. */
internal const val OWN_AVATAR_TAG = "settings-own-avatar"

/**
 * The profile card on top of Settings: own avatar, name, what is behind it,
 * chevron. The only way into Account (decided 2026-12-07: a second "Account &
 * identity" row did the same, as Telegram has one).
 */
@Composable
internal fun SettingsProfileHeader(name: String, own: OwnAvatarLook?, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .settingTag(Setting.ACCOUNT_ENTRY)
            .padding(horizontal = MinSpacing.s12)
            .fillMaxWidth()
            .clip(MinShapes.card)
            .background(MaterialTheme.colorScheme.surface)
            .border(1.dp, MaterialTheme.minColors.border, MinShapes.card)
            .clickable(role = Role.Button, onClick = onClick)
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
        Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3, modifier = Modifier.size(18.dp))
    }
}

/**
 * TASK-563 (layout approved by the decided 2026-11-02): "Delete all data" at
 * the bottom of the hub, a group of its own, red text and no glyph. It
 * erases only after [ConfirmStopDialog]; a refusal from the system is said
 * in place.
 */
@Composable
private fun DeleteAllDataRow(wipeAll: (Context) -> Boolean) {
    val ctx = LocalContext.current
    var asking by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf(false) }
    Box(modifier = Modifier.padding(bottom = MinSpacing.s16)) {
        SettingsGroup {
            Column {
                Text(
                    stringResource(R.string.s_delete_all),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.labelLarge,
                    modifier = Modifier
                        .settingTag(Setting.DELETE_ALL)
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
