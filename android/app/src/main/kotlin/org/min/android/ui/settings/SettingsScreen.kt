// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.platform.LocalDensity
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
import org.min.android.service.MinNotifications
import org.min.android.service.TempFiles
import org.min.android.service.storageParts
import org.min.android.store.OwnAvatarLook
import org.min.android.ui.chat.humanSize
import org.min.android.ui.components.AttentionCard
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.Trailing
import org.min.android.ui.onboarding.BackupMadeFlag
import org.min.android.ui.onboarding.PhraseCheckFlag
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import timber.log.Timber

/**
 * TASK-674 (0.1/0.2), TASK-764: the Settings tab as it was before TASK-720
 * (decided 2026-12-15: "the previous layout was better"). The title on top, the
 * profile card that opens Account (it holds "Recovery & backup"), then ONE
 * card of five sections, each with one short line under it — a state where
 * there is one (space used); "About" with the version apart. What needs
 * attention (notifications off, a recovery phrase never checked) stands as
 * a card with one button, never more than one at a time (TASK-720).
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
    /** TASK-925: the card "Save a backup" — the backup screen. */
    onOpenBackup: () -> Unit = {},
    onOpenNotifications: () -> Unit = {},
    /** TASK-726: the magnifier in the title row opens the search in Settings. */
    onOpenSearch: () -> Unit = {},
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
    val states = rememberHubStates()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        HubTitle(onOpenSearch)
        // TASK-453: wrapped subtitles make the hub taller than a 360 dp screen
        // at font 1.3; it scrolls, so the last rows stay reachable.
        Column(modifier = Modifier.weight(1f).verticalScroll(rememberScrollState())) {
            SettingsProfileHeader(name = name, own = myAvatar, onClick = onOpenIdentity)
            // TASK-720, kept by TASK-764: never more than one card at a time.
            if (states.notificationsBlocked) {
                NotificationsOffCard(blocked = true)
            } else {
                PhraseCheckCard(pending = states.phrasePending, onOpen = onCheckPhrase)
                BackupCard(due = !states.phrasePending && !states.backupMade, onOpen = onOpenBackup)
            }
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
            Box(modifier = Modifier.padding(bottom = MinSpacing.s16)) {
                SettingsGroup {
                    SectionRow(
                        Modifier.settingTag(Setting.ABOUT_ENTRY),
                        MinIcons.MinMark,
                        R.string.s_about,
                        stringResource(R.string.s_about_sub_version, BuildConfig.VERSION_NAME),
                        onOpenAbout,
                    )
                }
            }
        }
        Spacer(Modifier.height(barHeight))
    }
}

/**
 * The title, and TASK-726's magnifier at its end (48 dp, as Telegram has it
 * on Android): the row is as tall as the title was, so the hub moves nothing.
 */
@Composable
private fun HubTitle(onOpenSearch: () -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(start = MinSpacing.s20, end = MinSpacing.s8, top = MinSpacing.s8, bottom = MinSpacing.s12),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            stringResource(R.string.settings_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.displaySmall,
            modifier = Modifier.weight(1f),
        )
        IconButton(onClick = onOpenSearch, modifier = Modifier.testTag(SETTINGS_SEARCH_BUTTON_TAG)) {
            Icon(MinIcons.Search, contentDescription = stringResource(R.string.settings_search_open), tint = MaterialTheme.colorScheme.onBackground)
        }
    }
}

internal const val SETTINGS_SEARCH_BUTTON_TAG = "settings_search_button"

/**
 * What the hub's attention card needs, re-read on every resume — the phrase
 * is checked on the screen the card opens, notifications are turned on in
 * the system's settings.
 */
private class HubStates(val phrasePending: Boolean, val backupMade: Boolean, val notificationsBlocked: Boolean)

@Composable
private fun rememberHubStates(): HubStates {
    val ctx = LocalContext.current
    val flag = remember { PhraseCheckFlag(MinApp.from(ctx).prefs) }
    val backup = remember { BackupMadeFlag(MinApp.from(ctx).prefs) }
    fun read() = HubStates(flag.pending, backup.made, MinNotifications.messagesBlocked(ctx))
    var states by remember { mutableStateOf(read()) }
    LifecycleResumeEffect(Unit) {
        states = read()
        onPauseOrDispose {}
    }
    return states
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
            // TASK-855: the total "Data and storage" shows on top, pictures and
            // voice notes inside messages and the cache with it.
            runCatching {
                val usage = app.nodeRepository.filesUsage(identity, app.fileLimitsStore.limits)
                storageParts(usage, TempFiles.size(app.cacheDir)).total.bytes.toLong()
            }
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
 * them on; [blocked] is re-read on every resume, so it goes once they are
 * back.
 */
@Composable
private fun NotificationsOffCard(blocked: Boolean) {
    val ctx = LocalContext.current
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
 * so the reminder stays here until a check passes. [pending] is re-read on
 * every resume: the check is passed on the phrase's screen this card leads to.
 */
@Composable
internal fun PhraseCheckCard(pending: Boolean, onOpen: () -> Unit) {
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

/** TASK-925: no backup was made yet; with the phrase alone the account does not come back. */
@Composable
internal fun BackupCard(due: Boolean, onOpen: () -> Unit) {
    if (!due) return
    Box(modifier = Modifier.settingTag(Setting.BACKUP_CARD)) {
        AttentionCard(
            icon = MinIcons.Archive,
            title = stringResource(R.string.backup_card_title),
            body = stringResource(R.string.backup_card_sub),
            action = stringResource(R.string.backup_make),
            onAction = onOpen,
        )
    }
}

/** Test tag of the own avatar in [SettingsProfileHeader]. */
internal const val OWN_AVATAR_TAG = "settings-own-avatar"

/** The own avatar's size in the Settings header. */
private val OWN_AVATAR_SIZE = 56.dp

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
        // TASK-833: drawn from a version at least as large as the avatar on screen.
        val shownPx = with(LocalDensity.current) { OWN_AVATAR_SIZE.roundToPx() }
        val photo = remember(own, shownPx) { own?.photoFor(shownPx) }
        Box(modifier = Modifier.testTag(OWN_AVATAR_TAG)) {
            Avatar(name = name, size = OWN_AVATAR_SIZE, hueOverride = own?.hueOverride, photo = photo, color = own?.color)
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
