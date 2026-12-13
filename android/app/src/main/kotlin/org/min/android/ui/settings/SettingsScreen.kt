// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.ActivityNotFoundException

import android.content.Intent

import android.net.Uri

import android.os.Build

import android.provider.Settings

import androidx.annotation.StringRes

import androidx.compose.foundation.ScrollState

import androidx.compose.foundation.background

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

import androidx.compose.foundation.rememberScrollState

import androidx.compose.foundation.verticalScroll

import androidx.compose.material3.MaterialTheme

import androidx.compose.material3.Text

import androidx.compose.runtime.Composable

import androidx.compose.runtime.LaunchedEffect

import androidx.compose.runtime.collectAsState

import androidx.compose.runtime.derivedStateOf

import androidx.compose.runtime.getValue

import androidx.compose.runtime.mutableStateOf

import androidx.compose.runtime.produceState

import androidx.compose.runtime.remember

import androidx.compose.runtime.setValue

import androidx.compose.ui.Alignment

import androidx.compose.ui.Modifier

import androidx.compose.ui.graphics.Color

import androidx.compose.ui.graphics.graphicsLayer

import androidx.compose.ui.graphics.vector.ImageVector

import androidx.compose.ui.platform.LocalConfiguration

import androidx.compose.ui.platform.LocalContext

import androidx.compose.ui.platform.LocalDensity

import androidx.compose.ui.platform.testTag

import androidx.compose.ui.res.stringResource

import androidx.compose.ui.semantics.Role

import androidx.compose.ui.semantics.clearAndSetSemantics

import androidx.compose.ui.text.style.TextAlign

import androidx.compose.ui.text.style.TextOverflow

import androidx.compose.ui.unit.Dp

import androidx.compose.ui.unit.dp

import androidx.lifecycle.compose.LifecycleResumeEffect

import kotlinx.coroutines.Dispatchers

import kotlinx.coroutines.withContext

import org.min.android.BuildConfig

import org.min.android.MinApp

import org.min.android.R

import org.min.android.security.AppLockVault

import org.min.android.service.MinNotifications

import org.min.android.service.NodeViewModel

import org.min.android.store.OwnAvatarLook

import org.min.android.ui.chat.humanSize

import org.min.android.ui.components.AttentionCard

import org.min.android.ui.components.Avatar

import org.min.android.ui.components.MinIcons

import org.min.android.ui.components.SettingsGroup

import org.min.android.ui.components.SettingsRow

import org.min.android.ui.components.Trailing

import org.min.android.ui.onboarding.PhraseCheckFlag

import org.min.android.ui.theme.MinDimens

import org.min.android.ui.theme.MinSpacing

import org.min.android.ui.theme.minColors

import timber.log.Timber


/**
 * TASK-674, TASK-720: the Settings tab, built after Telegram's. On top the
 * profile — a large avatar, the name and one line — which shrinks into the
 * bar as the list scrolls; it is the only way into Account. Under it at most
 * one card of what needs attention, then four groups: "Account and
 * security", "Connection", "App", "Help". A row says its state at its end
 * (checked, on, connected, space used) instead of a line of contents under
 * its name; the version stands under the last group.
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
    /** TASK-720: "Phrase and backup", the app lock and the nodes — rows of the first screen now. */
    onOpenBackup: () -> Unit = {},
    onOpenAppLock: () -> Unit = {},
    onOpenNodes: () -> Unit = {},
    /** The node's state for the values of "Network" and "Nodes"; none in a test, and the rows say nothing. */
    nodeVm: NodeViewModel? = null,
    /** TASK-656: the height of the tab bar the pager floats over this screen. */
    barHeight: Dp = 0.dp,
) {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val name = app.activeIdentity ?: "—"
    // Unit 16 / TASK-394: my own avatar — photo, hue and colour, read whenever the
    // screen enters composition, so it comes back from Account already changed.
    // TASK-213: it lives in sealed prefs — unsealing is a Keystore call, so it is
    // read off the main thread.
    val myAvatar by produceState<OwnAvatarLook?>(null, name) {
        value = withContext(Dispatchers.IO) { app.myAvatar() }
    }
    // TASK-720: the line under the name — my status, when there is one.
    val status by produceState<String?>(null, name) {
        value = withContext(Dispatchers.IO) {
            runCatching { app.myStatus() }.getOrNull()
        }
    }
    val states = rememberHubStates()
    val scroll = rememberScrollState()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        Box(modifier = Modifier.weight(1f)) {
            // TASK-453: wrapped titles make the hub taller than a 360 dp screen
            // at font 1.3; it scrolls, so the last rows stay reachable.
            Column(modifier = Modifier.verticalScroll(scroll)) {
                SettingsProfileHeader(
                    name = name,
                    own = myAvatar,
                    line = status?.takeIf { it.isNotBlank() } ?: stringResource(R.string.s_account_sub),
                    shrink = rememberShrink(scroll),
                    onClick = onOpenIdentity,
                )
                // Telegram's rule: never more than one card at a time.
                if (states.notificationsBlocked) {
                    NotificationsOffCard(blocked = true)
                } else {
                    PhraseCheckCard(pending = states.phrasePending, onOpen = onCheckPhrase)
                }
                AccountGroup(states, onOpenBackup, onOpenAppLock, onOpenPrivacy)
                ConnectionGroup(nodeVm, onOpenNet, onOpenNodes)
                AppGroup(states.notificationsBlocked, onOpenNotifications, onOpenData, onOpenInterface)
                SettingsGroup(
                    label = stringResource(R.string.s_group_help),
                    footer = stringResource(R.string.s_about_sub_version, BuildConfig.VERSION_NAME),
                ) {
                    SectionRow(Modifier.settingTag(Setting.ABOUT_ENTRY), MinIcons.MinMark, R.string.s_about, onClick = onOpenAbout)
                }
                Spacer(Modifier.height(MinSpacing.s16))
            }
            CollapsedProfileBar(name = name, own = myAvatar, shown = rememberShrink(scroll))
        }
        Spacer(Modifier.height(barHeight))
    }
}

/**
 * What the hub shows of this phone's state, re-read on every resume — each
 * changes on a screen the hub opens, or in the system's settings.
 */
private class HubStates(val phrasePending: Boolean, val lockOn: Boolean, val notificationsBlocked: Boolean)

@Composable
private fun rememberHubStates(): HubStates {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val flag = remember { PhraseCheckFlag(app.prefs) }
    val vault = remember { AppLockVault.real(app.prefs) }
    fun read() = HubStates(flag.pending, vault.isEnabled(), MinNotifications.messagesBlocked(ctx))
    var states by remember { mutableStateOf(read()) }
    LifecycleResumeEffect(Unit) {
        states = read()
        onPauseOrDispose {}
    }
    return states
}

/** "Account and security": the phrase and backup, the app lock, privacy. */
@Composable
private fun AccountGroup(states: HubStates, onOpenBackup: () -> Unit, onOpenAppLock: () -> Unit, onOpenPrivacy: () -> Unit) {
    SettingsGroup(label = stringResource(R.string.s_group_account)) {
        SectionRow(
            Modifier.settingTag(Setting.BACKUP_ENTRY),
            MinIcons.Words,
            R.string.backup_title,
            value = stringResource(if (states.phrasePending) R.string.account_phrase_unchecked else R.string.account_phrase_checked),
            valueColor = if (states.phrasePending) MaterialTheme.minColors.warn else null,
            onClick = onOpenBackup,
        )
        SectionRow(
            Modifier.settingTag(Setting.APP_LOCK),
            MinIcons.Lock,
            R.string.s_applock,
            value = stringResource(if (states.lockOn) R.string.applock_state_on else R.string.applock_state_off),
            onClick = onOpenAppLock,
        )
        SectionRow(Modifier.settingTag(Setting.PRIVACY_ENTRY), MinIcons.Shield, R.string.s_privacy, onClick = onOpenPrivacy)
    }
}

/**
 * "Connection": the transports and the nodes, each with its state — which
 * radios find people, how many nodes are connected.
 */
@Composable
private fun ConnectionGroup(nodeVm: NodeViewModel?, onOpenNet: () -> Unit, onOpenNodes: () -> Unit) {
    val (netValue, nodesValue) = rememberConnectionValues(nodeVm)
    SettingsGroup(label = stringResource(R.string.s_group_connection)) {
        SectionRow(Modifier.settingTag(Setting.NETWORK_ENTRY), MinIcons.Mesh, R.string.s_net, value = netValue, onClick = onOpenNet)
        SectionRow(Modifier.settingTag(Setting.NODES_ENTRY), MinIcons.Globe, R.string.nodes_title, value = nodesValue, onClick = onOpenNodes)
    }
}

/**
 * The values of "Network" and "Nodes". Bluetooth is always on (TASK-579),
 * so the network is either both radios or Bluetooth only. A node counts as
 * connected while its TCP link is up — the same test as on "Nodes", which
 * resolves the saved hosts off the main thread.
 */
@Composable
private fun rememberConnectionValues(nodeVm: NodeViewModel?): Pair<String?, String?> {
    nodeVm ?: return null to null
    val ui by nodeVm.state.collectAsState()
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    var saved by remember { mutableStateOf(app.nodeAddresses.size) }
    LifecycleResumeEffect(Unit) {
        saved = app.nodeAddresses.size
        onPauseOrDispose {}
    }
    var linked by remember { mutableStateOf(0) }
    LaunchedEffect(ui.activeNodes, ui.peers) {
        linked = withContext(Dispatchers.IO) { linkedNodes(ui.activeNodes, ui.peers).size }
    }
    val net = stringResource(if (ui.wifiOn) R.string.s_net_value_both else R.string.s_net_value_ble)
    val nodes = when {
        linked > 0 -> stringResource(R.string.s_nodes_value_linked, linked)
        saved > 0 -> stringResource(R.string.s_nodes_value_off)
        else -> stringResource(R.string.s_nodes_value_none)
    }
    return net to nodes
}

/** "App": notifications, data and storage, appearance, language. */
@Composable
private fun AppGroup(notificationsBlocked: Boolean, onOpenNotifications: () -> Unit, onOpenData: () -> Unit, onOpenInterface: () -> Unit) {
    SettingsGroup(label = stringResource(R.string.s_group_app)) {
        SectionRow(
            Modifier.settingTag(Setting.NOTIFICATIONS_ENTRY),
            MinIcons.Bell,
            R.string.s_notifications,
            value = if (notificationsBlocked) stringResource(R.string.s_notif_value_off) else null,
            valueColor = MaterialTheme.colorScheme.error,
            onClick = onOpenNotifications,
        )
        SectionRow(Modifier.settingTag(Setting.DATA_ENTRY), MinIcons.Folder, R.string.s_data, value = rememberDataUsed(), onClick = onOpenData)
        SectionRow(Modifier.settingTag(Setting.APPEARANCE_ENTRY), MinIcons.Palette, R.string.s_interface, onClick = onOpenInterface)
        LanguageRow()
    }
}

/**
 * One section of the hub: glyph, name, and at its end the [value] with a
 * chevron, or the chevron alone. No line under the name (TASK-720: the
 * lines were a table of contents, not a state).
 */
@Composable
private fun SectionRow(
    modifier: Modifier,
    icon: ImageVector,
    @StringRes title: Int,
    value: String? = null,
    valueColor: Color? = null,
    onClick: () -> Unit,
) {
    SettingsRow(
        title = stringResource(title),
        modifier = modifier,
        icon = icon,
        trailing = value?.let { Trailing.Value(it, color = valueColor) } ?: Trailing.Chevron,
        onClick = onClick,
    )
}

/**
 * "Data and storage" says how much the files take; read off the main
 * thread, nothing until then or when it cannot be read.
 */
@Composable
private fun rememberDataUsed(): String? {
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
    return used?.let { humanSize(ctx, it) }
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

/**
 * Opens the language picker: on Android 13+ the per-app one (the app's
 * languages come from the generated locale config), below that the system
 * language settings, which the app follows. TASK-720: on the first screen,
 * as in Telegram (it was inside "Appearance").
 */
@Composable
private fun LanguageRow() {
    val ctx = LocalContext.current
    val locale = LocalConfiguration.current.locales[0]
    val current = locale.getDisplayLanguage(locale).replaceFirstChar { it.titlecase(locale) }
    SettingsRow(
        title = stringResource(R.string.iface_language),
        modifier = Modifier.settingTag(Setting.LANGUAGE),
        icon = MinIcons.Language,
        trailing = Trailing.Value(current),
        onClick = {
            val system = Intent(Settings.ACTION_LOCALE_SETTINGS)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val perApp = Intent(
                    Settings.ACTION_APP_LOCALE_SETTINGS,
                    Uri.fromParts("package", ctx.packageName, null),
                )
                // Some vendor builds drop the per-app screen; the system one stays.
                try {
                    ctx.startActivity(perApp)
                } catch (_: ActivityNotFoundException) {
                    ctx.startActivity(system)
                }
            } else {
                ctx.startActivity(system)
            }
        },
    )
}

/** Test tag of the own avatar in [SettingsProfileHeader]. */
internal const val OWN_AVATAR_TAG = "settings-own-avatar"

/** The own avatar on top of Settings, before it shrinks (Telegram's is 90 dp). */
private val HERO_AVATAR = 88.dp

/** The avatar in the bar once the profile has scrolled away. */
private val BAR_AVATAR = 32.dp

/** How far the profile scrolls before it has shrunk into the bar. */
private val SHRINK_DISTANCE = 120.dp

/** 0 with the profile in full, 1 once it has scrolled [SHRINK_DISTANCE] away. */
@Composable
private fun rememberShrink(scroll: ScrollState): Float {
    val distance = with(LocalDensity.current) { SHRINK_DISTANCE.toPx() }
    val shrink by remember(scroll, distance) {
        derivedStateOf { (scroll.value / distance).coerceIn(0f, 1f) }
    }
    return shrink
}

/**
 * TASK-720 (decided 2026-12-13: "as in Telegram"): the profile on top of
 * Settings — a large own avatar, the name, one [line] under it — with no
 * card around it. The only way into Account (decided 2026-12-07). As the list
 * scrolls ([shrink] 0 → 1) the avatar shrinks and fades towards the bar
 * above, which takes the name over.
 */
@Composable
internal fun SettingsProfileHeader(
    name: String,
    own: OwnAvatarLook?,
    onClick: () -> Unit,
    line: String = "",
    shrink: Float = 0f,
) {
    Column(
        modifier = Modifier
            .settingTag(Setting.ACCOUNT_ENTRY)
            .fillMaxWidth()
            .clickable(role = Role.Button, onClick = onClick)
            .padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s24, bottom = MinSpacing.s16),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier
                .testTag(OWN_AVATAR_TAG)
                .graphicsLayer {
                    val scale = 1f - HERO_SHRINK_SCALE * shrink
                    scaleX = scale
                    scaleY = scale
                    alpha = 1f - shrink
                    transformOrigin = androidx.compose.ui.graphics.TransformOrigin(0.5f, 0f)
                },
        ) {
            Avatar(name = name, size = HERO_AVATAR, hueOverride = own?.hueOverride, photo = own?.photo, color = own?.color)
        }
        Text(
            name,
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
            textAlign = TextAlign.Center,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(top = MinSpacing.s12),
        )
        if (line.isNotEmpty()) {
            Text(
                line,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
                textAlign = TextAlign.Center,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(top = MinSpacing.s4),
            )
        }
    }
}

/** How much smaller the avatar is once the profile has shrunk into the bar. */
private const val HERO_SHRINK_SCALE = 0.5f

/**
 * The bar the profile shrinks into: a small avatar and the name, drawn over
 * the list as it scrolls under. Only a picture of what scrolled away — the
 * profile itself stays the one way into Account, so the bar is silent for a
 * screen reader and takes no taps.
 */
@Composable
private fun CollapsedProfileBar(name: String, own: OwnAvatarLook?, shown: Float) {
    if (shown <= 0f) return
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .graphicsLayer { alpha = shown }
            .background(MaterialTheme.colorScheme.background)
            .heightIn(min = MinDimens.touchTarget + MinSpacing.s8)
            .padding(horizontal = MinSpacing.s16)
            .clearAndSetSemantics {},
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Avatar(name = name, size = BAR_AVATAR, hueOverride = own?.hueOverride, photo = own?.photo, color = own?.color)
        Text(
            name,
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.titleMedium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
