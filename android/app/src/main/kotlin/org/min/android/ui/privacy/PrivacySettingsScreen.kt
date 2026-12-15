// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.privacy

import android.os.Build
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.compose.LifecycleResumeEffect
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.R
import org.min.android.security.AppLockVault
import org.min.android.security.ScreenSecurityPolicy
import org.min.android.security.SensitiveClipboard
import org.min.android.ui.components.Choice
import org.min.android.ui.components.ChoiceValueRow
import org.min.android.ui.components.InfoCard
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.Trailing
import org.min.android.ui.settings.Setting
import org.min.android.ui.settings.settingTag
import org.min.android.ui.theme.MinSpacing

/**
 * U6 FT-9, TASK-674 (3.1), TASK-764: "Privacy" in its groups — what this
 * phone does (the lock, hiding the screen, the clipboard; TASK-720 had moved
 * them to "App lock"), what the people you talk to see (receipts, typing,
 * the two requests), files (TASK-715) — and the blocked list. The
 * notification rows are "Notifications". Long explanations live in the (i)
 * cards. [LocalContext] here is `MainActivity`, so `setScreenSecure()`
 * resolves.
 */
@Composable
fun PrivacySettingsScreen(
    onBack: () -> Unit,
    onOpenAppLock: () -> Unit,
    onOpenBlocked: () -> Unit,
    /** TASK-674: how many contacts are blocked, shown at the row's end. */
    blockedCount: Int = 0,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.privacy_title), onBack = onBack)
        // TASK-190: rows with subtitles outgrow a landscape phone.
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            ThisPhoneGroup(onOpenAppLock = onOpenAppLock)
            PeersGroup()
            FilesGroup()
            SettingsGroup {
                SettingsRow(
                    title = stringResource(R.string.s_blocked),
                    modifier = Modifier.settingTag(Setting.BLOCKED),
                    icon = MinIcons.Block,
                    trailing = Trailing.Value(
                        if (blockedCount == 0) stringResource(R.string.blocked_none) else blockedCount.toString(),
                    ),
                    onClick = onOpenBlocked,
                )
            }
            Spacer(Modifier.height(MinSpacing.s24))
        }
    }
}

/**
 * The lock, hiding this phone's screen (SCRSEC-2 B) and how long the
 * clipboard keeps a copy. The lock's state is re-read on resume: it changes
 * on the screen its row opens.
 */
@Composable
private fun ThisPhoneGroup(onOpenAppLock: () -> Unit) {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val vault = remember { AppLockVault.real(app.prefs) }
    var lockOn by remember { mutableStateOf(vault.isEnabled()) }
    LifecycleResumeEffect(Unit) {
        lockOn = vault.isEnabled()
        onPauseOrDispose {}
    }
    var selfScr by remember { mutableStateOf(app.selfScreenSecurity) }
    // TASK-576: below Android 13 the lock hides the screen whatever the toggle says.
    val lockHides = ScreenSecurityPolicy.lockHidesScreen(lockOn, Build.VERSION.SDK_INT)
    // TASK-595: how long a copied message, link or phrase stays on the clipboard.
    var clipClear by remember { mutableStateOf(SensitiveClipboard.clearAfter(ctx)) }
    SettingsGroup(label = stringResource(R.string.privacy_sec_lock)) {
        SettingsRow(
            title = stringResource(R.string.s_applock),
            modifier = Modifier.settingTag(Setting.APP_LOCK),
            subtitle = stringResource(if (lockOn) R.string.applock_state_on else R.string.applock_state_off),
            icon = MinIcons.Lock,
            trailing = Trailing.Chevron,
            onClick = onOpenAppLock,
        )
        SettingsRow(
            title = stringResource(R.string.s_scrsec),
            modifier = Modifier.settingTag(Setting.HIDE_SCREEN),
            subtitle = stringResource(if (lockHides && !selfScr) R.string.s_scrsec_lock_sub else R.string.s_scrsec_sub),
            icon = MinIcons.Phone,
            trailing = Trailing.Switch(selfScr),
            info = InfoCard(
                MinIcons.Phone,
                R.string.s_scrsec,
                listOf(R.string.s_scrsec_info_1, R.string.s_scrsec_info_2),
                note = R.string.s_scrsec_info_note,
            ),
            onToggle = { on ->
                // B: the local FLAG_SECURE — applied at once (the window base).
                app.selfScreenSecurity = on
                (ctx as? MainActivity)?.setScreenSecure(false)
                selfScr = on
            },
        )
        ChoiceValueRow(
            title = stringResource(R.string.s_clip_clear),
            modifier = Modifier.settingTag(Setting.CLEAR_CLIPBOARD),
            icon = MinIcons.Clipboard,
            sheetSubtitle = stringResource(R.string.s_clip_clear_sheet),
            choices = listOf(
                Choice(stringResource(R.string.s_clip_clear_30s)),
                Choice(stringResource(R.string.s_clip_clear_1m)),
            ),
            selected = SensitiveClipboard.CLEAR_AFTER_CHOICES.indexOf(clipClear),
            onSelect = { i ->
                val chosen = SensitiveClipboard.CLEAR_AFTER_CHOICES[i]
                app.clipboardClearSeconds = chosen.seconds.toInt()
                clipClear = chosen
            },
        )
    }
}

/**
 * TASK-715 (decisions 2026-12-13, 2026-12-14): a photo's metadata
 * (place, camera, time) out of what the paperclip's "File" sends; the text
 * says what goes and what stays, since nothing is said at the send. Off by
 * default: "File" goes as picked.
 */
@Composable
private fun FilesGroup() {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    var removeLocation by remember { mutableStateOf(app.stripPhotoMetadata) }
    SettingsGroup(label = stringResource(R.string.privacy_sec_files)) {
        SettingsRow(
            title = stringResource(R.string.s_remove_file_location),
            modifier = Modifier.settingTag(Setting.REMOVE_FILE_LOCATION),
            subtitle = stringResource(R.string.s_remove_file_location_sub),
            icon = MinIcons.Image,
            trailing = Trailing.Switch(removeLocation),
            onToggle = { on ->
                app.stripPhotoMetadata = on
                removeLocation = on
            },
        )
    }
}

/**
 * What the people you talk to see: read receipts with "Show read" under
 * them (it depends on them: the marks show only while both are on), typing,
 * and the two requests to their Min (SCRSEC-2 A, FWD-POLICY). TASK-674
 * (decision 7): "Ask not to…" names a request, apart from "Hide the screen".
 */
@Composable
private fun PeersGroup() {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val ifaceStore = remember(ctx) { app.interfaceStore }
    var readReceipts by remember { mutableStateOf(app.sendReadReceipts) }
    var typingMarkers by remember { mutableStateOf(app.sendTypingMarkers) }
    var askNoss by remember { mutableStateOf(app.askNoScreenshot) }
    var askNoFwd by remember { mutableStateOf(app.askNoForward) }
    SettingsGroup(label = stringResource(R.string.privacy_sec_peers)) {
        SettingsRow(
            title = stringResource(R.string.s_read_receipts),
            modifier = Modifier.settingTag(Setting.READ_RECEIPTS),
            subtitle = stringResource(R.string.s_read_receipts_sub),
            icon = MinIcons.Check2,
            trailing = Trailing.Switch(readReceipts),
            info = InfoCard(
                MinIcons.Check2,
                R.string.s_read_receipts,
                listOf(R.string.s_read_receipts_info_1, R.string.s_read_receipts_info_2),
                note = R.string.s_read_receipts_info_note,
            ),
            onToggle = { on ->
                // MSGR-DELIVERY: the gate sits on sending (NodeViewModel), the live
                // node does not need notifying — we simply will not send the command.
                app.sendReadReceipts = on
                readReceipts = on
            },
        )
        SettingsRow(
            title = stringResource(R.string.iface_show_read),
            modifier = Modifier.settingTag(Setting.SHOW_READ),
            subtitle = stringResource(R.string.iface_show_read_sub),
            trailing = Trailing.Switch(ifaceStore.showRead),
            dependent = true,
            onToggle = { ifaceStore.setShowRead(it) },
        )
        SettingsRow(
            title = stringResource(R.string.s_typing),
            modifier = Modifier.settingTag(Setting.TYPING),
            subtitle = stringResource(R.string.s_typing_sub),
            icon = MinIcons.Typing,
            trailing = Trailing.Switch(typingMarkers),
            onToggle = { on ->
                // MSGR-TYPING: the send gate sits in NodeViewModel and the display of
                // someone else's indicator in ChatScreen; nothing to tell the node.
                app.sendTypingMarkers = on
                typingMarkers = on
            },
        )
        SettingsRow(
            title = stringResource(R.string.s_ask_noss),
            modifier = Modifier.settingTag(Setting.ASK_NO_SCREENSHOTS),
            subtitle = stringResource(R.string.s_ask_noss_sub),
            icon = MinIcons.Screenshot,
            trailing = Trailing.Switch(askNoss),
            info = InfoCard(
                MinIcons.Screenshot,
                R.string.s_ask_noss,
                listOf(R.string.s_ask_noss_info_1, R.string.s_ask_noss_info_2),
                note = R.string.s_ask_noss_info_note,
            ),
            onToggle = { on ->
                // A: persist only; the policy will reach the peer at the next
                // opening of the chat (ChatScreen → onChatOpened → sendScreenPolicy).
                app.askNoScreenshot = on
                askNoss = on
            },
        )
        SettingsRow(
            title = stringResource(R.string.s_ask_nofwd),
            modifier = Modifier.settingTag(Setting.ASK_NO_FORWARD),
            subtitle = stringResource(R.string.s_ask_nofwd_sub),
            icon = MinIcons.Forward,
            trailing = Trailing.Switch(askNoFwd),
            info = InfoCard(MinIcons.Forward, R.string.s_ask_nofwd, listOf(R.string.s_ask_nofwd_info_1, R.string.s_ask_nofwd_info_2)),
            onToggle = { on ->
                // Persist only: the policy will reach the peer at the next opening of a
                // chat, in the same package as the screenshot request (mirror of A).
                app.askNoForward = on
                askNoFwd = on
            },
        )
    }
}
