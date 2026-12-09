// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.privacy

import android.os.Build
import org.min.android.ui.theme.MinSpacing
import androidx.compose.foundation.background
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.R
import org.min.android.security.AppLockVault
import org.min.android.security.ScreenSecurityPolicy
import org.min.android.security.SensitiveClipboard
import org.min.android.service.NotificationContent
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.switchRow
import org.min.android.ui.settings.SectionLabel
import org.min.android.ui.settings.SegmentRow
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * U6 FT-9: the "Privacy" hub. It collects three previously scattered settings items:
 * the app lock and the list of blocked contacts
 * (navigation into the existing screens) plus the screen-protection toggle (moved
 * as is from [SettingsScreen]). [LocalContext] here is the same
 * `MainActivity`, so `applyScreenSecurity()` resolves.
 */
@Composable
fun PrivacySettingsScreen(
    onBack: () -> Unit,
    onOpenAppLock: () -> Unit,
    onOpenBlocked: () -> Unit,
) {
    val ctx = LocalContext.current
    // SCRSEC-2: A (ask the counterparts, default ON) + B (hide my own
    // screen, default OFF) — independent toggles.
    var askNoss by remember { mutableStateOf(MinApp.from(ctx).askNoScreenshot) }
    var selfScr by remember { mutableStateOf(MinApp.from(ctx).selfScreenSecurity) }
    // TASK-576: below Android 13 the lock hides the screen whatever the toggle says.
    val lockHides = remember {
        ScreenSecurityPolicy.lockHidesScreen(
            AppLockVault.real(MinApp.from(ctx).prefs).isEnabled(),
            Build.VERSION.SDK_INT,
        )
    }
    // FT-net4 bug-2/7: "Delivery in background" (default ON).
    var bgDelivery by remember { mutableStateOf(MinApp.from(ctx).backgroundDelivery) }
    // MSGR-DELIVERY: "Resend in background" (outgoing) + "Read receipts".
    var bgResend by remember { mutableStateOf(MinApp.from(ctx).backgroundResend) }
    var readReceipts by remember { mutableStateOf(MinApp.from(ctx).sendReadReceipts) }
    val ifaceStore = remember(ctx) { MinApp.from(ctx).interfaceStore }
    // MSGR-TYPING: "Don't send typing" (unit 14) — the row next to the read-receipt toggle.
    var typingMarkers by remember { mutableStateOf(MinApp.from(ctx).sendTypingMarkers) }
    // FWD-POLICY (unit 15): "do not take my messages out of the chat" (default OFF).
    var askNoFwd by remember { mutableStateOf(MinApp.from(ctx).askNoForward) }
    // TASK-595: how long a copied message, link or phrase stays on the clipboard.
    var clipClear by remember { mutableStateOf(SensitiveClipboard.clearAfter(ctx)) }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.privacy_title), onBack = onBack)
        // TASK-190: nine rows with subtitles outgrow a landscape phone.
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            // TASK-563 (layout approved by the decided 2026-11-02): four sections —
            // the lock, what others see, notifications, blocked.
            SectionLabel(stringResource(R.string.privacy_sec_lock))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                NavRow(MinIcons.Lock, MaterialTheme.colorScheme.primary, R.string.s_applock, R.string.s_applock_sub, onOpenAppLock)
                ToggleRow(
                    MinIcons.Eye,
                    MaterialTheme.minColors.ok,
                    R.string.s_scrsec,
                    if (lockHides && !selfScr) R.string.s_scrsec_lock_sub else R.string.s_scrsec_sub,
                    selfScr,
                ) { on ->
                    // B: the local FLAG_SECURE — applied at once (the window base).
                    MinApp.from(ctx).selfScreenSecurity = on
                    (ctx as? MainActivity)?.setScreenSecure(false)
                    selfScr = on
                }
                SegmentRow(
                    title = stringResource(R.string.s_clip_clear),
                    options = listOf(
                        stringResource(R.string.s_clip_clear_30s),
                        stringResource(R.string.s_clip_clear_1m),
                    ),
                    selected = SensitiveClipboard.CLEAR_AFTER_CHOICES.indexOf(clipClear),
                    onSelect = { i ->
                        val chosen = SensitiveClipboard.CLEAR_AFTER_CHOICES[i]
                        MinApp.from(ctx).clipboardClearSeconds = chosen.seconds.toInt()
                        clipClear = chosen
                    },
                )
            }
            SectionLabel(stringResource(R.string.privacy_sec_peers))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                ToggleRow(
                    MinIcons.Shield,
                    MaterialTheme.minColors.accent,
                    R.string.s_ask_noss,
                    R.string.s_ask_noss_sub,
                    askNoss,
                ) { on ->
                    // A: persist only; the policy will reach the peer at the next
                    // opening of the chat (ChatScreen → onChatOpened → sendScreenPolicy).
                    MinApp.from(ctx).askNoScreenshot = on
                    askNoss = on
                }
                ToggleRow(
                    MinIcons.Check2,
                    MaterialTheme.minColors.accent,
                    R.string.s_read_receipts,
                    R.string.s_read_receipts_sub,
                    readReceipts,
                ) { on ->
                    // MSGR-DELIVERY: the gate sits on sending (NodeViewModel), the live
                    // node does not need notifying — we simply will not send the command.
                    MinApp.from(ctx).sendReadReceipts = on
                    readReceipts = on
                }
                // Moved here from "Interface" (decided 2026-12-09): it sits next to the
                // toggle it depends on — the marks show only while both are on.
                ToggleRow(
                    MinIcons.Check2,
                    MaterialTheme.colorScheme.primary,
                    R.string.iface_show_read,
                    R.string.iface_show_read_sub,
                    ifaceStore.showRead,
                ) { on -> ifaceStore.setShowRead(on) }
                ToggleRow(
                    MinIcons.Chat,
                    MaterialTheme.minColors.accent,
                    R.string.s_typing,
                    R.string.s_typing_sub,
                    typingMarkers,
                ) { on ->
                    // MSGR-TYPING: the send gate sits in NodeViewModel, and the display of
                    // someone else's indicator sits in ChatScreen; there is nothing to notify the node
                    // about,
                    // so we simply will not send the command.
                    MinApp.from(ctx).sendTypingMarkers = on
                    typingMarkers = on
                }
                ToggleRow(
                    MinIcons.Bookmark,
                    MaterialTheme.minColors.accent,
                    R.string.s_ask_nofwd,
                    R.string.s_ask_nofwd_sub,
                    askNoFwd,
                ) { on ->
                    // Persist only: the policy will reach the peer at the next opening of a
                    // chat, in the same package as the screenshot request (mirror of A).
                    MinApp.from(ctx).askNoForward = on
                    askNoFwd = on
                }
            }
            SectionLabel(stringResource(R.string.privacy_sec_notifications))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                ToggleRow(
                    MinIcons.Shield,
                    MaterialTheme.colorScheme.primary,
                    R.string.s_bg_delivery,
                    R.string.s_bg_delivery_sub,
                    bgDelivery,
                ) { on ->
                    // FT-net4 bug-2/7: persist + push it into the live node at once.
                    MinApp.from(ctx).backgroundDelivery = on
                    MinApp.from(ctx).setBackgroundDeliveryAsync(on)
                    bgDelivery = on
                }
                ToggleRow(
                    MinIcons.Send,
                    MaterialTheme.colorScheme.primary,
                    R.string.s_bg_resend,
                    R.string.s_bg_resend_sub,
                    bgResend,
                ) { on ->
                    // MSGR-DELIVERY: a mirror of "Delivery in background" for outgoing.
                    MinApp.from(ctx).backgroundResend = on
                    MinApp.from(ctx).setBackgroundResendAsync(on)
                    bgResend = on
                }
            }
            // TASK-428: what a missed-messages notification says.
            NotificationContentSection()
            SectionLabel(stringResource(R.string.privacy_sec_blocked))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                // TASK-190: error red only for failures; the prototype gives this row the muted tone.
                NavRow(MinIcons.Shield, MaterialTheme.minColors.text2, R.string.s_blocked, R.string.s_blocked_sub, onOpenBlocked)
            }
        }
    }
}

/**
 * TASK-428 (decision 2026-10-20): how much a missed-messages
 * notification says, as in Signal. Default "Nothing"; the app lock overrides
 * the choice, and the note says so.
 */
@Composable
private fun NotificationContentSection() {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    var level by remember { mutableStateOf(app.notificationContent) }
    val lockOn = remember { AppLockVault.real(app.prefs).isEnabled() }
    NotificationContentChoices(selected = level, lockOn = lockOn) {
        app.notificationContent = it
        level = it
    }
}

/** The three levels as one radio group; stateless, so a test drives it. */
@Composable
internal fun NotificationContentChoices(
    selected: NotificationContent,
    lockOn: Boolean,
    onSelect: (NotificationContent) -> Unit,
) {
    SectionLabel(stringResource(R.string.notif_content_label))
    Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface).selectableGroup()) {
        for ((option, title, sub) in NOTIFICATION_CONTENT_OPTIONS) {
            val active = option == selected
            MinRow(
                title = stringResource(title),
                modifier = Modifier.selectable(selected = active, role = Role.RadioButton, onClick = { onSelect(option) }),
                subtitle = stringResource(sub),
                right = {
                    if (active) Icon(MinIcons.Check1, null, tint = MaterialTheme.colorScheme.primary)
                },
            )
        }
        if (lockOn) {
            Text(
                stringResource(R.string.notif_content_lock_note),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
            )
        }
    }
}

/** The levels from the most open, with their title and example. */
private val NOTIFICATION_CONTENT_OPTIONS = listOf(
    Triple(NotificationContent.NAME_AND_TEXT, R.string.notif_content_text, R.string.notif_content_text_sub),
    Triple(NotificationContent.NAME, R.string.notif_content_name, R.string.notif_content_name_sub),
    Triple(NotificationContent.NOTHING, R.string.notif_content_none, R.string.notif_content_none_sub),
)

/** The navigation row (the same style as in [SettingsScreen]). */
@Composable
private fun NavRow(icon: androidx.compose.ui.graphics.vector.ImageVector, tint: Color, title: Int, sub: Int, onClick: () -> Unit) {
    MinRow(
        title = stringResource(title),
        subtitle = stringResource(sub),
        onClick = onClick,
        left = { RowIcon(icon, tint) },
        right = { Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3) },
    )
}

/** A toggle row with the same left-icon box. */
@Composable
private fun ToggleRow(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    tint: Color,
    title: Int,
    sub: Int,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
) {
    MinRow(
        title = stringResource(title),
        modifier = Modifier.switchRow(on = checked, onChange = onChange),
        subtitle = stringResource(sub),
        left = { RowIcon(icon, tint) },
        right = { Switch(checked = checked, onCheckedChange = null) },
    )
}

@Composable
private fun RowIcon(icon: androidx.compose.ui.graphics.vector.ImageVector, tint: Color) {
    Box(
        modifier = Modifier
            .size(MinDimens.rowTile)
            .clip(MinShapes.rowTile)
            .background(tint.copy(alpha = 0.15f)),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, null, tint = tint, modifier = Modifier.size(20.dp))
    }
}
