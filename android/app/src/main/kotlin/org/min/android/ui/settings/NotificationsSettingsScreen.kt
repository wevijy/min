// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import org.min.android.MinApp
import org.min.android.R
import org.min.android.security.AppLockVault
import org.min.android.service.NotificationContent
import org.min.android.service.autostartIntent
import org.min.android.service.isBatteryExempt
import org.min.android.service.openAutostart
import org.min.android.service.openBatteryExemptionRequest
import org.min.android.ui.components.InfoCard
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinLogo
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsGroupLabel
import org.min.android.ui.components.SettingsIconSize
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.TonalButton
import org.min.android.ui.components.Trailing
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors

/**
 * TASK-674 (4.1, a new section): what a notification shows, and what decides
 * whether a message arrives while Min is in the background — moved here from
 * Privacy (content, background delivery and sending) and Network (battery,
 * autostart). The answer to one question: "why did the message come late,
 * and what does the shade show".
 */
@Composable
fun NotificationsSettingsScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    var level by remember { mutableStateOf(app.notificationContent) }
    val lockOn = remember { AppLockVault.real(app.prefs).isEnabled() }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.s_notifications), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            NotificationContentChoices(
                selected = level,
                lockOn = lockOn,
                modifier = Modifier.settingTag(Setting.NOTIFICATION_CONTENT),
            ) {
                app.notificationContent = it
                level = it
            }
            BackgroundMessagesGroup()
            Spacer(Modifier.height(MinSpacing.s24))
        }
    }
}

/**
 * TASK-428, TASK-674 (decision 2): the two levels, each shown as the
 * notification it gives rather than described. The text of a message is
 * never in a notification; the app lock forces "No name", and the footer
 * says which rule holds now.
 */
@Composable
internal fun NotificationContentChoices(
    selected: NotificationContent,
    lockOn: Boolean,
    modifier: Modifier = Modifier,
    onSelect: (NotificationContent) -> Unit,
) {
    // With the lock on, what it overrides is said inside the card, in plain
    // view; with it off, the rule is the footer's last sentence.
    val footer = if (lockOn) {
        stringResource(R.string.notif_content_footer)
    } else {
        stringResource(R.string.notif_content_footer) + " " + stringResource(R.string.notif_content_lock_rule)
    }
    SettingsGroup(modifier = modifier, label = stringResource(R.string.notif_content_label), footer = footer, dividerInset = MinSpacing.s16) {
        Column(modifier = Modifier.selectableGroup()) {
            ContentOption(
                title = stringResource(R.string.notif_content_name),
                previewTitle = stringResource(R.string.notif_preview_sender),
                active = selected == NotificationContent.NAME,
            ) { onSelect(NotificationContent.NAME) }
            ContentOption(
                title = stringResource(R.string.notif_content_none),
                previewTitle = stringResource(R.string.app_name),
                active = selected == NotificationContent.NOTHING,
            ) { onSelect(NotificationContent.NOTHING) }
        }
        if (lockOn) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
                horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
            ) {
                Icon(MinIcons.Lock, null, tint = MaterialTheme.minColors.warn, modifier = Modifier.size(LockNoteIcon))
                Text(
                    stringResource(R.string.notif_content_lock_note),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }
}

private val LockNoteIcon = 16.dp

/** One level: a radio, its name and the notification it gives. */
@Composable
private fun ContentOption(title: String, previewTitle: String, active: Boolean, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .selectable(selected = active, role = Role.RadioButton, onClick = onClick)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        // TASK-719 (design audit #44): the gap of a settings row, so the text
        // starts in the column of the rows around it.
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16),
    ) {
        RadioButton(selected = active, onClick = null, modifier = Modifier.size(SettingsIconSize))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.labelLarge)
            NotificationPreview(previewTitle)
        }
    }
}

/** A drawing of the notification a level gives: the app, the title, "New message". */
@Composable
private fun NotificationPreview(title: String) {
    Row(
        modifier = Modifier
            .padding(top = MinSpacing.s8)
            .fillMaxWidth()
            .clip(MinShapes.card)
            .background(MaterialTheme.minColors.surface2)
            .border(1.dp, MaterialTheme.minColors.border, MinShapes.card)
            .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s8),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        Box(
            modifier = Modifier.size(PreviewLogo).clip(CircleShape).background(MaterialTheme.colorScheme.background),
            contentAlignment = Alignment.Center,
        ) { MinLogo(size = PreviewLogo) }
        Column {
            Text(stringResource(R.string.notif_preview_app), color = MaterialTheme.minColors.text3, style = MaterialTheme.typography.labelMedium)
            Text(title, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.titleSmall)
            Text(stringResource(R.string.notif_new_message), color = MaterialTheme.minColors.text2, style = MaterialTheme.typography.bodySmall)
        }
    }
}

/** Size of the app mark in a [NotificationPreview], as the shade's small icon. */
private val PreviewLogo = 20.dp

/**
 * Messages in the background: the battery question (a card with one button
 * while the system may put Min to sleep, TASK-451/578, re-read when the
 * system window closes), receiving and sending in the background, and the
 * Xiaomi autostart where the phone has one.
 */
@Composable
private fun BackgroundMessagesGroup() {
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }
    val exempt = rememberReread { isBatteryExempt(ctx) }
    val autostart = remember { autostartIntent(ctx) != null }
    // FT-net4 bug-2/7: "Delivery in background" (default ON).
    var bgDelivery by remember { mutableStateOf(app.backgroundDelivery) }
    // MSGR-DELIVERY: "Resend in background" (outgoing).
    var bgResend by remember { mutableStateOf(app.backgroundResend) }
    BackgroundMessagesRows(
        exempt = exempt,
        autostart = autostart,
        delivery = bgDelivery,
        resend = bgResend,
        onAskExemption = { openBatteryExemptionRequest(ctx) },
        onOpenAutostart = { openAutostart(ctx) },
        onDelivery = { on ->
            // FT-net4 bug-2/7: persist + push it into the live node at once.
            app.backgroundDelivery = on
            app.setBackgroundDeliveryAsync(on)
            bgDelivery = on
        },
        onResend = { on ->
            // MSGR-DELIVERY: a mirror of "Delivery in background" for outgoing.
            app.backgroundResend = on
            app.setBackgroundResendAsync(on)
            bgResend = on
        },
    )
}

@Composable
private fun BackgroundMessagesRows(
    exempt: Boolean,
    autostart: Boolean,
    delivery: Boolean,
    resend: Boolean,
    onAskExemption: () -> Unit,
    onOpenAutostart: () -> Unit,
    onDelivery: (Boolean) -> Unit,
    onResend: (Boolean) -> Unit,
) {
    SettingsGroup(label = stringResource(R.string.notif_bg_label)) {
        if (exempt) {
            SettingsRow(
                title = stringResource(R.string.net_background_label),
                modifier = Modifier.settingTag(Setting.BATTERY),
                icon = MinIcons.Battery,
                trailing = Trailing.Value(stringResource(R.string.net_battery_allowed), opens = false),
            )
        } else {
            BatteryCard(modifier = Modifier.settingTag(Setting.BATTERY), onAllow = onAskExemption)
        }
        SettingsRow(
            title = stringResource(R.string.s_bg_delivery),
            modifier = Modifier.settingTag(Setting.BACKGROUND_DELIVERY),
            subtitle = stringResource(R.string.s_bg_delivery_short),
            icon = MinIcons.Inbox,
            trailing = Trailing.Switch(delivery),
            info = InfoCard(MinIcons.Inbox, R.string.s_bg_delivery, listOf(R.string.s_bg_delivery_sub)),
            onToggle = onDelivery,
        )
        SettingsRow(
            title = stringResource(R.string.s_bg_resend),
            modifier = Modifier.settingTag(Setting.BACKGROUND_RESEND),
            subtitle = stringResource(R.string.s_bg_resend_short),
            icon = MinIcons.Send,
            trailing = Trailing.Switch(resend),
            info = InfoCard(MinIcons.Send, R.string.s_bg_resend, listOf(R.string.s_bg_resend_sub)),
            onToggle = onResend,
        )
        if (autostart) {
            SettingsRow(
                title = stringResource(R.string.net_autostart_title),
                modifier = Modifier.settingTag(Setting.AUTOSTART),
                subtitle = stringResource(R.string.net_autostart_sub),
                icon = MinIcons.Power,
                trailing = Trailing.Chevron,
                info = InfoCard(MinIcons.Power, R.string.net_autostart_title, listOf(R.string.net_autostart_info)),
                onClick = onOpenAutostart,
            )
        }
    }
}

/** TASK-674 (decision 6, no alarm): the system may put Min to sleep — what that costs, and one button. */
@Composable
private fun BatteryCard(modifier: Modifier = Modifier, onAllow: () -> Unit) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = MinDimens.touchTarget)
            .padding(MinSpacing.s16),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16)) {
            Icon(MinIcons.Battery, null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(SettingsIconSize))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    stringResource(R.string.net_battery_card_title),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.labelLarge,
                )
                Text(
                    stringResource(R.string.net_battery_card_body),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = MinSpacing.s2),
                )
            }
        }
        TonalButton(
            stringResource(R.string.net_battery_allow),
            onAllow,
            wide = true,
            modifier = Modifier.padding(top = MinSpacing.s12),
        )
    }
}

@MinPreviews
@Composable
private fun NotificationsPreview() {
    MinPreviewSurface {
        Column {
            NotificationContentChoices(selected = NotificationContent.NOTHING, lockOn = false) {}
            BackgroundMessagesRows(
                exempt = false,
                autostart = true,
                delivery = true,
                resend = true,
                onAskExemption = {},
                onOpenAutostart = {},
                onDelivery = {},
                onResend = {},
            )
            SettingsGroupLabel("exempt")
            BackgroundMessagesRows(
                exempt = true,
                autostart = false,
                delivery = false,
                resend = true,
                onAskExemption = {},
                onOpenAutostart = {},
                onDelivery = {},
                onResend = {},
            )
        }
    }
}
