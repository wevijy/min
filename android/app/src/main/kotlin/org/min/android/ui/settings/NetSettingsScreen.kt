// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.res.Configuration

import org.min.android.ui.theme.MinSpacing

import androidx.compose.material3.Switch

import androidx.compose.ui.tooling.preview.Preview

import kotlinx.coroutines.launch

import androidx.compose.runtime.rememberCoroutineScope

import androidx.compose.foundation.background

import androidx.compose.foundation.layout.Column

import androidx.compose.foundation.layout.Spacer

import androidx.compose.foundation.layout.fillMaxSize

import androidx.compose.foundation.layout.height

import androidx.compose.foundation.layout.padding

import androidx.compose.foundation.rememberScrollState

import androidx.compose.foundation.verticalScroll

import androidx.compose.material3.MaterialTheme

import androidx.compose.material3.Text

import androidx.compose.runtime.Composable

import androidx.compose.runtime.LaunchedEffect

import androidx.compose.runtime.collectAsState

import androidx.compose.runtime.getValue

import androidx.compose.runtime.mutableStateOf

import androidx.compose.runtime.remember

import androidx.compose.runtime.setValue

import androidx.compose.ui.Modifier

import androidx.compose.ui.platform.LocalContext

import androidx.compose.ui.res.stringResource

import androidx.compose.ui.semantics.LiveRegionMode

import androidx.compose.ui.semantics.liveRegion

import androidx.compose.ui.semantics.semantics

import kotlinx.coroutines.Dispatchers

import kotlinx.coroutines.withContext

import org.min.android.MinApp

import org.min.android.R

import org.min.android.service.NodeViewModel

import org.min.android.service.SET_TRANSPORT_ERRORS

import org.min.android.service.wifiVpnHint

import org.min.android.ui.components.BleBlockerRow

import org.min.android.ui.components.MinIcons

import org.min.android.ui.components.ScreenHeader

import org.min.android.node.RelayConditions

import org.min.android.ui.components.InfoCard

import org.min.android.ui.components.SettingsGroup

import org.min.android.ui.components.SettingsRow

import org.min.android.ui.components.Trailing

import org.min.android.ui.components.ShowsErrorsInline

import org.min.android.ui.components.rememberBleBlocker

import org.min.android.ui.components.rememberBleFix

import org.min.android.ui.theme.MinPreviewSurface

import org.min.android.ui.theme.MinPreviews


/**
 * Network: the transports (Wi-Fi, Bluetooth), the phone's help to the
 * network and the nodes — TASK-720's one list of them, back inside Network
 * (TASK-764, decision 2), as before TASK-720.
 */
@Composable
fun NetSettingsScreen(
    nodeVm: NodeViewModel,
    onBack: () -> Unit,
    /** TASK-718: a `min://node` link opened from outside, for the add dialog. */
    incomingLink: String? = null,
    /** Called once [incomingLink] is taken, so it does not open the dialog twice. */
    onIncomingLinkTaken: () -> Unit = {},
    /** TASK-878: a tap on a saved node opens its page. */
    onOpenNode: (String) -> Unit = {},
    /** TASK-877: put a node on the person's own server. */
    onOwnServer: () -> Unit = {},
) {
    val ui by nodeVm.state.collectAsState()
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }

    // TASK-435: when relay may run; applied by a power push, no node restart.
    var relayConditions by remember { mutableStateOf(app.relayConditions) }
    // TASK-666: other people's bytes over mobile data today, as the node answers.
    val meteredToday by app.relayMeteredToday.collectAsState()
    val scope = rememberCoroutineScope()

    LaunchedEffect(Unit) { nodeVm.clearError() }
    ShowsErrorsInline(SET_TRANSPORT_ERRORS)
    val bleBlocker = rememberBleBlocker(ui.bleOn)
    val bleFix = rememberBleFix()
    val vpnCovers = rememberVpnCoversApp()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.net_title), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            // ── CONNECTION ──────────────────────────────────────────────
            SettingsGroup(label = stringResource(R.string.net_transports)) {
                // TASK-579: the only transport switch in Min; its (i) names
                // what turning it off costs.
                SettingsRow(
                    title = stringResource(R.string.net_wifi_title),
                    modifier = Modifier.settingTag(Setting.WIFI),
                    subtitle = stringResource(R.string.net_wifi_sub),
                    icon = MinIcons.Wifi,
                    trailing = Trailing.Switch(ui.wifiOn),
                    info = InfoCard(MinIcons.Wifi, R.string.net_wifi_title, listOf(R.string.net_wifi_info)),
                    onToggle = { nodeVm.transport.setTransport(wifi = it, ble = ui.bleOn) },
                )
                // TASK-719 (design audit №23): the switch's failure under the
                // switch, not after every group at the end of the screen.
                ui.error?.takeIf { it in SET_TRANSPORT_ERRORS }?.let {
                    Text(
                        stringResource(it),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier
                            .padding(start = MinSpacing.s16, end = MinSpacing.s16, bottom = MinSpacing.s8)
                            .semantics { liveRegion = LiveRegionMode.Polite },
                    )
                }
                // TASK-474: a VPN over Min drops what the Wi-Fi neighbours send.
                if (wifiVpnHint(ui.wifiOn, vpnCovers)) WifiVpnHintRow(Modifier.settingTag(Setting.VPN_HINT))
                // TASK-579: Bluetooth is a condition of using Min, shown, not switched.
                // TASK-811: nothing at its end ("Always" read as "could be off").
                SettingsRow(
                    title = stringResource(R.string.net_ble_title),
                    modifier = Modifier.settingTag(Setting.BLUETOOTH),
                    subtitle = stringResource(R.string.net_ble_sub),
                    icon = MinIcons.Bluetooth,
                )
                // TASK-395: what stops the radio; the gate screen covers the
                // causes a person fixes, so here it is the rest (radio refused).
                bleBlocker?.let { BleBlockerRow(blocker = it, onFix = bleFix) }
            }

            // ── NETWORK HELP ─────────────────────────────────────────────
            SettingsGroup(label = stringResource(R.string.net_relay_label)) {
                RelayRow(relayConditions)
                RelayConditionsRows(relayConditions, meteredToday) { next ->
                    relayConditions = next
                    scope.launch { withContext(Dispatchers.IO) { app.relayConditions = next } }
                }
            }

            // ── NODES ───────────────────────────────────────────────────
            NodesGroup(
                nodeVm = nodeVm,
                incomingLink = incomingLink,
                onIncomingLinkTaken = onIncomingLinkTaken,
                onOpenNode = onOpenNode,
                onOwnServer = onOwnServer,
            )

            Spacer(Modifier.height(MinSpacing.s20))
        }
    }
}

/**
 * Unit 10: the relay row — not a transport but the phone's role in the
 * network. Decided 2026-12-07: no switch — everyone helps the network, and
 * [RelayConditionsRows] below are the limits. TASK-811 (decided 2026-12-16):
 * nothing at its end — "Always" (TASK-674) read as a state that could be
 * switched off. The line under it is the rule as it stands, the
 * explanation is in its (i).
 */
@Composable
private fun RelayRow(conditions: RelayConditions) {
    SettingsRow(
        title = stringResource(R.string.net_relay_title),
        modifier = Modifier.settingTag(Setting.RELAY),
        subtitle = stringResource(R.string.net_relay_state_battery, conditions.minBatteryPercent),
        icon = MinIcons.ViaRelay,
        info = InfoCard(MinIcons.ViaRelay, R.string.net_relay_title, listOf(R.string.net_relay_info_1, R.string.net_relay_info_2)),
    )
}

/** TASK-579/674: the connection block — Wi-Fi off by the user, Bluetooth with no switch. */
@MinPreviews
@Preview(name = "ru-light", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun ConnectionPreview() {
    MinPreviewSurface {
        Column {
            SettingsGroup(label = stringResource(R.string.net_transports)) {
                SettingsRow(
                    title = stringResource(R.string.net_wifi_title),
                    subtitle = stringResource(R.string.net_wifi_sub),
                    icon = MinIcons.Wifi,
                    trailing = Trailing.Switch(true),
                    info = InfoCard(MinIcons.Wifi, R.string.net_wifi_title, listOf(R.string.net_wifi_info)),
                    onToggle = {},
                )
                WifiVpnHintRow()
                SettingsRow(
                    title = stringResource(R.string.net_ble_title),
                    subtitle = stringResource(R.string.net_ble_sub),
                    icon = MinIcons.Bluetooth,
                )
            }
            SettingsGroup(label = stringResource(R.string.net_relay_label)) {
                RelayRow(RelayConditions())
                RelayConditionsRows(RelayConditions(), meteredToday = 0L) {}
            }
        }
    }
}
