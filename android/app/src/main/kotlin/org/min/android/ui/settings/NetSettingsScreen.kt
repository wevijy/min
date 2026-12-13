// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.res.Configuration
import org.min.android.ui.theme.MinSpacing
import androidx.compose.material3.Switch
import androidx.compose.ui.tooling.preview.Preview
import kotlinx.coroutines.launch
import androidx.compose.runtime.rememberCoroutineScope
import androidx.activity.compose.rememberLauncherForActivityResult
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.foundation.selection.selectable
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import java.net.InetAddress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.ui.components.textOrEmpty
import org.min.android.ui.components.rememberKeptInput
import org.min.android.ui.components.KeptInput
import org.min.android.MinApp
import org.min.android.uri.NodeUri
import org.min.android.qr.PortraitCaptureActivity
import org.min.android.store.PropagationNodeInfo
import org.min.android.R
import org.min.android.uri.nodeDisplayName
import org.min.android.uri.nodeEndpointOf
import org.min.android.uri.nodeExpectIdOf
import org.min.android.uri.nodeIsVerified
import org.min.android.uri.endpointHostPort
import org.min.android.uri.tcpPeerIs
import org.min.android.service.NodeViewModel
import org.min.android.service.SET_TRANSPORT_ERRORS
import org.min.android.service.wifiVpnHint
import org.min.android.ui.components.BleBlockerRow
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import org.min.android.node.RelayConditions
import org.min.android.ui.components.InfoCard
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.SettingsTextInset
import org.min.android.ui.components.TonalButton
import org.min.android.ui.chat.Age
import org.min.android.ui.chat.ageOf
import org.min.android.ui.chat.ageText
import org.min.android.ui.chat.rememberMinuteClock
import org.min.android.ui.components.Trailing
import org.min.android.ui.components.ShowsErrorsInline
import org.min.android.ui.components.rememberBleBlocker
import org.min.android.ui.components.rememberBleFix
import org.min.android.ui.components.switchRow
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * Minimum height of a server or propagation-node row. A floor, not a fixed
 * size (TASK-190): at a large font the second line was cut off.
 */
private val ROW_MIN_HEIGHT = 64.dp

/**
 * Network: transports (Wi-Fi/BLE) + the list of connection nodes (TCP client to the
 * selected one) + the list of relays by priority (priority-1 → config.toml).
 */
@Composable
fun NetSettingsScreen(
    nodeVm: NodeViewModel,
    onBack: () -> Unit,
    /** TASK-718: a `min://node` link opened from outside, for the add dialog. */
    incomingLink: String? = null,
    /** Called once [incomingLink] is taken, so it does not open the dialog twice. */
    onIncomingLinkTaken: () -> Unit = {},
) {
    val ui by nodeVm.state.collectAsState()
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }

    var nodes by remember { mutableStateOf(app.nodeAddresses) }
    // TASK-633 п.9: the dialog and its text outlive a rotation.
    val addNode = rememberKeptInput("add-node")
    // TASK-718: the opened link the add dialog shows. Plain `remember`: the
    // link names a server and its key, which stay off the saved-state Bundle
    // (PlaintextUiStatePolicyTest); a rotation does not recreate MainActivity.
    var offeredLink by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(incomingLink) {
        incomingLink?.let {
            offeredLink = it
            onIncomingLinkTaken()
        }
    }
    // §3.8.2 item 4: removing a node is confirmed — the others keep the link.
    var nodeToDelete by remember { mutableStateOf<String?>(null) }
    // TASK-435: when relay may run; applied by a power push, no node restart.
    var relayConditions by remember { mutableStateOf(app.relayConditions) }
    // TASK-666: other people's bytes over mobile data today, as the node answers.
    val meteredToday by app.relayMeteredToday.collectAsState()
    // TASK-190: the chosen mail node is snapshot state, unsealed once off the
    // main thread; it was unsealed per row on every recomposition, and a tap
    // moved the mark only if something else happened to recompose the list.
    var propagationNode by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) {
        propagationNode = withContext(Dispatchers.IO) { app.propagationNodeHex }
    }
    val scope = rememberCoroutineScope()
    val now = rememberMinuteClock()

    // Several nodes can be active at once. An active node shows
    // "Connected" only while its TCP link is up; the node reports the peer as
    // a resolved `tcp://ip:port`, so the saved host is resolved off the main
    // thread and matched by address.
    var linked by remember { mutableStateOf(emptySet<String>()) }
    LaunchedEffect(ui.activeNodes, ui.peers) {
        linked = withContext(Dispatchers.IO) { linkedNodes(ui.activeNodes, ui.peers) }
    }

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
                SettingsRow(
                    title = stringResource(R.string.net_ble_title),
                    modifier = Modifier.settingTag(Setting.BLUETOOTH),
                    subtitle = stringResource(R.string.net_ble_sub),
                    icon = MinIcons.Bluetooth,
                    trailing = Trailing.Value(stringResource(R.string.settings_always), opens = false),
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

            // ── INTERNET NODES ──────────────────────────────────────────
            SettingsGroup(
                modifier = Modifier.settingTag(Setting.INTERNET_NODES),
                label = stringResource(R.string.net_nodes_label),
                count = nodes.size,
                footer = stringResource(R.string.net_nodes_footer),
                dividerInset = MinSpacing.s16,
            ) {
                nodes.forEach { addr ->
                    val active = addr in ui.activeNodes
                    // TASK-718: a node with an `id` is a mail node; its last
                    // announce is its last contact we know of.
                    val id = nodeExpectIdOf(addr)
                    val heard = id?.let { i ->
                        ui.propagationNodes.firstOrNull { it.destinationHashHex.equals(i, ignoreCase = true) }
                    }
                    NodeRow(
                        // We do not show the raw link in the list — it
                        // is unreadable; the label "from whom" matters more (§3.8.4 item 7:
                        // exactly as the signature of the giver, not as the node name).
                        addr = nodeDisplayName(addr),
                        verified = nodeIsVerified(addr),
                        active = active,
                        linked = addr in linked,
                        onConnect = {
                            if (active) {
                                nodeVm.transport.disconnect(addr)
                            } else if (nodeEndpointOf(addr) != null) {
                                // The service expands the link into `host:port`
                                // and takes `id` from it (NET-RENDEZVOUS item 3):
                                // a fail-closed check of the node on the TCP leg.
                                nodeVm.transport.connect(addr)
                            }
                        },
                        onDelete = { nodeToDelete = addr },
                        mailHere = id != null && propagationNode?.equals(id, ignoreCase = true) == true,
                        seen = heard?.let { ageOf(now - it.lastSeenMs) },
                    )
                }
                AddRow(stringResource(R.string.net_node_add)) { addNode.open = true }
            }

            // ── MAIL STORAGE NODES ─────────────────────────────────────
            // `PROP-ACK-MVP`: a discoverable list built from announces
            // (`NodeEvent.PropagationNodeAnnounced`), not manual hex input.
            // No automatic selection of the first element — selection only by a tap.
            // TASK-588: what a mail node is for, in place of the jargon of its old name.
            SettingsGroup(
                modifier = Modifier.settingTag(Setting.MAIL_NODES),
                label = stringResource(R.string.net_propagation_label),
                count = ui.propagationNodes.size,
                footer = stringResource(R.string.net_propagation_note),
                dividerInset = MinSpacing.s16,
            ) {
                if (ui.propagationNodes.isEmpty()) {
                    Text(
                        stringResource(R.string.net_propagation_empty),
                        color = MaterialTheme.minColors.text3,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.fillMaxWidth().padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s16),
                    )
                } else {
                    ui.propagationNodes.forEach { node ->
                        PropagationNodeRow(
                            node = node,
                            active = propagationNode
                                ?.equals(node.destinationHashHex, ignoreCase = true) == true,
                            onSelect = {
                                // Applying the choice requires a node restart:
                                // `start_combined` rereads config.toml.
                                propagationNode = node.destinationHashHex
                                scope.launch {
                                    withContext(Dispatchers.IO) {
                                        app.propagationNodeHex = node.destinationHashHex
                                    }
                                    if (ui.wifiOn || ui.bleOn || ui.tcpOn) {
                                        nodeVm.transport.setTransport(wifi = ui.wifiOn, ble = ui.bleOn)
                                    }
                                }
                            },
                        )
                    }
                }
            }

            // MSGR-DELIVERY (decision 2026-07-25): the "Relays" section
            // is removed. It promised more than it did: a list with priorities and
            // drag-reorder, of which the backend used only the first address,
            // and changing it without restarting the node was impossible anyway. The role of
            // the offline-message store will later be taken by ordinary min-node nodes.
            // Rust/FFI/config.toml are untouched — PC nodes are configured as
            // before, and bringing the UI back will be a pure Kotlin change.
            Spacer(Modifier.height(MinSpacing.s20))
        }
    }

    // TASK-718: an opened link — its fields and the explicit mail choice,
    // or why it adds nothing.
    when (val offer = offeredLink?.let { nodeLinkOffer(it, nodes) }) {
        is NodeLinkOffer.Add -> NodeLinkDialog(
            offer = offer,
            onDismiss = { offeredLink = null },
            onConfirm = { mailHere ->
                offeredLink = null
                scope.launch {
                    // The mail node is set before the connect restarts the
                    // node, which reads it on start.
                    mailNodeChoice(offer.link, mailHere)?.let { id ->
                        propagationNode = id
                        withContext(Dispatchers.IO) { app.propagationNodeHex = id }
                    }
                    nodes = addNode(
                        nodes = nodes,
                        entry = offer.link,
                        save = { app.nodeAddresses = it },
                        connect = nodeVm.transport::connect,
                    )
                }
            },
        )
        NodeLinkOffer.Broken, NodeLinkOffer.Known -> NodeLinkRefusal(offer) { offeredLink = null }
        null -> Unit
    }

    nodeToDelete?.let { addr ->
        MinDialog(
            onDismissRequest = { nodeToDelete = null },
            title = { Text(stringResource(R.string.net_node_delete_title)) },
            text = { Text(stringResource(R.string.net_node_delete_body)) },
            confirmButton = {
                DialogPrimaryButton(stop = true, onClick = {
                    if (addr in ui.activeNodes) nodeVm.transport.disconnect(addr)
                    nodes = nodes.filterNot { it == addr }
                    app.nodeAddresses = nodes
                    nodeToDelete = null
                }) { Text(stringResource(R.string.net_node_delete_confirm)) }
            },
            dismissButton = {
                DialogGhostButton(onClick = { nodeToDelete = null }) {
                    Text(stringResource(R.string.cancel))
                }
            },
        )
    }

    if (addNode.open) {
        val unverifiedNote = stringResource(R.string.net_node_unverified_note)
        AddDialog(
            title = stringResource(R.string.net_node_add),
            hint = stringResource(R.string.net_peer_hint),
            keyboard = KeyboardType.Uri,
            // NET-RENDEZVOUS: we accept both the `min://node?…` link (§3.8) and
            // the old `host:port`. A broken link is rejected HERE, not at
            // connection time: "added, but does not work" a person would read as
            // a bug in the app, not as a typo in the link.
            // TASK-558: the reason the node is refused, said at the field.
            refusal = {
                val v = it.trim()
                when {
                    v.isBlank() -> R.string.net_node_required
                    v in nodes -> R.string.net_node_duplicate
                    v.startsWith("min://") && NodeUri.parse(v) == null -> R.string.net_node_link_broken
                    else -> null
                }
            },
            // §3.8.2 item 2: said before the node is saved, in words that do
            // not claim the messages are exposed — they never are.
            note = { v ->
                if (v.isNotBlank() && !nodeIsVerified(v.trim())) unverifiedNote else null
            },
            scanPrompt = stringResource(R.string.net_node_scan_prompt),
            kept = addNode,
            onDismiss = { addNode.clear() },
            onConfirm = { v ->
                nodes = addNode(
                    nodes = nodes,
                    entry = v,
                    save = { app.nodeAddresses = it },
                    connect = nodeVm.transport::connect,
                )
                addNode.clear()
            },
        )
    }
}

/**
 * TASK-608: adding a node is the wish to connect to it, so the added
 * [entry] is saved and then dialled the way a tap on its row dials it.
 * Returns the saved list.
 */
internal fun addNode(
    nodes: List<String>,
    entry: String,
    save: (List<String>) -> Unit,
    connect: (String) -> Unit,
): List<String> {
    val added = entry.trim()
    val saved = nodes + added
    save(saved)
    if (nodeEndpointOf(added) != null) connect(added)
    return saved
}

/** Status dot: green = connected, grey = saved. */
@Composable
private fun StatusDot(active: Boolean) {
    Box(
        modifier = Modifier
            .size(10.dp)
            .clip(CircleShape)
            .background(if (active) MaterialTheme.minColors.ok else MaterialTheme.minColors.text3),
    )
}

/**
 * One saved server (TASK-718, design review 21–22): built on [SettingsRow],
 * its state said in words — connected or not, "mail here" when it is the
 * chosen mail node, and when it was last [seen] on contact. Connecting and
 * disconnecting is the button's job, not a tap anywhere on the row. The
 * name and state read as one focus stop; the two buttons are their own.
 */
@Composable
internal fun NodeRow(
    addr: String,
    verified: Boolean,
    active: Boolean,
    linked: Boolean,
    onConnect: () -> Unit,
    onDelete: () -> Unit,
    mailHere: Boolean = false,
    seen: Age? = null,
) {
    val isLocal = addr.substringBefore(':').let {
        it == "localhost" || it == "::1" || it.startsWith("127.")
    }
    val connected = active && linked
    val state = when {
        connected -> stringResource(R.string.net_node_connected)
        active -> stringResource(R.string.net_node_no_link)
        isLocal -> stringResource(R.string.net_node_local_saved)
        else -> stringResource(R.string.net_node_saved)
    }
    val parts = buildList {
        add(state)
        if (mailHere) add(stringResource(R.string.net_node_mail_here))
        if (!connected && seen != null) add(stringResource(R.string.net_node_seen, ageText(seen)))
        if (!verified) add(stringResource(R.string.net_node_unverified))
    }
    Column {
        SettingsRow(
            title = addr,
            modifier = Modifier.semantics(mergeDescendants = true) {},
            subtitle = parts.joinToString(" · "),
            icon = MinIcons.Globe,
            subtitleColor = if (connected) MaterialTheme.minColors.okInk else MaterialTheme.minColors.text2,
            end = { DeleteButton(onDelete) },
        )
        // Under the text, not beside it: beside it the button took the width
        // the server's name needs (render 2026-12-13, one character a line).
        TonalButton(
            text = stringResource(if (active) R.string.net_node_disconnect else R.string.net_node_connect),
            onClick = onConnect,
            modifier = Modifier.padding(start = SettingsTextInset, bottom = MinSpacing.s12),
        )
    }
}


/**
 * `PROP-ACK-MVP`: one discovered propagation node. Tap selects it as the
 * node this client stores/fetches mail from (config write + node restart).
 * The badge for `enabled=false` is
 * informational only — the node-side gate already fails closed on its own,
 * so this row never blocks the tap.
 */
@Composable
internal fun PropagationNodeRow(node: PropagationNodeInfo, active: Boolean, onSelect: () -> Unit) {
    // TASK-555: the chosen node was a green dot only — colour alone, and no
    // state for a screen reader. Now it is one of a radio group, with a check.
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = ROW_MIN_HEIGHT)
            .selectable(selected = active, role = Role.RadioButton, onClick = onSelect)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        StatusDot(active = active)
        Column(modifier = Modifier.weight(1f)) {
            Text(
                node.name.ifBlank { node.destinationHashHex.take(8) },
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (!node.enabled) {
                Text(
                    stringResource(R.string.net_propagation_disabled_badge),
                    color = MaterialTheme.minColors.text3,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
        if (active) {
            Icon(MinIcons.Check2, contentDescription = null, tint = MaterialTheme.minColors.ok, modifier = Modifier.size(18.dp))
        }
    }
}

@Composable
internal fun DeleteButton(onClick: () -> Unit) {
    val label = stringResource(R.string.net_node_delete_cd)
    Box(
        modifier = Modifier
            .size(MinDimens.touchTarget)
            .clip(CircleShape)
            .clickable(role = Role.Button, onClick = onClick)
            .semantics { contentDescription = label },
        contentAlignment = Alignment.Center,
    ) {
        Icon(MinIcons.X, contentDescription = null, tint = MaterialTheme.minColors.text3, modifier = Modifier.size(20.dp))
    }
}

@Composable
private fun AddRow(text: String, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s16),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Icon(MinIcons.Plus, null, tint = MaterialTheme.colorScheme.primary)
        Text(
            text,
            color = MaterialTheme.colorScheme.primary,
            style = MaterialTheme.typography.labelLarge,
        )
    }
}

@Composable
private fun AddDialog(
    title: String,
    hint: String,
    keyboard: KeyboardType,
    refusal: (String) -> Int?,
    note: (String) -> String?,
    scanPrompt: String,
    kept: KeptInput,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var value by kept::textOrEmpty
    // TASK-558: the button stays live; why the value is refused shows at
    // the field after a press, and stays live while it is corrected.
    var tried by remember { mutableStateOf(false) }
    val reason = refusal(value)
    // §3.8.8: `min node-link` prints the link as a QR — scanning spares
    // retyping a 64-hex pin.
    val scanLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        result.contents?.let { value = it }
    }
    MinDialog(
        onDismissRequest = onDismiss,
        discardGuard = value.isNotEmpty(),
        title = { Text(title) },
        text = {
            Column {
                OutlinedTextField(
                    value = value,
                    onValueChange = { value = it },
                    singleLine = true,
                    label = { Text(stringResource(R.string.net_node_field_label)) },
                    placeholder = { Text(hint) },
                    isError = tried && reason != null,
                    supportingText = if (tried && reason != null) {
                        { Text(stringResource(reason)) }
                    } else {
                        null
                    },
                    modifier = Modifier.fillMaxWidth(),
                    trailingIcon = {
                        IconButton(onClick = {
                            scanLauncher.launch(
                                ScanOptions()
                                    .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                                    .setBeepEnabled(false)
                                    .setCaptureActivity(PortraitCaptureActivity::class.java)
                                    .setOrientationLocked(true)
                                    .setPrompt(scanPrompt),
                            )
                        }) {
                            Icon(
                                MinIcons.Qr,
                                contentDescription = stringResource(R.string.net_node_scan),
                                tint = MaterialTheme.colorScheme.primary,
                            )
                        }
                    },
                )
                if (reason == null) {
                    note(value)?.let {
                        Spacer(Modifier.height(MinSpacing.s8))
                        Text(
                            it,
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }
        },
        confirmButton = {
            DialogPrimaryButton(
                onClick = {
                    tried = true
                    if (reason == null) onConfirm(value)
                },
            ) { Text(stringResource(R.string.net_add_confirm)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        },
    )
}

/**
 * Unit 10: the relay row — not a transport but the phone's role in the
 * network. Decided 2026-12-07: no switch — everyone helps the network, and
 * [RelayConditionsRows] below are the limits. TASK-674 (2.1/2.2): "Always"
 * at its end instead of a switch that would promise it turns off; the line
 * under it is the rule as it stands, the explanation is in its (i).
 */
@Composable
private fun RelayRow(conditions: RelayConditions) {
    SettingsRow(
        title = stringResource(R.string.net_relay_title),
        modifier = Modifier.settingTag(Setting.RELAY),
        subtitle = if (conditions.onlyWhenCharging) {
            stringResource(R.string.net_relay_state_charging)
        } else {
            stringResource(R.string.net_relay_state_battery, conditions.minBatteryPercent)
        },
        icon = MinIcons.ViaRelay,
        trailing = Trailing.Value(stringResource(R.string.settings_always), opens = false),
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
                    trailing = Trailing.Value(stringResource(R.string.settings_always), opens = false),
                )
            }
            SettingsGroup(label = stringResource(R.string.net_relay_label)) {
                RelayRow(RelayConditions())
                RelayConditionsRows(RelayConditions(), meteredToday = 0L) {}
            }
        }
    }
}

/** TASK-718: the server rows in their states — connected with mail, waiting, off. */
@MinPreviews
@Preview(name = "ru-light", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun ServerRowsPreview() {
    MinPreviewSurface {
        SettingsGroup(label = stringResource(R.string.net_nodes_label), count = 3, dividerInset = MinSpacing.s16) {
            NodeRow(
                addr = "Kolya · 203.0.113.7:4242",
                verified = true,
                active = true,
                linked = true,
                mailHere = true,
                onConnect = {},
                onDelete = {},
            )
            NodeRow(addr = "relay.example.org:4242", verified = false, active = true, linked = false, onConnect = {}, onDelete = {})
            NodeRow(
                addr = "198.51.100.9:443",
                verified = true,
                active = false,
                linked = false,
                seen = Age(3, org.min.android.ui.chat.AgeUnit.HOUR),
                onConnect = {},
                onDelete = {},
            )
        }
    }
}

/**
 * The active entries whose node is among the live TCP [peers].
 * Resolves each saved host (DNS), so it runs off the main thread; a host
 * that does not resolve is simply not linked.
 */
private fun linkedNodes(active: List<String>, peers: Set<String>): Set<String> =
    active.filterTo(mutableSetOf()) { entry ->
        val (host, port) = nodeEndpointOf(entry)?.let(::endpointHostPort) ?: return@filterTo false
        val ips = runCatching { InetAddress.getAllByName(host).toList() }.getOrNull()
            ?: return@filterTo false
        peers.any { tcpPeerIs(it, port, ips) }
    }
