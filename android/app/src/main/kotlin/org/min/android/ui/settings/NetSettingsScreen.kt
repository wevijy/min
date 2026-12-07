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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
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
fun NetSettingsScreen(nodeVm: NodeViewModel, onBack: () -> Unit) {
    val ui by nodeVm.state.collectAsState()
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }

    var nodes by remember { mutableStateOf(app.nodeAddresses) }
    // TASK-633 п.9: the dialog and its text outlive a rotation.
    val addNode = rememberKeptInput("add-node")
    // §3.8.2 item 4: removing a node is confirmed — the others keep the link.
    var nodeToDelete by remember { mutableStateOf<String?>(null) }
    // Unit 10: "relay other people's messages" (relay). Default ON (TASK-579).
    var relay by remember { mutableStateOf(app.relayForwarding) }
    // TASK-435: when relay may run; applied by a power push, no node restart.
    var relayConditions by remember { mutableStateOf(app.relayConditions) }
    // TASK-190: the chosen mail node is snapshot state, unsealed once off the
    // main thread; it was unsealed per row on every recomposition, and a tap
    // moved the mark only if something else happened to recompose the list.
    var propagationNode by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) {
        propagationNode = withContext(Dispatchers.IO) { app.propagationNodeHex }
    }
    val scope = rememberCoroutineScope()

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
            // ── TRANSPORTS ──────────────────────────────────────────────
            SectionLabel(stringResource(R.string.net_transports))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                // TASK-579: the only transport switch in Min, and it names
                // what turning it off costs.
                TransportRow(
                    MinIcons.Wifi,
                    "Wi-Fi",
                    sub = stringResource(R.string.net_wifi_sub),
                    on = ui.wifiOn,
                    onToggle = { nodeVm.transport.setTransport(wifi = it, ble = ui.bleOn) },
                )
                // TASK-474: a VPN over Min drops what the Wi-Fi neighbours send.
                if (wifiVpnHint(ui.wifiOn, vpnCovers)) WifiVpnHintRow()
                // TASK-579: Bluetooth is a condition of using Min, shown, not switched.
                TransportRow(
                    MinIcons.Bluetooth,
                    "Bluetooth",
                    sub = stringResource(R.string.net_ble_sub),
                    on = ui.bleOn,
                    onToggle = null,
                )
                // TASK-395: what stops the radio; the gate screen covers the
                // causes a person fixes, so here it is the rest (radio refused).
                bleBlocker?.let { BleBlockerRow(blocker = it, onFix = bleFix) }
            }

            // ── BACKGROUND WORK ─────────────────────────────────────────
            BackgroundWorkSection()

            // ── NETWORK HELP ─────────────────────────────────────────────
            SectionLabel(stringResource(R.string.net_relay_label))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                RelayRow(on = relay) { want ->
                    // Order matters: the setter rewrites config.toml, and only
                    // after that the node restarts — `start_combined` rereads the file.
                    // When the transports are off the node is stopped, there is no restart, and
                    // the setting will apply itself at the next start.
                    // TASK-190: the file is written off the main thread, and
                    // the restart still waits for it.
                    relay = want
                    scope.launch {
                        withContext(Dispatchers.IO) { app.relayForwarding = want }
                        if (ui.wifiOn || ui.bleOn || ui.tcpOn) {
                            nodeVm.transport.setTransport(wifi = ui.wifiOn, ble = ui.bleOn)
                        }
                    }
                }
                if (relay) {
                    RelayConditionsRows(relayConditions) { next ->
                        relayConditions = next
                        scope.launch { withContext(Dispatchers.IO) { app.relayConditions = next } }
                    }
                }
            }

            // ── CONNECTION NODES ────────────────────────────────────────
            SectionLabel(stringResource(R.string.net_nodes_label), count = nodes.size)
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                nodes.forEach { addr ->
                    val active = addr in ui.activeNodes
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
                    )
                }
                AddRow(stringResource(R.string.net_node_add)) { addNode.open = true }
            }

            // ── MAIL STORAGE NODES ─────────────────────────────────────
            // `PROP-ACK-MVP`: a discoverable list built from announces
            // (`NodeEvent.PropagationNodeAnnounced`), not manual hex input.
            // No automatic selection of the first element — selection only by a tap.
            SectionLabel(stringResource(R.string.net_propagation_label), count = ui.propagationNodes.size)
            // TASK-588: what a mail node is for, in place of the jargon of its old name.
            Text(
                stringResource(R.string.net_propagation_note),
                color = MaterialTheme.minColors.text3,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.fillMaxWidth().padding(start = MinSpacing.s16, end = MinSpacing.s16, bottom = MinSpacing.s8),
            )
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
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
                                // Applying the choice requires a node restart —
                                // the same path as `RelayRow` above.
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
            ui.error?.takeIf { it in SET_TRANSPORT_ERRORS }?.let {
                Text(
                    stringResource(it),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
                )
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
                    Text(stringResource(R.string.net_add_cancel))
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

/** Settings section caption; [count] on the right when given (shared by the settings screens). */
@Composable
internal fun SectionLabel(text: String, count: Int? = null) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s16, bottom = MinSpacing.s8),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text.uppercase(),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier.weight(1f),
        )
        if (count != null) {
            Text(
                count.toString(),
                color = MaterialTheme.minColors.text3,
                style = MaterialTheme.typography.labelMedium,
            )
        }
    }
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

@Composable
internal fun NodeRow(
    addr: String,
    verified: Boolean,
    active: Boolean,
    linked: Boolean,
    onConnect: () -> Unit,
    onDelete: () -> Unit,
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
    val sub = if (verified) state else "$state · ${stringResource(R.string.net_node_unverified)}"
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = ROW_MIN_HEIGHT)
            .clickable(onClick = onConnect)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s8),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        StatusDot(active = connected)
        Column(modifier = Modifier.weight(1f)) {
            Text(
                addr,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                sub,
                color = if (connected) MaterialTheme.minColors.okInk else MaterialTheme.minColors.text3,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        DeleteButton(onDelete)
    }
}


/**
 * `PROP-ACK-MVP`: one discovered propagation node. Tap selects it as the
 * node this client stores/fetches mail from (config write + node restart,
 * same path as [RelayRow]'s toggle). The badge for `enabled=false` is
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
        Text(
            "+",
            color = MaterialTheme.colorScheme.primary,
            style = MaterialTheme.typography.titleMedium,
        )
        Text(
            text,
            color = MaterialTheme.colorScheme.primary,
            style = MaterialTheme.typography.bodyLarge,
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
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.net_add_cancel)) }
        },
    )
}

/**
 * Unit 10: the relay toggle. A separate row (not a third [TransportRow]) —
 * it is not a transport but the node's role in the network, and it needs a caption: an enabled
 * relay spends battery and traffic on other people's messages.
 *
 * Its own markup, not [org.min.android.ui.components.MinRow]: that one cuts
 * the caption into ONE line with an ellipsis. The smoke test caught this — the uiautomator dump
 * showed the full text (it takes semantics, not rendering), while on screen
 * only "Your phone will forward messages…" remained of the warning,
 * i.e. exactly the price of the decision disappeared. We do not touch the `maxLines` of the shared
 * component itself: it is used on all screens, and the captions there are
 * single-line on purpose.
 *
 * There are exactly two states, and now there are two in the enum itself: the `Auto` variant was
 * removed
 * on 2026-08-23 (the promised "on charge" condition was never in the code, measurement of
 * unit 10). TASK-435: the conditions now exist, as settings under this toggle
 * ([RelayConditionsRows]), not as a third state.
 */
@Composable
private fun RelayRow(on: Boolean, onToggle: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .switchRow(on = on, onChange = onToggle)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Box(
            modifier = Modifier
                .size(MinDimens.rowTile)
                .clip(MinShapes.rowTile)
                .background(
                    if (on) {
                        MaterialTheme.colorScheme.primary.copy(alpha = 0.15f)
                    } else {
                        MaterialTheme.minColors.surface2
                    },
                ),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                MinIcons.ViaRelay,
                null,
                tint = if (on) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.minColors.text3
                },
                modifier = Modifier.size(20.dp),
            )
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                stringResource(R.string.net_relay_title),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
            )
            Text(
                stringResource(R.string.net_relay_sub),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = MinSpacing.s4),
            )
        }
        Switch(checked = on, onCheckedChange = null)
    }
}

/**
 * One transport: icon, name, what it does ([sub]) and its switch. TASK-579:
 * without [onToggle] the row only shows the transport (Bluetooth, which has
 * no switch).
 */
@Composable
private fun TransportRow(
    icon: ImageVector,
    name: String,
    sub: String,
    on: Boolean,
    onToggle: ((Boolean) -> Unit)?,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (onToggle != null) Modifier.switchRow(on = on, onChange = onToggle) else Modifier)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Box(
            modifier = Modifier
                .size(MinDimens.rowTile)
                .clip(MinShapes.rowTile)
                .background(
                    if (on) {
                        MaterialTheme.colorScheme.primary.copy(alpha = 0.15f)
                    } else {
                        MaterialTheme.minColors.surface2
                    },
                ),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                icon,
                null,
                tint = if (on) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text3,
                modifier = Modifier.size(20.dp),
            )
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                name,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
            )
            Text(
                sub,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = MinSpacing.s4),
            )
        }
        if (onToggle != null) Switch(checked = on, onCheckedChange = null)
    }
}

/** TASK-579: the transports block — Wi-Fi off by the user, Bluetooth with no switch. */
@MinPreviews
@Preview(name = "ru-light", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun TransportsWifiOffPreview() {
    MinPreviewSurface {
        Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
            TransportRow(MinIcons.Wifi, "Wi-Fi", stringResource(R.string.net_wifi_sub), on = false, onToggle = {})
            TransportRow(MinIcons.Bluetooth, "Bluetooth", stringResource(R.string.net_ble_sub), on = true, onToggle = null)
        }
    }
}

/** TASK-474: the transports block as a VPN over Min leaves it. */
@MinPreviews
@Composable
private fun TransportsWithVpnPreview() {
    MinPreviewSurface {
        Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
            TransportRow(MinIcons.Wifi, "Wi-Fi", stringResource(R.string.net_wifi_sub), on = true, onToggle = {})
            WifiVpnHintRow()
            TransportRow(MinIcons.Bluetooth, "Bluetooth", stringResource(R.string.net_ble_sub), on = true, onToggle = null)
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
