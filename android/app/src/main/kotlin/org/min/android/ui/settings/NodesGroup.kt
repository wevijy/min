// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.res.Configuration
import org.min.android.ui.components.MinTextField

import org.min.android.ui.theme.MinSpacing

import androidx.compose.material3.Switch

import androidx.compose.ui.tooling.preview.Preview

import kotlinx.coroutines.launch

import androidx.compose.runtime.rememberCoroutineScope

import androidx.activity.compose.rememberLauncherForActivityResult

import androidx.compose.foundation.clickable

import androidx.compose.foundation.layout.Arrangement

import androidx.compose.foundation.layout.Box

import androidx.compose.foundation.layout.Column

import androidx.compose.foundation.layout.Row

import androidx.compose.foundation.layout.Spacer

import androidx.compose.foundation.layout.fillMaxWidth

import androidx.compose.foundation.layout.height

import androidx.compose.foundation.layout.padding

import androidx.compose.foundation.layout.size

import androidx.compose.foundation.shape.CircleShape

import androidx.compose.material3.Icon

import androidx.compose.material3.IconButton

import androidx.compose.material3.MaterialTheme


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

import androidx.compose.ui.draw.clip

import androidx.compose.ui.platform.LocalContext

import androidx.compose.ui.res.stringResource

import androidx.compose.ui.semantics.Role

import androidx.compose.ui.semantics.contentDescription

import androidx.compose.ui.semantics.semantics

import androidx.compose.ui.text.input.KeyboardType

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

import org.min.android.ui.components.DialogGhostButton

import org.min.android.ui.components.DialogPrimaryButton

import org.min.android.ui.components.MinDialog

import org.min.android.ui.components.MinIcons

import org.min.android.ui.components.SettingsGroup

import org.min.android.ui.components.SettingsRow

import org.min.android.ui.components.SettingsTextInset

import org.min.android.ui.components.TonalButton

import org.min.android.ui.chat.Age

import org.min.android.ui.chat.ageOf

import org.min.android.ui.chat.ageText

import org.min.android.ui.chat.rememberMinuteClock

import org.min.android.ui.components.Trailing

import org.min.android.ui.components.Choice

import org.min.android.ui.components.ChoiceSheet

import org.min.android.store.FileLimitsStore

import uniffi.min_ffi.FileUploadMode

import timber.log.Timber

import org.min.android.ui.theme.MinDimens

import org.min.android.ui.theme.MinPreviewSurface

import org.min.android.ui.theme.MinPreviews

import org.min.android.ui.theme.minColors


/**
 * TASK-720 (decision 4, 2026-12-13): "Nodes" — one list where there
 * were two, "Internet nodes" and "Mail nodes". A saved node is dialled by
 * its own button; one whose link names its `id` can also keep my mail, a
 * switch under it that changes at any time. A mail node heard by its
 * announce but never saved stands in the same list with that switch alone,
 * and so does the chosen one once nothing names it — the choice never
 * leaves sight. One node keeps the mail: switching another on moves it.
 * TASK-764 (decision 2, 2026-12-15): a group of "Network", not a
 * screen of its own; its dialogs come with it.
 */
@Composable
internal fun NodesGroup(
    nodeVm: NodeViewModel,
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
    // TASK-190: the chosen mail node is snapshot state, unsealed once off the
    // main thread; a tap moves the switch at once.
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

    /** My mail is kept on [id], or on no node ([id] null); the node restarts to read it. */
    fun keepMailOn(id: String?) {
        propagationNode = id
        scope.launch {
            withContext(Dispatchers.IO) { app.propagationNodeHex = id }
            // `start_combined` rereads config.toml.
            if (ui.wifiOn || ui.bleOn || ui.tcpOn) {
                nodeVm.transport.setTransport(wifi = ui.wifiOn, ble = ui.bleOn)
            }
        }
    }
    fun isChosen(id: String) = propagationNode?.equals(id, ignoreCase = true) == true

    SettingsGroup(
        modifier = Modifier.settingTag(Setting.NODES),
        label = stringResource(R.string.nodes_title),
        footer = stringResource(R.string.nodes_footer),
        dividerInset = MinSpacing.s16,
    ) {
        nodes.forEach { addr ->
            val active = addr in ui.activeNodes
            // TASK-718: a node with an `id` can keep mail; its last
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
                mailHere = id != null && isChosen(id),
                onMailHere = id?.let { i -> { on: Boolean -> keepMailOn(if (on) i else null) } },
                seen = heard?.let { ageOf(now - it.lastSeenMs) },
            )
        }
        // `PROP-ACK-MVP`: mail nodes heard by their announces
        // (`NodeEvent.PropagationNodeAnnounced`); none is chosen by
        // itself — only by its switch.
        mailOnlyNodes(nodes, ui.propagationNodes, propagationNode).forEach { node ->
            MailNodeRow(
                node = node,
                mailHere = isChosen(node.idHex),
                seen = node.lastSeenMs?.let { ageOf(now - it) },
                onMailHere = { on -> keepMailOn(if (on) node.idHex else null) },
            )
        }
        AddRow(stringResource(R.string.net_node_add)) { addNode.open = true }
        // TASK-813: how sent files go to the mail node, moved here from
        // "Data and storage → More". The store takes its defaults from the
        // core (`fileLimitsDefault`); where the core is not loaded (JVM
        // tests of this screen) the row is left out, not the screen.
        val store = remember(app) {
            runCatching { app.fileLimitsStore }.onFailure { Timber.w(it, "file limits unavailable") }.getOrNull()
        }
        if (store != null) {
            UploadModeRow(store.limits.upload) { mode ->
                store.setUpload(mode)
                app.pushFileLimitsAsync()
            }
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

/**
 * One saved server (TASK-718, design review 21–22): built on [SettingsRow],
 * its state said in words — connected or not, and when it was last [seen]
 * on contact; TASK-720: "Keep my mail here" under it when it can. Connecting and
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
    /** TASK-720: set for a node whose link names its `id` — it can keep my mail. */
    onMailHere: ((Boolean) -> Unit)? = null,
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
        if (onMailHere != null) MailHereSwitch(mailHere, onMailHere)
        TonalButton(
            text = stringResource(if (active) R.string.net_node_disconnect else R.string.net_node_connect),
            onClick = onConnect,
            modifier = Modifier.padding(start = SettingsTextInset, top = MinSpacing.s4, bottom = MinSpacing.s12),
        )
    }
}


/**
 * A mail node that is not one of the saved [nodes]: heard by its announce
 * ([lastSeenMs] then set), or the [chosen] one that nothing names any more.
 */
internal data class MailOnlyNode(val idHex: String, val name: String?, val takesMail: Boolean, val lastSeenMs: Long?)

/**
 * TASK-720: the mail nodes the list shows apart from the saved ones — each
 * heard node whose `id` no saved link names, then the [chosen] one if
 * neither names it, so it can still be switched off.
 */
internal fun mailOnlyNodes(nodes: List<String>, heard: List<PropagationNodeInfo>, chosen: String?): List<MailOnlyNode> {
    val saved = nodes.mapNotNullTo(mutableSetOf()) { nodeExpectIdOf(it)?.lowercase() }
    val fromHeard = heard
        .filter { it.destinationHashHex.lowercase() !in saved }
        .map { MailOnlyNode(it.destinationHashHex, it.name.ifBlank { null }, it.enabled, it.lastSeenMs) }
    val lost = chosen?.takeIf { c -> c.lowercase() !in saved && fromHeard.none { it.idHex.equals(c, ignoreCase = true) } }
    return fromHeard + listOfNotNull(lost?.let { MailOnlyNode(it, null, takesMail = true, lastSeenMs = null) })
}

/**
 * One mail node that is not saved: its name, whether it was heard and when,
 * and the switch that keeps my mail on it. The badge for `enabled=false` is
 * informational only — the node-side gate already fails closed on its own.
 */
@Composable
internal fun MailNodeRow(node: MailOnlyNode, mailHere: Boolean, seen: Age?, onMailHere: (Boolean) -> Unit) {
    val parts = buildList {
        add(stringResource(if (node.lastSeenMs != null) R.string.nodes_heard else R.string.nodes_not_heard))
        if (seen != null) add(stringResource(R.string.net_node_seen, ageText(seen)))
        if (!node.takesMail) add(stringResource(R.string.net_propagation_disabled_badge))
    }
    Column {
        SettingsRow(
            title = node.name ?: node.idHex.take(8),
            subtitle = parts.joinToString(" · "),
            icon = MinIcons.Mail,
        )
        MailHereSwitch(mailHere, onMailHere)
    }
}

/** TASK-720: "Keep my mail here" — under the node it belongs to. */
@Composable
private fun MailHereSwitch(on: Boolean, onChange: (Boolean) -> Unit) {
    SettingsRow(
        title = stringResource(R.string.nodes_mail_here),
        trailing = Trailing.Switch(on),
        dependent = true,
        onToggle = onChange,
    )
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
                MinTextField(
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

/** TASK-718: the server rows in their states — connected with mail, waiting, off. */
@MinPreviews
@Preview(name = "ru-light", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Preview(name = "ru-light-font1.3", widthDp = 360, heightDp = 1200, locale = "ru", fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun ServerRowsPreview() {
    MinPreviewSurface {
        SettingsGroup(footer = stringResource(R.string.nodes_footer), dividerInset = MinSpacing.s16) {
            NodeRow(
                addr = "Kolya · 203.0.113.7:4242",
                verified = true,
                active = true,
                linked = true,
                mailHere = true,
                onMailHere = {},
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
            MailNodeRow(
                node = MailOnlyNode("ab".repeat(16), "Library node", takesMail = true, lastSeenMs = 0L),
                mailHere = false,
                seen = Age(12, org.min.android.ui.chat.AgeUnit.MIN),
                onMailHere = {},
            )
            // TASK-813: the mail node's row, moved from "Data and storage → More".
            UploadModeRow(FileUploadMode.NOT_OVER_BLE) {}
        }
    }
}

/**
 * TASK-813: when a file you send goes up to the mail node, so it can be
 * downloaded while you are offline (was "Data and storage → More", 5.2).
 * The choice stands in the line under the title, as the design draws it:
 * at the row's end it left the title too narrow at a large font.
 */
@Composable
private fun UploadModeRow(mode: FileUploadMode, onSelect: (FileUploadMode) -> Unit) {
    var open by remember { mutableStateOf(false) }
    val title = stringResource(R.string.data_upload_mode)
    val choices = FileLimitsStore.UPLOAD_CHOICES.map { uploadChoice(it) }
    val selected = FileLimitsStore.UPLOAD_CHOICES.indexOf(mode)
    SettingsRow(
        title = title,
        modifier = Modifier.settingTag(Setting.UPLOAD_MODE),
        subtitle = stringResource(R.string.nodes_upload_sub, choices.getOrNull(selected)?.label.orEmpty()),
        icon = MinIcons.Mail,
        trailing = Trailing.Chevron,
        onClick = { open = true },
    )
    if (open) {
        ChoiceSheet(
            title = title,
            subtitle = stringResource(R.string.data_upload_sheet),
            choices = choices,
            selected = selected,
            onSelect = { onSelect(FileLimitsStore.UPLOAD_CHOICES[it]) },
            onDismiss = { open = false },
        )
    }
}

/** The way a file goes to the mail node, with what it means in one line (5.3). */
@Composable
private fun uploadChoice(mode: FileUploadMode): Choice = when (mode) {
    FileUploadMode.AUTO -> Choice(stringResource(R.string.data_upload_auto), stringResource(R.string.data_upload_auto_sub))
    FileUploadMode.NOT_OVER_BLE -> Choice(stringResource(R.string.data_upload_not_ble), stringResource(R.string.data_upload_not_ble_sub))
    FileUploadMode.BUTTON_ONLY -> Choice(stringResource(R.string.data_upload_button), stringResource(R.string.data_upload_button_sub))
    FileUploadMode.NEVER -> Choice(stringResource(R.string.data_upload_never), stringResource(R.string.data_upload_never_sub))
}

/**
 * The active entries whose node is among the live TCP [peers].
 * Resolves each saved host (DNS), so it runs off the main thread; a host
 * that does not resolve is simply not linked.
 */
internal fun linkedNodes(active: List<String>, peers: Set<String>): Set<String> =
    active.filterTo(mutableSetOf()) { entry ->
        val (host, port) = nodeEndpointOf(entry)?.let(::endpointHostPort) ?: return@filterTo false
        val ips = runCatching { InetAddress.getAllByName(host).toList() }.getOrNull()
            ?: return@filterTo false
        peers.any { tcpPeerIs(it, port, ips) }
    }
