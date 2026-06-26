package org.min.android.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGesturesAfterLongPress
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.min.android.MinApp
import org.min.android.NodeConfig
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.Toggle
import org.min.android.ui.theme.minColors

/** Высота строки узла/релея — нужна drag-reorder для перевода Y→индекс. */
private val ROW_HEIGHT = 64.dp

/**
 * Сеть: транспорты (Wi-Fi/BLE) + список узлов подключения (TCP-клиент к
 * выбранному) + список ретрансляторов по приоритету (priority-1 → config.toml).
 */
@Composable
fun NetSettingsScreen(nodeVm: NodeViewModel, onBack: () -> Unit) {
    val ui by nodeVm.state.collectAsState()
    val ctx = LocalContext.current
    val app = remember { MinApp.from(ctx) }

    var nodes by remember { mutableStateOf(app.nodeAddresses) }
    var relays by remember { mutableStateOf(app.relayNodes) }
    var addNodeOpen by remember { mutableStateOf(false) }
    var addRelayOpen by remember { mutableStateOf(false) }

    // Активный TCP-узел = lastNodeAddress при включённом tcpOn (зелёная точка).
    val activeNode = if (ui.tcpOn) app.lastNodeAddress?.trim() else null

    LaunchedEffect(Unit) { nodeVm.clearError() }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.net_title), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            // ── ТРАНСПОРТЫ ──────────────────────────────────────────────
            SectionLabel(stringResource(R.string.net_transports))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                TransportRow(
                    MinIcons.Wifi,
                    "Wi-Fi",
                    on = ui.wifiOn,
                    onToggle = { nodeVm.setTransport(wifi = it, ble = ui.bleOn) },
                )
                TransportRow(
                    MinIcons.Bluetooth,
                    "Bluetooth",
                    on = ui.bleOn,
                    onToggle = { nodeVm.setTransport(wifi = ui.wifiOn, ble = it) },
                )
            }

            // ── УЗЛЫ ПОДКЛЮЧЕНИЯ ────────────────────────────────────────
            SectionLabel(stringResource(R.string.net_nodes_label), count = nodes.size)
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                nodes.forEach { addr ->
                    val connected = addr == activeNode
                    NodeRow(
                        addr = addr,
                        connected = connected,
                        onConnect = {
                            if (connected) {
                                nodeVm.disconnect()
                            } else {
                                app.lastNodeAddress = addr
                                nodeVm.connect(addr)
                            }
                        },
                        onDelete = {
                            if (connected) nodeVm.disconnect()
                            nodes = nodes.filterNot { it == addr }
                            app.nodeAddresses = nodes
                        },
                    )
                }
                AddRow(stringResource(R.string.net_node_add)) { addNodeOpen = true }
            }
            ui.error?.let {
                Text(
                    it,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                )
            }

            // ── РЕТРАНСЛЯТОРЫ ───────────────────────────────────────────
            SectionLabel(stringResource(R.string.net_prop_label), count = relays.size)
            Text(
                stringResource(R.string.net_relay_body),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 8.dp),
            )
            val density = LocalDensity.current
            val rowPx = with(density) { ROW_HEIGHT.toPx() }
            Column(
                modifier = Modifier
                    .background(MaterialTheme.colorScheme.surface)
                    // Drag-reorder на уровне контейнера (стабильный pointerInput, не
                    // per-row — иначе своп пересоздавал бы жест). Y пальца → индекс.
                    .pointerInput(relays.size) {
                        var from = -1
                        detectDragGesturesAfterLongPress(
                            onDragStart = { off -> from = (off.y / rowPx).toInt() },
                            onDragEnd = { from = -1 },
                            onDragCancel = { from = -1 },
                            onDrag = { change, _ ->
                                if (from !in relays.indices) return@detectDragGesturesAfterLongPress
                                val to = (change.position.y / rowPx).toInt()
                                if (to != from && to in relays.indices) {
                                    relays = relays.toMutableList().apply {
                                        add(to, removeAt(from))
                                    }
                                    app.relayNodes = relays
                                    from = to
                                }
                            },
                        )
                    },
            ) {
                relays.forEachIndexed { i, hex ->
                    RelayRow(
                        hex = hex,
                        priority = i + 1,
                        active = i == 0,
                        onDelete = {
                            relays = relays.filterNot { it == hex }
                            app.relayNodes = relays
                        },
                    )
                }
                AddRow(stringResource(R.string.net_relay_add)) { addRelayOpen = true }
            }
            Spacer(Modifier.height(20.dp))
        }
    }

    if (addNodeOpen) {
        AddDialog(
            title = stringResource(R.string.net_node_add),
            hint = stringResource(R.string.net_peer_hint),
            keyboard = KeyboardType.Uri,
            validate = { it.isNotBlank() && it !in nodes },
            onDismiss = { addNodeOpen = false },
            onConfirm = { v ->
                nodes = nodes + v.trim()
                app.nodeAddresses = nodes
                addNodeOpen = false
            },
        )
    }
    if (addRelayOpen) {
        AddDialog(
            title = stringResource(R.string.net_relay_add),
            hint = stringResource(R.string.net_prop_hint),
            keyboard = KeyboardType.Ascii,
            validate = { NodeConfig.isValidNodeHex(it.trim()) && it.trim() !in relays },
            onDismiss = { addRelayOpen = false },
            onConfirm = { v ->
                relays = relays + v.trim()
                app.relayNodes = relays
                addRelayOpen = false
            },
        )
    }
}

@Composable
private fun SectionLabel(text: String, count: Int? = null) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 16.dp, end = 16.dp, top = 14.dp, bottom = 8.dp),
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

/** Точка-статус: зелёная = подключён, серая = сохранён. */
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
private fun NodeRow(
    addr: String,
    connected: Boolean,
    onConnect: () -> Unit,
    onDelete: () -> Unit,
) {
    val isLocal = addr.substringBefore(':').let {
        it == "localhost" || it == "::1" || it.startsWith("127.")
    }
    val sub = when {
        connected -> stringResource(R.string.net_node_connected)
        isLocal -> stringResource(R.string.net_node_local_saved)
        else -> stringResource(R.string.net_node_saved)
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(ROW_HEIGHT)
            .clickable(onClick = onConnect)
            .padding(horizontal = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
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
                color = if (connected) MaterialTheme.minColors.ok else MaterialTheme.minColors.text3,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        DeleteButton(onDelete)
    }
}

@Composable
private fun RelayRow(
    hex: String,
    priority: Int,
    active: Boolean,
    onDelete: () -> Unit,
) {
    val sub = stringResource(
        if (active) R.string.net_relay_active else R.string.net_relay_standby,
        priority,
    )
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(ROW_HEIGHT)
            .padding(horizontal = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        DragHandle()
        Column(modifier = Modifier.weight(1f)) {
            Text(
                truncateHex(hex),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                sub,
                color = if (active) MaterialTheme.minColors.ok else MaterialTheme.minColors.text3,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        DeleteButton(onDelete)
    }
}

/** hex32 → `74da52b0aceb8e0a…f8409243` (первые/последние 8). */
private fun truncateHex(hex: String): String =
    if (hex.length > 20) "${hex.take(8)}…${hex.takeLast(8)}" else hex

/** ⠿ — две колонки по три точки. */
@Composable
private fun DragHandle() {
    Column(
        verticalArrangement = Arrangement.spacedBy(3.dp),
        modifier = Modifier.size(width = 16.dp, height = 24.dp)
            .padding(vertical = 2.dp),
    ) {
        repeat(3) {
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                repeat(2) {
                    Box(
                        modifier = Modifier
                            .size(3.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.minColors.text3),
                    )
                }
            }
        }
    }
}

@Composable
private fun DeleteButton(onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .size(40.dp)
            .clip(CircleShape)
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            "✕",
            color = MaterialTheme.minColors.text3,
            style = MaterialTheme.typography.titleMedium,
        )
    }
}

@Composable
private fun AddRow(text: String, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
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
    validate: (String) -> Boolean,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var value by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            OutlinedTextField(
                value = value,
                onValueChange = { value = it },
                singleLine = true,
                placeholder = { Text(hint) },
                modifier = Modifier.fillMaxWidth(),
            )
        },
        confirmButton = {
            TextButton(
                onClick = { onConfirm(value) },
                enabled = validate(value),
            ) { Text(stringResource(R.string.net_add_confirm)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.net_add_cancel)) }
        },
    )
}

@Composable
private fun TransportRow(
    icon: ImageVector,
    name: String,
    on: Boolean,
    onToggle: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .clip(RoundedCornerShape(10.dp))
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
        Text(
            name,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.weight(1f),
        )
        Toggle(on = on, enabled = true, onChange = onToggle)
    }
}
