// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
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
import org.min.android.MinApp
import org.min.android.NodeUri
import org.min.android.PortraitCaptureActivity
import org.min.android.PropagationNodeInfo
import org.min.android.R
import org.min.android.nodeDisplayName
import org.min.android.nodeEndpointOf
import org.min.android.nodeIsVerified
import org.min.android.endpointHostPort
import org.min.android.tcpPeerIs
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.Toggle
import org.min.android.ui.components.switchRow
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

/**
 * Minimum height of a server or propagation-node row. A floor, not a fixed
 * size (TASK-190): at a large font the second line was cut off.
 */
private val ROW_MIN_HEIGHT = 64.dp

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
    var addNodeOpen by remember { mutableStateOf(false) }
    // §3.8.2 п.4: removing a node is confirmed — others keep the link.
    var nodeToDelete by remember { mutableStateOf<String?>(null) }
    // Единица 10: «передавать чужие сообщения» (relay). Default OFF.
    var relay by remember { mutableStateOf(app.relayForwarding) }
    // TASK-190: the chosen mail node is snapshot state, unsealed once off the
    // main thread; it was unsealed per row on every recomposition, and a tap
    // moved the mark only if something else happened to recompose the list.
    var propagationNode by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) {
        propagationNode = withContext(Dispatchers.IO) { app.propagationNodeHex }
    }
    val scope = rememberCoroutineScope()

    // Several nodes can be active at once. An active node shows
    // «Подключён» only while its TCP link is up; the node reports the peer as
    // a resolved `tcp://ip:port`, so the saved host is resolved off the main
    // thread and matched by address.
    var linked by remember { mutableStateOf(emptySet<String>()) }
    LaunchedEffect(ui.activeNodes, ui.peers) {
        linked = withContext(Dispatchers.IO) { linkedNodes(ui.activeNodes, ui.peers) }
    }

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

            // ── ПОМОЩЬ СЕТИ ─────────────────────────────────────────────
            SectionLabel(stringResource(R.string.net_relay_label))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                RelayRow(on = relay) { want ->
                    // Порядок важен: сеттер переписывает config.toml, и только
                    // потом рестарт узла — `start_combined` перечитывает файл.
                    // При выключенных транспортах узел стоит, рестарта нет, и
                    // настройка сама поднимется при следующем старте.
                    // TASK-190: the file is written off the main thread, and
                    // the restart still waits for it.
                    relay = want
                    scope.launch {
                        withContext(Dispatchers.IO) { app.relayForwarding = want }
                        if (ui.wifiOn || ui.bleOn || ui.tcpOn) {
                            nodeVm.setTransport(wifi = ui.wifiOn, ble = ui.bleOn)
                        }
                    }
                }
            }

            // ── УЗЛЫ ПОДКЛЮЧЕНИЯ ────────────────────────────────────────
            SectionLabel(stringResource(R.string.net_nodes_label), count = nodes.size)
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                nodes.forEach { addr ->
                    val active = addr in ui.activeNodes
                    NodeRow(
                        // Сырую ссылку в списке не показываем — она
                        // нечитаема; метка «от кого» важнее (§3.8.4 п.7:
                        // именно как подпись давшего, не как имя узла).
                        addr = nodeDisplayName(addr),
                        verified = nodeIsVerified(addr),
                        active = active,
                        linked = addr in linked,
                        onConnect = {
                            if (active) {
                                nodeVm.disconnect(addr)
                            } else if (nodeEndpointOf(addr) != null) {
                                // Сервис разворачивает ссылку в `host:port`
                                // и берёт из неё `id` (NET-RENDEZVOUS item 3):
                                // fail-closed проверка узла на TCP-плече.
                                nodeVm.connect(addr)
                            }
                        },
                        onDelete = { nodeToDelete = addr },
                    )
                }
                AddRow(stringResource(R.string.net_node_add)) { addNodeOpen = true }
            }

            // ── УЗЛЫ ХРАНЕНИЯ ПОЧТЫ ─────────────────────────────────────
            // `PROP-ACK-MVP`: discoverable list built from announce'ов
            // (`NodeEvent.PropagationNodeAnnounced`), не ручной hex-ввод.
            // Никакого авто-выбора первого элемента — выбор только тапом.
            SectionLabel(stringResource(R.string.net_propagation_label), count = ui.propagationNodes.size)
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                if (ui.propagationNodes.isEmpty()) {
                    Text(
                        stringResource(R.string.net_propagation_empty),
                        color = MaterialTheme.minColors.text3,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 16.dp),
                    )
                } else {
                    ui.propagationNodes.forEach { node ->
                        PropagationNodeRow(
                            node = node,
                            active = propagationNode
                                ?.equals(node.destinationHashHex, ignoreCase = true) == true,
                            onSelect = {
                                // Применение выбора требует рестарта узла —
                                // тот же путь, что у `RelayRow` выше.
                                propagationNode = node.destinationHashHex
                                scope.launch {
                                    withContext(Dispatchers.IO) {
                                        app.propagationNodeHex = node.destinationHashHex
                                    }
                                    if (ui.wifiOn || ui.bleOn || ui.tcpOn) {
                                        nodeVm.setTransport(wifi = ui.wifiOn, ble = ui.bleOn)
                                    }
                                }
                            },
                        )
                    }
                }
            }
            ui.error?.let {
                Text(
                    stringResource(it),
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 6.dp),
                )
            }

            // MSGR-DELIVERY (решение 2026-07-25): секция «Ретрансляторы»
            // убрана. Она обещала больше, чем делала: список с приоритетами и
            // drag-reorder, из которого бэкенд использовал только первый адрес,
            // а сменить его без перезапуска узла всё равно было нельзя. Роль
            // хранилища офлайн-сообщений позже возьмут обычные min-node узлы.
            // Rust/FFI/config.toml не тронуты — ПК-узлы настраиваются как
            // прежде, а возврат UI будет чисто Kotlin-правкой.
            Spacer(Modifier.height(20.dp))
        }
    }

    nodeToDelete?.let { addr ->
        MinDialog(
            onDismissRequest = { nodeToDelete = null },
            title = { Text(stringResource(R.string.net_node_delete_title)) },
            text = { Text(stringResource(R.string.net_node_delete_body)) },
            confirmButton = {
                DialogPrimaryButton(stop = true, onClick = {
                    if (addr in ui.activeNodes) nodeVm.disconnect(addr)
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

    if (addNodeOpen) {
        val unverifiedNote = stringResource(R.string.net_node_unverified_note)
        AddDialog(
            title = stringResource(R.string.net_node_add),
            hint = stringResource(R.string.net_peer_hint),
            keyboard = KeyboardType.Uri,
            // NET-RENDEZVOUS: принимаем и ссылку `min://node?…` (§3.8), и
            // старый `host:port`. Битую ссылку отвергаем ЗДЕСЬ, а не при
            // подключении: «добавилось, но не работает» человек прочитает как
            // поломку приложения, а не как опечатку в ссылке.
            validate = {
                val v = it.trim()
                v.isNotBlank() && v !in nodes &&
                    (!v.startsWith("min://") || NodeUri.parse(v) != null)
            },
            // §3.8.2 п.2: said before the node is saved, in words that do
            // not claim the messages are exposed — they never are.
            note = { v ->
                if (v.isNotBlank() && !nodeIsVerified(v.trim())) unverifiedNote else null
            },
            scanPrompt = stringResource(R.string.net_node_scan_prompt),
            onDismiss = { addNodeOpen = false },
            onConfirm = { v ->
                nodes = nodes + v.trim()
                app.nodeAddresses = nodes
                addNodeOpen = false
            },
        )
    }
}

/** Settings section caption; [count] on the right when given (shared by the settings screens). */
@Composable
internal fun SectionLabel(text: String, count: Int? = null) {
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
            .padding(horizontal = 16.dp, vertical = 8.dp),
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
private fun PropagationNodeRow(node: PropagationNodeInfo, active: Boolean, onSelect: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = ROW_MIN_HEIGHT)
            .clickable(onClick = onSelect)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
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
    }
}

@Composable
internal fun DeleteButton(onClick: () -> Unit) {
    val label = stringResource(R.string.net_node_delete_cd)
    Box(
        modifier = Modifier
            .size(40.dp)
            .clip(CircleShape)
            .clickable(role = Role.Button, onClick = onClick)
            .semantics { contentDescription = label },
        contentAlignment = Alignment.Center,
    ) {
        Text(
            "✕",
            color = MaterialTheme.minColors.text3,
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.clearAndSetSemantics {},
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
    note: (String) -> String?,
    scanPrompt: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var value by remember { mutableStateOf("") }
    // §3.8.8: `min node-link` prints the link as a QR — scanning spares
    // retyping a 64-hex pin.
    val scanLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
        result.contents?.let { value = it }
    }
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column {
                OutlinedTextField(
                    value = value,
                    onValueChange = { value = it },
                    singleLine = true,
                    placeholder = { Text(hint) },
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
                if (validate(value)) {
                    note(value)?.let {
                        Spacer(Modifier.height(8.dp))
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
                onClick = { onConfirm(value) },
                enabled = validate(value),
            ) { Text(stringResource(R.string.net_add_confirm)) }
        },
        dismissButton = {
            DialogGhostButton(onClick = onDismiss) { Text(stringResource(R.string.net_add_cancel)) }
        },
    )
}

/**
 * Единица 10: тоггл релея. Отдельная строка (а не третий [TransportRow]) —
 * это не транспорт, а роль узла в сети, и она требует подписи: включённый
 * релей тратит батарею и трафик на чужие сообщения.
 *
 * Разметка своя, а не [org.min.android.ui.components.MinRow]: тот режет
 * подпись в ОДНУ строку с многоточием. Смок это и поймал — дамп uiautomator
 * показывал текст целиком (он берёт семантику, а не отрисовку), а на экране
 * от предупреждения оставалось «Ваш телефон будет пересылать сообщения…»,
 * то есть ровно цена решения и пропадала. Сам `maxLines` у общего
 * компонента не трогаем: он стоит на всех экранах, и подписи там
 * однострочные нарочно.
 *
 * Состояний ровно два, и теперь их два и в самом enum'е: вариант `Auto` убран
 * 2026-08-23 (обещанного условия «на зарядке» в коде не было никогда, замер
 * единицы 10). Строка `mode = "auto"` в конфиге остаётся псевдонимом `on` —
 * молчаливый отказ читать существующий конфиг хуже смены смысла.
 */
@Composable
private fun RelayRow(on: Boolean, onToggle: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .switchRow(on = on, onChange = onToggle)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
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
                modifier = Modifier.padding(top = 4.dp),
            )
        }
        Toggle(on = on)
    }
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
            .switchRow(on = on, onChange = onToggle)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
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
        Text(
            name,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.weight(1f),
        )
        Toggle(on = on)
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
