package org.min.android.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import org.min.android.MinApp
import org.min.android.NodeConfig
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.PillButton
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.Toggle
import org.min.android.ui.theme.minColors

/** Сеть: транспорты (read-only в 4d) + ручной адрес узла → startClient. */
@Composable
fun NetSettingsScreen(nodeVm: NodeViewModel, onBack: () -> Unit) {
    val ui by nodeVm.state.collectAsState()
    val ctx = LocalContext.current
    var peer by rememberSaveable {
        mutableStateOf(MinApp.from(ctx).lastNodeAddress ?: "")
    }
    var propNode by rememberSaveable {
        mutableStateOf(MinApp.from(ctx).propagationNodeHex ?: "")
    }
    var propSaved by rememberSaveable { mutableStateOf(false) }
    val running = ui.nodeRunning
    // P2: устаревший текст ошибки от прошлой операции не должен висеть при
    // повторном входе на экран.
    LaunchedEffect(Unit) { nodeVm.clearError() }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.net_title), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            SectionLabel(stringResource(R.string.net_transports))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                TransportRow(
                    MinIcons.Wifi,
                    "Wi-Fi",
                    on = ui.autoOn || ui.bleWifiOn,
                    enabled = false,
                )
                TransportRow(
                    MinIcons.Bluetooth,
                    "Bluetooth",
                    on = ui.bleWifiOn,
                    enabled = false,
                )
            }

            SectionLabel(stringResource(R.string.net_nearby_label))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surface)
                    .padding(16.dp),
            ) {
                if (ui.autoOn) {
                    Text(
                        stringResource(
                            if (ui.bleWifiOn) R.string.net_blewifi_on
                            else R.string.net_nearby_on,
                        ),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodySmall,
                    )
                } else {
                    // Шаг 6 S7: комбинированный BLE+Wi-Fi (user-цель —
                    // «включал bluetooth и wifi, сигнал любым»). Wi-Fi-
                    // only оставлен отдельной кнопкой (graceful, если
                    // BLE-радио/прав нет — BleRadioManager no-op'ит).
                    PillButton(
                        text = stringResource(R.string.net_blewifi_start),
                        onClick = { nodeVm.startBleWifi() },
                        modifier = Modifier.fillMaxWidth(),
                        primary = true,
                        enabled = !running,
                    )
                    Spacer(Modifier.height(8.dp))
                    PillButton(
                        text = stringResource(R.string.net_nearby_start),
                        onClick = { nodeVm.startNearby() },
                        modifier = Modifier.fillMaxWidth(),
                        primary = false,
                        enabled = !running,
                    )
                }
            }

            SectionLabel(stringResource(R.string.net_peer_label))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surface)
                    .padding(16.dp),
            ) {
                OutlinedTextField(
                    value = peer,
                    onValueChange = {
                        peer = it
                        if (ui.error != null) nodeVm.clearError()
                    },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    placeholder = { Text(stringResource(R.string.net_peer_hint)) },
                )
                Spacer(Modifier.height(12.dp))
                if (running) {
                    PillButton(
                        text = stringResource(R.string.net_disconnect),
                        onClick = { nodeVm.disconnect() },
                        modifier = Modifier.fillMaxWidth(),
                    )
                } else {
                    PillButton(
                        text = stringResource(R.string.net_connect),
                        onClick = {
                            val addr = peer.trim()
                            MinApp.from(ctx).lastNodeAddress = addr
                            nodeVm.connect(addr)
                        },
                        modifier = Modifier.fillMaxWidth(),
                        primary = true,
                        enabled = peer.isNotBlank(),
                    )
                }
                ui.error?.let {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        it,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
                if (running) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        stringResource(R.string.svc_peers, ui.peers.size),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }

            SectionLabel(stringResource(R.string.net_bridge))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surface)
                    .padding(16.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        stringResource(R.string.net_bridge),
                        color = MaterialTheme.colorScheme.onSurface,
                        style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.weight(1f),
                    )
                    Toggle(on = false, enabled = false)
                }
                Text(
                    stringResource(R.string.net_bridge_body),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = 6.dp),
                )
            }

            SectionLabel(stringResource(R.string.net_prop_label))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(MaterialTheme.colorScheme.surface)
                    .padding(16.dp),
            ) {
                Text(
                    stringResource(R.string.net_prop_body),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(bottom = 12.dp),
                )
                OutlinedTextField(
                    value = propNode,
                    onValueChange = {
                        propNode = it
                        propSaved = false
                    },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    placeholder = { Text(stringResource(R.string.net_prop_hint)) },
                )
                val propTrim = propNode.trim()
                val propValid =
                    propTrim.isEmpty() || NodeConfig.isValidNodeHex(propTrim)
                Spacer(Modifier.height(12.dp))
                PillButton(
                    text = stringResource(R.string.net_prop_save),
                    onClick = {
                        MinApp.from(ctx).propagationNodeHex =
                            propTrim.ifEmpty { null }
                        propSaved = true
                    },
                    modifier = Modifier.fillMaxWidth(),
                    primary = true,
                    enabled = propValid,
                )
                if (!propValid) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        stringResource(R.string.net_prop_invalid),
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                    )
                } else if (propSaved) {
                    Spacer(Modifier.height(8.dp))
                    Text(
                        stringResource(R.string.net_prop_saved),
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
            Spacer(Modifier.height(20.dp))
        }
    }
}

@Composable
private fun SectionLabel(text: String) {
    Text(
        text.uppercase(),
        color = MaterialTheme.minColors.text2,
        style = MaterialTheme.typography.labelMedium,
        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 14.dp, bottom = 8.dp),
    )
}

@Composable
private fun TransportRow(icon: ImageVector, name: String, on: Boolean, enabled: Boolean) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        androidx.compose.foundation.layout.Box(
            modifier = Modifier
                .size(32.dp)
                .clip(RoundedCornerShape(8.dp))
                .background(MaterialTheme.minColors.surface2),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                icon,
                null,
                tint = if (on) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text3,
                modifier = Modifier.size(18.dp),
            )
        }
        Text(
            name,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.weight(1f),
        )
        Toggle(on = on, enabled = enabled)
    }
}
