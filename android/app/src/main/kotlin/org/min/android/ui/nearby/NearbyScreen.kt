// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.BottomTabBar
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinRow
import org.min.android.ui.components.Toggle
import org.min.android.ui.components.rememberReduceMotion
import org.min.android.ui.components.switchRow
import org.min.android.ui.theme.MinMotion
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.minColors

@Composable
fun NearbyScreen(
    nodeVm: NodeViewModel,
    current: String,
    onTab: (String) -> Unit,
    onOpenChat: (String, String) -> Unit,
    onOpenIdentity: () -> Unit,
) {
    val ui by nodeVm.state.collectAsState()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        Column(modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 6.dp)) {
            Text(
                stringResource(R.string.nearby_title),
                color = MaterialTheme.colorScheme.onBackground,
                style = MaterialTheme.typography.displaySmall,
            )
            Text(
                stringResource(R.string.nearby_hint),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = 6.dp),
            )
        }
        Box(modifier = Modifier.weight(1f)) {
            LazyColumn(modifier = Modifier.fillMaxSize()) {
                item { HeroStrip(peerCount = ui.nearby.size, scanning = ui.wifiOn || ui.bleOn) }
                item {
                    TransportToggles(
                        wifiOn = ui.wifiOn,
                        bleOn = ui.bleOn,
                        onWifi = { nodeVm.transport.setTransport(wifi = it, ble = ui.bleOn) },
                        onBle = { nodeVm.transport.setTransport(wifi = ui.wifiOn, ble = it) },
                    )
                }
                item {
                    // Announce events (source `ui.nearby`) do NOT carry a transport
                    // tag, so the separate "Wi-Fi"/"Bluetooth" buckets were
                    // misinformation (BLE was always hardcoded to 0). Honestly: one
                    // "discovered nearby" section with all found nodes, regardless of
                    // which transport the announce arrived on.
                    GroupHeader(MaterialTheme.minColors.accent, stringResource(R.string.net_nearby_label), ui.nearby.size)
                }
                if (ui.nearby.isEmpty()) {
                    item {
                        Text(
                            stringResource(R.string.nearby_empty),
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.padding(16.dp),
                        )
                    }
                } else {
                    items(ui.nearby, key = { it.hashHex }) { p ->
                        MinRow(
                            title = p.name,
                            modifier = Modifier.background(MaterialTheme.colorScheme.surface),
                            subtitle = p.hashHex.take(16),
                            left = { Avatar(name = p.name, size = 36.dp) },
                            right = {
                                TextButton(
                                    onClick = { onOpenChat(p.hashHex, p.name) },
                                    modifier = Modifier.border(
                                        BorderStroke(1.dp, MaterialTheme.colorScheme.primary),
                                        MinShapes.outlinedAction,
                                    ),
                                ) {
                                    Text(
                                        stringResource(R.string.btn_write),
                                        color = MaterialTheme.colorScheme.primary,
                                        style = MaterialTheme.typography.labelMedium,
                                    )
                                }
                            },
                        )
                    }
                }
                item { Spacer(modifier = Modifier.height(88.dp)) }
            }
            ExtendedFloatingActionButton(
                onClick = onOpenIdentity,
                shape = MinShapes.fab,
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(20.dp),
                icon = { Icon(MinIcons.Qr, contentDescription = null) },
                text = { Text(stringResource(R.string.nearby_my_qr)) },
            )
        }
        BottomTabBar(current = current, onTab = onTab)
    }
}

/** Amber-soft hero with a radar pulse: "Near you N" / "Not visible on the internet". */
@Composable
private fun HeroStrip(peerCount: Int, scanning: Boolean) {
    val accent = MaterialTheme.minColors.accent
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp)
            .clip(MinShapes.heroStrip)
            .background(accent.copy(alpha = 0.12f))
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        RadarPulse(color = accent, active = scanning)
        Column(modifier = Modifier.weight(1f)) {
            Text(
                if (peerCount > 0) {
                    stringResource(R.string.nearby_hero_count, peerCount)
                } else {
                    stringResource(R.string.nearby_hero_none)
                },
                color = MaterialTheme.colorScheme.onBackground,
                style = MaterialTheme.typography.titleMedium,
            )
            Text(
                stringResource(R.string.nearby_hero_invisible),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = 2.dp),
            )
        }
    }
}

@Composable
private fun RadarPulse(color: Color, active: Boolean) {
    // TASK-190: the ring runs only while scanning and when the system allows
    // animations; otherwise nothing ticks.
    val animate = active && !rememberReduceMotion()
    Box(modifier = Modifier.size(40.dp), contentAlignment = Alignment.Center) {
        if (animate) RadarRing(color)
        Box(
            modifier = Modifier
                .size(36.dp)
                .clip(CircleShape)
                .background(color.copy(alpha = 0.22f)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                MinIcons.Nearby,
                contentDescription = null,
                tint = color,
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

/** The expanding ring; read in the draw layer, so a frame does not recompose. */
@Composable
private fun RadarRing(color: Color) {
    val pulse = rememberInfiniteTransition(label = "radar").animateFloat(
        initialValue = 0.6f,
        targetValue = 1.6f,
        animationSpec = infiniteRepeatable(tween(MinMotion.RADAR_MS), RepeatMode.Restart),
        label = "pulse",
    )
    Box(
        modifier = Modifier
            .size(40.dp)
            .graphicsLayer {
                scaleX = pulse.value
                scaleY = pulse.value
                alpha = (1.6f - pulse.value).coerceIn(0f, 1f) * 0.5f
            }
            .clip(CircleShape)
            .background(color),
    )
}

/** Two transport toggle cards (Wi-Fi / Bluetooth), wired to transport.mode. */
@Composable
private fun TransportToggles(
    wifiOn: Boolean,
    bleOn: Boolean,
    onWifi: (Boolean) -> Unit,
    onBle: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        TransportCard(
            modifier = Modifier.weight(1f),
            icon = MinIcons.Wifi,
            label = stringResource(R.string.nearby_wifi),
            on = wifiOn,
            onChange = onWifi,
        )
        TransportCard(
            modifier = Modifier.weight(1f),
            icon = MinIcons.Bluetooth,
            label = stringResource(R.string.nearby_ble),
            on = bleOn,
            onChange = onBle,
        )
    }
}

@Composable
private fun TransportCard(
    modifier: Modifier,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    label: String,
    on: Boolean,
    onChange: (Boolean) -> Unit,
) {
    val accent = MaterialTheme.minColors.accent
    Column(
        modifier = modifier
            .clip(MinShapes.transportCard)
            .background(MaterialTheme.colorScheme.surface)
            .border(BorderStroke(1.dp, MaterialTheme.minColors.border), MinShapes.transportCard)
            .switchRow(on = on, onChange = onChange)
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Icon(
                icon,
                contentDescription = null,
                tint = if (on) accent else MaterialTheme.minColors.text2,
                modifier = Modifier.size(22.dp),
            )
            Toggle(on = on)
        }
        Text(
            label,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.labelLarge,
        )
        Text(
            if (on) stringResource(R.string.nearby_toggle_on) else stringResource(R.string.nearby_toggle_off),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
        )
    }
}

@Composable
private fun GroupHeader(dot: Color, label: String, count: Int) {
    Row(
        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box(
            modifier = Modifier.size(8.dp).clip(CircleShape).background(dot),
        )
        Text(
            label.uppercase(),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.labelMedium,
        )
        if (count >= 0) {
            Text(
                stringResource(R.string.nearby_section_count, count),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
