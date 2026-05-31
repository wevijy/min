package org.min.android.ui.nearby

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.border
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.BottomTabBar
import org.min.android.ui.components.MinRow
import org.min.android.ui.theme.minColors

@Composable
fun NearbyScreen(
    nodeVm: NodeViewModel,
    current: String,
    onTab: (String) -> Unit,
    onOpenChat: (String, String) -> Unit,
) {
    val ui by nodeVm.state.collectAsState()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        Column(modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 14.dp)) {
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
        LazyColumn(modifier = Modifier.weight(1f)) {
            item {
                // Announce-события (источник `ui.nearby`) НЕ несут transport-
                // тег, поэтому раздельные «Wi-Fi»/«Bluetooth» бакеты были
                // дезинформацией (BLE всегда хардкод 0). Честно: одна секция
                // «обнаружено рядом» со всеми найденными узлами независимо от
                // того, по какому транспорту пришёл announce.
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
                                    RoundedCornerShape(12.dp),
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
            item {
                GroupHeader(MaterialTheme.minColors.text3, stringResource(R.string.nearby_bignet), -1)
            }
            item {
                Text(
                    stringResource(R.string.big_net_off),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(MaterialTheme.colorScheme.surface)
                        .padding(16.dp),
                )
            }
        }
        BottomTabBar(current = current, onTab = onTab)
    }
}

@Composable
private fun GroupHeader(dot: androidx.compose.ui.graphics.Color, label: String, count: Int) {
    Row(
        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        androidx.compose.foundation.layout.Box(
            modifier = Modifier.size(8.dp).clip(CircleShape).background(dot),
        )
        Text(
            label.uppercase(),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.labelMedium,
        )
        if (count >= 0) {
            Text(
                "· $count",
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
