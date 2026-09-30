// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import org.min.android.InterfaceStore
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.Toggle
import org.min.android.ui.components.switchRow
import org.min.android.ui.theme.AccentChoicesDark
import org.min.android.ui.theme.AccentChoicesLight
import org.min.android.ui.theme.LocalIsDarkTheme
import org.min.android.ui.theme.minColors

/**
 * UI-REDESIGN M4 «Интерфейс» + IFACE-BACKING: контролы оформления,
 * подключённые к персистентному [InterfaceStore] (тема/акцент/размер текста/
 * обои/read-receipt/delivery-detail/autoplay). Запись через store-сеттер
 * сразу переживает рестарт и (для темы/акцента/размера) перекомпозирует весь
 * UI через MainActivity. Autoplay — пока stub (нет триггера авто-проигрывания).
 */
@Composable
fun InterfaceSettingsScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val store = remember(ctx) { MinApp.from(ctx).interfaceStore }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.iface_title), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            SectionLabel(stringResource(R.string.iface_appearance))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                AccentRow(selected = store.accentIndex, onSelect = { store.setAccentIndex(it) })
                SegmentRow(
                    title = stringResource(R.string.iface_dark_theme),
                    options = listOf(
                        stringResource(R.string.iface_theme_system),
                        stringResource(R.string.iface_theme_light),
                        stringResource(R.string.iface_theme_dark),
                    ),
                    selected = store.themeMode.ordinal,
                    onSelect = { store.setThemeMode(InterfaceStore.ThemeMode.entries[it]) },
                )
                SegmentRow(
                    title = stringResource(R.string.iface_wallpaper),
                    options = listOf(
                        stringResource(R.string.iface_wallpaper_none),
                        stringResource(R.string.iface_wallpaper_warm),
                        stringResource(R.string.iface_wallpaper_cool),
                    ),
                    selected = store.wallpaper,
                    onSelect = { store.setWallpaper(it) },
                )
                SegmentRow(
                    title = stringResource(R.string.iface_text_size),
                    options = listOf("S", "M", "L"),
                    selected = store.textSize,
                    onSelect = { store.setTextSize(it) },
                )
            }

            SectionLabel(stringResource(R.string.iface_messages))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                SegmentRow(
                    title = stringResource(R.string.iface_delivery),
                    options = listOf(
                        stringResource(R.string.iface_delivery_min),
                        stringResource(R.string.iface_delivery_full),
                    ),
                    selected = if (store.deliveryDetailed) 1 else 0,
                    onSelect = { store.setDeliveryDetailed(it == 1) },
                )
                ToggleRow(
                    title = stringResource(R.string.iface_show_read),
                    subtitle = stringResource(R.string.iface_show_read_sub),
                    on = store.showRead,
                    onChange = { store.setShowRead(it) },
                )
                ToggleRow(
                    title = stringResource(R.string.iface_autoplay),
                    on = store.autoplayNotes,
                    onChange = { store.setAutoplayNotes(it) },
                )
            }
            Spacer(modifier = Modifier.height(24.dp))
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
private fun ToggleRow(
    title: String,
    on: Boolean,
    onChange: (Boolean) -> Unit,
    subtitle: String? = null,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .switchRow(on = on, onChange = onChange)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.bodyLarge)
            if (subtitle != null) {
                Text(
                    subtitle,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = 2.dp),
                )
            }
        }
        Toggle(on = on)
    }
}

@Composable
private fun AccentRow(selected: Int, onSelect: (Int) -> Unit) {
    // IFACE-BACKING: свотчи — стабильная accent-палитра (как в MinTheme-ремапе),
    // НЕ живой colorScheme.primary: иначе выбранный акцент перезаписывал бы
    // primary и свотч 0 дублировал бы выбранный цвет.
    val swatches = if (LocalIsDarkTheme.current) AccentChoicesDark else AccentChoicesLight
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            stringResource(R.string.iface_accent),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.weight(1f),
        )
        swatches.forEachIndexed { i, c ->
            Box(
                modifier = Modifier
                    .size(28.dp)
                    .clip(CircleShape)
                    .background(c)
                    .then(
                        if (i == selected) {
                            Modifier.border(2.dp, MaterialTheme.colorScheme.onSurface, CircleShape)
                        } else {
                            Modifier
                        },
                    )
                    .clickable { onSelect(i) },
            )
        }
    }
}

@Composable
private fun SegmentRow(
    title: String,
    options: List<String>,
    selected: Int,
    onSelect: (Int) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            title,
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.weight(1f),
        )
        Row(
            modifier = Modifier
                .clip(RoundedCornerShape(10.dp))
                .background(MaterialTheme.minColors.surface2)
                .padding(3.dp),
            horizontalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            options.forEachIndexed { i, label ->
                val active = i == selected
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(if (active) MaterialTheme.colorScheme.surface else Color.Transparent)
                        .clickable { onSelect(i) }
                        .padding(horizontal = 14.dp, vertical = 6.dp),
                ) {
                    Text(
                        label,
                        color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                    )
                }
            }
        }
    }
}
