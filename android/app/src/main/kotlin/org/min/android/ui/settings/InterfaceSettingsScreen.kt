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
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.Toggle
import org.min.android.ui.theme.minColors

/**
 * UI-REDESIGN M4 «Интерфейс» — design-first визуальная оболочка оформления.
 * Контролы держат локальное (non-persisted) состояние; backing-фичи (тема,
 * read-receipt, delivery-detail, обои, размер текста, autoplay) подключаются
 * отдельной задачей «под дизайн» (решение автора 2026-06-25: сначала дизайн).
 */
@Composable
fun InterfaceSettingsScreen(onBack: () -> Unit) {
    var accent by rememberSaveable { mutableIntStateOf(0) }
    var darkTheme by rememberSaveable { mutableStateOf(true) }
    var textSize by rememberSaveable { mutableIntStateOf(1) }
    var deliveryDetailed by rememberSaveable { mutableStateOf(false) }
    var showRead by rememberSaveable { mutableStateOf(true) }
    var autoplayNotes by rememberSaveable { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.iface_title), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            SectionLabel(stringResource(R.string.iface_appearance))
            Column(modifier = Modifier.background(MaterialTheme.colorScheme.surface)) {
                AccentRow(selected = accent, onSelect = { accent = it })
                ToggleRow(
                    title = stringResource(R.string.iface_dark_theme),
                    on = darkTheme,
                    onChange = { darkTheme = it },
                )
                NavRow(
                    title = stringResource(R.string.iface_wallpaper),
                    subtitle = stringResource(R.string.iface_wallpaper_sub),
                    onClick = {},
                )
                SegmentRow(
                    title = stringResource(R.string.iface_text_size),
                    options = listOf("S", "M", "L"),
                    selected = textSize,
                    onSelect = { textSize = it },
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
                    selected = if (deliveryDetailed) 1 else 0,
                    onSelect = { deliveryDetailed = it == 1 },
                )
                ToggleRow(
                    title = stringResource(R.string.iface_show_read),
                    subtitle = stringResource(R.string.iface_show_read_sub),
                    on = showRead,
                    onChange = { showRead = it },
                )
                ToggleRow(
                    title = stringResource(R.string.iface_autoplay),
                    on = autoplayNotes,
                    onChange = { autoplayNotes = it },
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
            .clickable { onChange(!on) }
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
        Toggle(on = on, onChange = onChange)
    }
}

@Composable
private fun NavRow(title: String, subtitle: String, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.bodyLarge)
            Text(
                subtitle,
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(top = 2.dp),
            )
        }
        Icon(MinIcons.Chevron, null, tint = MaterialTheme.minColors.text3)
    }
}

@Composable
private fun AccentRow(selected: Int, onSelect: (Int) -> Unit) {
    val swatches = listOf(
        MaterialTheme.colorScheme.primary,
        MaterialTheme.minColors.accent,
        MaterialTheme.minColors.ok,
        MaterialTheme.colorScheme.error,
    )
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
