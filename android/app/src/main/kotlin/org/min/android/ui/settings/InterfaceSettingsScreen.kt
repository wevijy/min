// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.ActivityNotFoundException
import org.min.android.ui.theme.MinSpacing
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import org.min.android.store.InterfaceStore
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.switchRow
import org.min.android.ui.theme.AccentChoicesDark
import org.min.android.ui.theme.AccentChoicesLight
import org.min.android.ui.theme.LocalIsDarkTheme
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.PalADarkPrimaryFg
import org.min.android.ui.theme.PalALightPrimaryFg
import org.min.android.ui.theme.minColors

/**
 * UI-REDESIGN M4 "Interface" + IFACE-BACKING: appearance controls
 * connected to the persistent [InterfaceStore] (theme/accent/text size/
 * wallpaper/read-receipt). A write through the store setter
 * survives a restart at once, and (for theme/accent/size) recomposes the whole
 * UI through MainActivity. The delivery-detail and autoplay rows were removed
 * (TASK-434, decided 2026-10-20): one changed only a tick's colour, the other had no trigger.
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
                LanguageRow()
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
                ToggleRow(
                    title = stringResource(R.string.iface_show_read),
                    subtitle = stringResource(R.string.iface_show_read_sub),
                    on = store.showRead,
                    onChange = { store.setShowRead(it) },
                )
            }
            Spacer(modifier = Modifier.height(MinSpacing.s24))
        }
    }
}

/**
 * Opens the language picker: on Android 13+ the per-app one (the app's
 * languages come from the generated locale config), below that the system
 * language settings, which the app follows.
 */
@Composable
private fun LanguageRow() {
    val ctx = LocalContext.current
    val locale = LocalConfiguration.current.locales[0]
    val current = locale.getDisplayLanguage(locale).replaceFirstChar { it.titlecase(locale) }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(role = Role.Button) {
                val system = Intent(Settings.ACTION_LOCALE_SETTINGS)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    val perApp = Intent(
                        Settings.ACTION_APP_LOCALE_SETTINGS,
                        Uri.fromParts("package", ctx.packageName, null),
                    )
                    // Some vendor builds drop the per-app screen; the system one stays.
                    try {
                        ctx.startActivity(perApp)
                    } catch (_: ActivityNotFoundException) {
                        ctx.startActivity(system)
                    }
                } else {
                    ctx.startActivity(system)
                }
            }
            .heightIn(min = MinDimens.touchTarget)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s16),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Text(
            stringResource(R.string.iface_language),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.weight(1f),
        )
        Text(current, color = MaterialTheme.minColors.text2, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
internal fun ToggleRow(
    title: String,
    on: Boolean,
    onChange: (Boolean) -> Unit,
    subtitle: String? = null,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .switchRow(on = on, onChange = onChange)
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s16),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.bodyLarge)
            if (subtitle != null) {
                Text(
                    subtitle,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = MinSpacing.s2),
                )
            }
        }
        Switch(checked = on, onCheckedChange = null)
    }
}

@Composable
internal fun AccentRow(selected: Int, onSelect: (Int) -> Unit) {
    // IFACE-BACKING: the swatches are a stable accent palette (as in the MinTheme remap),
    // NOT the live colorScheme.primary: otherwise the chosen accent would overwrite
    // primary and swatch 0 would duplicate the chosen colour.
    val dark = LocalIsDarkTheme.current
    val swatches = if (dark) AccentChoicesDark else AccentChoicesLight
    val checkTint = if (dark) PalADarkPrimaryFg else PalALightPrimaryFg
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = MinSpacing.s16, end = MinSpacing.s8, top = MinSpacing.s4, bottom = MinSpacing.s4),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Text(
            stringResource(R.string.iface_accent),
            color = MaterialTheme.colorScheme.onSurface,
            style = MaterialTheme.typography.bodyLarge,
            modifier = Modifier.weight(1f),
        )
        // TASK-190: each swatch is a radio button with a 48 dp target around the
        // 28 dp circle; the check mark carries the selection besides the colour.
        Row(modifier = Modifier.selectableGroup()) {
            swatches.forEachIndexed { i, c ->
                val label = stringResource(R.string.iface_accent_option, i + 1, swatches.size)
                Box(
                    modifier = Modifier
                        .size(MinDimens.touchTarget)
                        .clip(CircleShape)
                        .selectable(selected = i == selected, role = Role.RadioButton, onClick = { onSelect(i) })
                        .semantics { contentDescription = label }
                        .padding(MinSpacing.s12)
                        .clip(CircleShape)
                        .background(c)
                        .then(
                            if (i == selected) {
                                Modifier.border(2.dp, MaterialTheme.colorScheme.onSurface, CircleShape)
                            } else {
                                Modifier
                            },
                        ),
                    contentAlignment = Alignment.Center,
                ) {
                    if (i == selected) {
                        Icon(
                            Icons.Filled.Check,
                            contentDescription = null,
                            tint = checkTint,
                            modifier = Modifier.size(16.dp),
                        )
                    }
                }
            }
        }
    }
}

@Composable
internal fun SegmentRow(
    title: String,
    options: List<String>,
    selected: Int,
    onSelect: (Int) -> Unit,
) {
    TitleBesideOrAbove(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s16),
        title = {
            Text(
                title,
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.bodyLarge,
            )
        },
    ) {
        // TASK-190: segments are radio buttons; the 3 dp inset lives inside each
        // one, so the touch target spans the full 48 dp height of the strip.
        Row(
            modifier = Modifier
                .clip(MinShapes.segment)
                .background(MaterialTheme.minColors.surface2)
                .selectableGroup(),
        ) {
            options.forEachIndexed { i, label ->
                val active = i == selected
                Box(
                    modifier = Modifier
                        .heightIn(min = MinDimens.touchTarget)
                        .selectable(selected = active, role = Role.RadioButton, onClick = { onSelect(i) })
                        .padding(MinSpacing.s4)
                        .clip(MinShapes.segmentButton)
                        .background(if (active) MaterialTheme.colorScheme.surface else Color.Transparent)
                        .padding(horizontal = MinSpacing.s16),
                    contentAlignment = Alignment.Center,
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

/**
 * TASK-453: [title] stands beside [control] while it fits there on one line,
 * and above it otherwise. With a weighted title the control took its full width
 * first, and on a narrow screen with a large font the title broke inside a word
 * («wallpape / r», Russian one letter per line). Two lines beside the strip read
 * worse than one above it, so the test is the whole title, not its longest word.
 */
@Composable
private fun TitleBesideOrAbove(
    modifier: Modifier = Modifier,
    title: @Composable () -> Unit,
    control: @Composable () -> Unit,
) {
    Layout(contents = listOf(title, control), modifier = modifier) { (titles, controls), constraints ->
        val titleItem = titles.single()
        val controlItem = controls.single()
        val width = constraints.maxWidth
        val gap = 12.dp.roundToPx()
        val controlWidth = controlItem.maxIntrinsicWidth(Constraints.Infinity).coerceAtMost(width)
        if (titleItem.maxIntrinsicWidth(Constraints.Infinity) + gap + controlWidth <= width) {
            val controlPlaced = controlItem.measure(Constraints(maxWidth = controlWidth))
            val titlePlaced = titleItem.measure(Constraints(maxWidth = width - gap - controlPlaced.width))
            val height = maxOf(titlePlaced.height, controlPlaced.height)
            layout(width, height) {
                titlePlaced.place(0, (height - titlePlaced.height) / 2)
                controlPlaced.place(width - controlPlaced.width, (height - controlPlaced.height) / 2)
            }
        } else {
            val titlePlaced = titleItem.measure(Constraints(maxWidth = width))
            val controlPlaced = controlItem.measure(Constraints(maxWidth = width))
            val below = titlePlaced.height + 8.dp.roundToPx()
            layout(width, below + controlPlaced.height) {
                titlePlaced.place(0, 0)
                controlPlaced.place(0, below)
            }
        }
    }
}
