// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.background

import androidx.compose.foundation.border

import androidx.compose.foundation.layout.Arrangement

import androidx.compose.foundation.layout.Box

import androidx.compose.foundation.layout.Column

import androidx.compose.foundation.layout.Row

import androidx.compose.ui.text.style.TextAlign

import androidx.compose.foundation.layout.Spacer

import androidx.compose.foundation.layout.fillMaxSize

import androidx.compose.foundation.layout.fillMaxWidth

import androidx.compose.foundation.layout.height

import androidx.compose.foundation.layout.heightIn

import androidx.compose.foundation.layout.padding

import androidx.compose.foundation.layout.size

import androidx.compose.foundation.layout.widthIn

import androidx.compose.foundation.rememberScrollState

import androidx.compose.foundation.selection.selectable

import androidx.compose.foundation.selection.selectableGroup

import androidx.compose.foundation.shape.CircleShape

import androidx.compose.foundation.verticalScroll

import androidx.compose.material3.Icon

import androidx.compose.material3.MaterialTheme

import androidx.compose.material3.Text

import androidx.compose.runtime.Composable

import androidx.compose.runtime.remember

import androidx.compose.ui.Alignment

import androidx.compose.ui.Modifier

import androidx.compose.ui.draw.clip

import androidx.compose.ui.graphics.Color

import androidx.compose.ui.graphics.vector.ImageVector

import androidx.compose.ui.layout.Layout

import androidx.compose.ui.platform.LocalConfiguration

import androidx.compose.ui.platform.LocalContext

import androidx.compose.ui.res.stringResource

import androidx.compose.ui.semantics.Role

import androidx.compose.ui.semantics.contentDescription

import androidx.compose.ui.semantics.semantics

import androidx.compose.ui.text.TextStyle

import androidx.compose.ui.text.font.FontWeight

import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp

import androidx.compose.ui.unit.dp

import org.min.android.MinApp

import org.min.android.R

import org.min.android.store.InterfaceStore

import org.min.android.ui.components.Choice

import org.min.android.ui.components.ChoiceList

import org.min.android.ui.components.ChoiceValueRow

import org.min.android.ui.components.MinIcons

import org.min.android.ui.components.ScreenHeader

import org.min.android.ui.components.SettingsGroup

import org.min.android.ui.components.SettingsIconSize

import org.min.android.ui.components.SettingsRow

import org.min.android.ui.components.SettingsStackRow

import org.min.android.ui.components.Trailing

import org.min.android.ui.theme.AccentChoicesDark

import org.min.android.ui.theme.AccentChoicesLight

import org.min.android.ui.theme.LocalIsDarkTheme

import org.min.android.ui.theme.MinDimens

import org.min.android.ui.theme.MinPreviewSurface

import org.min.android.ui.theme.MinPreviews

import org.min.android.ui.theme.MinShapes

import org.min.android.ui.theme.MinSpacing

import org.min.android.ui.theme.PalADarkPrimaryFg

import org.min.android.ui.theme.PalALightPrimaryFg

import org.min.android.ui.theme.chatWallpaperColor

import org.min.android.ui.theme.minColors


/**
 * UI-REDESIGN M4 + IFACE-BACKING, TASK-674 (6.1): "Appearance" (was
 * "Interface"). A live sample of a chat on top changes with the theme, the
 * colour, the wallpaper and the text size; pictures stand where a picture
 * says more than a word (the wallpapers, the letters of the sizes). Each
 * write goes through the persistent [InterfaceStore] and survives a restart.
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
            SettingsGroup { ChatSample(wallpaper = store.wallpaper) }
            SettingsGroup {
                SegmentRow(
                    title = stringResource(R.string.iface_dark_theme),
                    modifier = Modifier.settingTag(Setting.THEME),
                    icon = MinIcons.Contrast,
                    options = listOf(
                        stringResource(R.string.iface_theme_system),
                        stringResource(R.string.iface_theme_light),
                        stringResource(R.string.iface_theme_dark),
                    ),
                    selected = store.themeMode.ordinal,
                    onSelect = { store.setThemeMode(InterfaceStore.ThemeMode.entries[it]) },
                )
                AccentRow(
                    selected = store.accentIndex,
                    onSelect = { store.setAccentIndex(it) },
                    modifier = Modifier.settingTag(Setting.ACCENT),
                )
                SettingsStackRow(
                    title = stringResource(R.string.iface_wallpaper),
                    modifier = Modifier.settingTag(Setting.WALLPAPER),
                    icon = MinIcons.Image,
                ) {
                    WallpaperChoices(selected = store.wallpaper, onSelect = { store.setWallpaper(it) })
                }
                SegmentRow(
                    title = stringResource(R.string.iface_text_size),
                    modifier = Modifier.settingTag(Setting.TEXT_SIZE),
                    icon = MinIcons.TextSize,
                    subtitle = stringResource(R.string.iface_text_size_sub),
                    options = List(3) { stringResource(R.string.iface_text_size_letter) },
                    descriptions = listOf(
                        stringResource(R.string.iface_text_size_s),
                        stringResource(R.string.iface_text_size_m),
                        stringResource(R.string.iface_text_size_l),
                    ),
                    styles = listOf(
                        MaterialTheme.typography.bodySmall,
                        MaterialTheme.typography.bodyLarge,
                        MaterialTheme.typography.headlineSmall,
                    ),
                    selected = store.textSize,
                    onSelect = { store.setTextSize(it) },
                )
                LanguageRow()
            }
            Spacer(modifier = Modifier.height(MinSpacing.s24))
        }
    }
}

/** Two bubbles on the chosen wallpaper: the theme, the colour and the text size at work. */
@Composable
private fun ChatSample(wallpaper: Int) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(chatWallpaperColor(wallpaper, MaterialTheme.colorScheme.background))
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s16),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        SampleBubble(
            text = stringResource(R.string.iface_preview_them),
            time = stringResource(R.string.iface_preview_time_them),
            mine = false,
        )
        SampleBubble(
            text = stringResource(R.string.iface_preview_me),
            time = stringResource(R.string.iface_preview_time_me),
            mine = true,
            modifier = Modifier.align(Alignment.End),
        )
    }
}

@Composable
private fun SampleBubble(text: String, time: String, mine: Boolean, modifier: Modifier = Modifier) {
    val ink = if (mine) MaterialTheme.minColors.bubbleMeInk else MaterialTheme.colorScheme.onSurface
    Row(
        modifier = modifier
            .widthIn(max = SampleBubbleMax)
            .clip(if (mine) MinShapes.bubbleMine else MinShapes.bubbleTheirs)
            .background(if (mine) MaterialTheme.minColors.bubbleMe else MaterialTheme.minColors.bubbleThem)
            .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s8),
        verticalAlignment = Alignment.Bottom,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        Text(text, color = ink, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f, fill = false))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                time,
                color = if (mine) MaterialTheme.minColors.bubbleMeMeta else MaterialTheme.minColors.text3,
                style = MaterialTheme.typography.labelMedium,
            )
            if (mine) Icon(MinIcons.Check2, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(16.dp))
        }
    }
}

/** The widest a sample bubble grows, as a bubble in a chat. */
private val SampleBubbleMax = 260.dp

/** The three wallpapers as small samples of a chat, each a radio button. */
@Composable
private fun WallpaperChoices(selected: Int, onSelect: (Int) -> Unit) {
    val labels = listOf(
        stringResource(R.string.iface_wallpaper_none),
        stringResource(R.string.iface_wallpaper_warm),
        stringResource(R.string.iface_wallpaper_cool),
    )
    EqualColumns(
        gap = MinSpacing.s8,
        modifier = Modifier.padding(top = MinSpacing.s8).fillMaxWidth().selectableGroup(),
    ) {
        labels.forEachIndexed { i, label ->
            val active = i == selected
            Column(
                modifier = Modifier
                    .clip(MinShapes.segment)
                    .selectable(selected = active, role = Role.RadioButton, onClick = { onSelect(i) })
                    .padding(MinSpacing.s2),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(WallpaperSample)
                        .clip(MinShapes.segment)
                        .background(chatWallpaperColor(i, MaterialTheme.colorScheme.background))
                        .border(
                            if (active) 2.dp else 1.dp,
                            if (active) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.border,
                            MinShapes.segment,
                        )
                        .padding(horizontal = MinSpacing.s8),
                    verticalArrangement = Arrangement.spacedBy(MinSpacing.s4, Alignment.CenterVertically),
                ) {
                    Box(Modifier.fillMaxWidth(0.6f).height(SampleLine).clip(CircleShape).background(MaterialTheme.minColors.bubbleThem))
                    Box(
                        Modifier.align(Alignment.End).fillMaxWidth(0.5f).height(SampleLine).clip(CircleShape)
                            .background(MaterialTheme.minColors.bubbleMe),
                    )
                }
                Text(
                    label,
                    color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                    modifier = Modifier.padding(top = MinSpacing.s4),
                )
            }
        }
    }
}

private val WallpaperSample = 56.dp
private val SampleLine = 8.dp

/**
 * TASK-814: [content]'s items in equal columns, as many to a line as leave
 * each its longest word ([columnsThatFit]); with three to a line «Прохладные»
 * broke inside the word at font 1.3 on a 360 dp phone.
 */
@Composable
private fun EqualColumns(gap: Dp, modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Layout(content = content, modifier = modifier) { items, constraints ->
        val width = constraints.maxWidth
        val gapPx = gap.roundToPx()
        val widest = items.maxOfOrNull { it.minIntrinsicWidth(Constraints.Infinity) } ?: 0
        val perLine = columnsThatFit(items.size, widest, width, gapPx)
        val column = (width - gapPx * (perLine - 1)) / perLine
        val lines = items.chunked(perLine).map { line ->
            val height = line.maxOf { it.minIntrinsicHeight(column) }
            line.map { it.measure(Constraints.fixed(column, height)) }
        }
        val height = lines.sumOf { it.first().height } + gapPx * (lines.size - 1)
        layout(width, height) {
            var y = 0
            lines.forEach { line ->
                line.forEachIndexed { i, p -> p.place(i * (column + gapPx), y) }
                y += line.first().height + gapPx
            }
        }
    }
}

/**
 * How many of [count] equal columns go to a line of [total] px with [gap]
 * between them, so each is at least [widest] wide: the most that fit, at
 * least one.
 */
internal fun columnsThatFit(count: Int, widest: Int, total: Int, gap: Int): Int =
    (count downTo 1).firstOrNull { k -> (total - gap * (k - 1)) / k >= widest } ?: 1

/**
 * TASK-816 (decided 2026-12-16): the language is chosen here, not in the
 * phone's settings — "as on the phone" or one of the languages Min ships,
 * each named in itself with its English name under it ([languageOptions]).
 * The choice applies at once ([AppLanguage.choose] recreates the screen in
 * it) and survives a restart. TASK-764: in "Appearance", the last row.
 */
@Composable
private fun LanguageRow() {
    val ctx = LocalContext.current
    val configuration = LocalConfiguration.current
    val systemLabel = stringResource(R.string.iface_language_system)
    val options = remember(configuration, systemLabel) {
        languageOptions(systemLabel, android.content.res.Resources.getSystem().configuration.locales[0])
    }
    val selected = remember(configuration) { selectedLanguage(options, AppLanguage.chosen(ctx)) }
    ChoiceValueRow(
        title = stringResource(R.string.iface_language),
        modifier = Modifier.settingTag(Setting.LANGUAGE),
        icon = MinIcons.Language,
        choices = options.map { Choice(it.name, it.english) },
        selected = selected,
        onSelect = { i -> if (i != selected) AppLanguage.choose(ctx, options[i].tag) },
    )
}

@Composable
internal fun AccentRow(selected: Int, onSelect: (Int) -> Unit, modifier: Modifier = Modifier) {
    // IFACE-BACKING: the swatches are a stable accent palette (as in the MinTheme remap),
    // NOT the live colorScheme.primary: otherwise the chosen accent would overwrite
    // primary and swatch 0 would duplicate the chosen colour.
    val dark = LocalIsDarkTheme.current
    val swatches = if (dark) AccentChoicesDark else AccentChoicesLight
    val checkTint = if (dark) PalADarkPrimaryFg else PalALightPrimaryFg
    // TASK-814: on a 360 dp phone the four 48 dp swatches left the weighted
    // title less than its first word («Основно|й цвет»). The title (with its
    // icon) stands beside the swatches while it fits on one line, else above
    // them; the swatches keep to the end of the row either way.
    TitleBesideOrAbove(
        modifier = modifier
            .fillMaxWidth()
            .padding(start = MinSpacing.s16, end = MinSpacing.s8, top = MinSpacing.s4, bottom = MinSpacing.s4),
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16),
            ) {
                Icon(MinIcons.Drop, null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(SettingsIconSize))
                Text(
                    stringResource(R.string.iface_accent),
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.labelLarge,
                )
            }
        },
    ) {
        // TASK-190: each swatch is a radio button with a 48 dp target around the
        // 24 dp circle; the check mark carries the selection besides the colour.
        Row(modifier = Modifier.selectableGroup(), horizontalArrangement = Arrangement.End) {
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
                            MinIcons.Check1,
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

/**
 * A strip of choices with its title (and [icon], [subtitle]). [descriptions]
 * name the options for a screen reader where the visible label is a picture
 * (the three "A" of the text size); [styles] draw each label in its own size.
 */
@Composable
internal fun SegmentRow(
    title: String,
    options: List<String>,
    selected: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
    icon: ImageVector? = null,
    subtitle: String? = null,
    descriptions: List<String>? = null,
    styles: List<TextStyle>? = null,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16),
    ) {
        if (icon != null) {
            Icon(icon, null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(SettingsIconSize))
        }
        TitleBesideOrAbove(
            modifier = Modifier.weight(1f),
            title = {
                Column {
                    Text(title, color = MaterialTheme.colorScheme.onSurface, style = MaterialTheme.typography.labelLarge)
                    if (subtitle != null) {
                        Text(
                            subtitle,
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(top = MinSpacing.s2),
                        )
                    }
                }
            },
        ) {
            SegmentStrip(options, selected, onSelect, descriptions, styles)
        }
    }
}

/**
 * TASK-190: segments are radio buttons; the inset lives inside each one, so
 * the touch target spans the full 48 dp height of the strip. TASK-674: the
 * strip spans its row. While every label fits on one line, each segment gets
 * its label's width plus an equal part of what is left (so «Как в телефоне»
 * stays one line beside «Тёмная»); when they do not fit, each first gets
 * room for its longest word and the rest goes where the lines are longest,
 * so a label wraps between words, not inside one. All take the height of
 * the tallest, so the selection reads the same in each. When not even the
 * words fit (a large font on a narrow phone), the segments stand one under
 * another across the row rather than break a word or leave the screen.
 */
@Composable
private fun SegmentStrip(
    options: List<String>,
    selected: Int,
    onSelect: (Int) -> Unit,
    descriptions: List<String>?,
    styles: List<TextStyle>?,
) {
    Layout(
        modifier = Modifier
            .clip(MinShapes.segment)
            .background(MaterialTheme.minColors.surface2)
            .selectableGroup(),
        content = {
            options.forEachIndexed { i, label ->
                val active = i == selected
                val description = descriptions?.getOrNull(i)
                Box(
                    modifier = Modifier
                        .heightIn(min = MinDimens.touchTarget)
                        .selectable(selected = active, role = Role.RadioButton, onClick = { onSelect(i) })
                        .then(if (description != null) Modifier.semantics { contentDescription = description } else Modifier)
                        .padding(MinSpacing.s4)
                        .clip(MinShapes.segmentButton)
                        .background(if (active) MaterialTheme.colorScheme.surface else Color.Transparent)
                        .heightIn(min = SegmentInner)
                        // TASK-675 (2): with 12 dp a side «Как в телефоне» broke
                        // into two lines on a 411 dp phone at font 1.0.
                        .padding(horizontal = MinSpacing.s8),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        label,
                        color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text2,
                        style = styles?.getOrNull(i) ?: MaterialTheme.typography.labelLarge,
                        fontWeight = if (active) FontWeight.SemiBold else FontWeight.Normal,
                        textAlign = TextAlign.Center,
                    )
                }
            }
        },
    ) { segments, constraints ->
        val natural = segments.map { it.maxIntrinsicWidth(Constraints.Infinity) }
        val shortest = segments.map { it.minIntrinsicWidth(Constraints.Infinity) }
        val widths = segmentWidths(natural, shortest, if (constraints.hasBoundedWidth) constraints.maxWidth else null)
        if (widths == null) {
            val placed = segments.map { it.measure(constraints.copy(minWidth = constraints.maxWidth, minHeight = 0)) }
            return@Layout layout(constraints.maxWidth, placed.sumOf { it.height }) {
                var y = 0
                placed.forEach {
                    it.place(0, y)
                    y += it.height
                }
            }
        }
        val height = maxOf(
            segments.indices.maxOf { segments[it].minIntrinsicHeight(widths[it]) },
            constraints.minHeight,
        )
        val placed = segments.mapIndexed { i, m -> m.measure(Constraints.fixed(widths[i], height)) }
        layout(widths.sum(), height) {
            var x = 0
            placed.forEach {
                it.place(x, 0)
                x += it.width
            }
        }
    }
}

/**
 * The width of each segment within [total]: its [natural] (one-line) width
 * plus an equal part of the room left; when the lines do not fit, its
 * [shortest] width (the longest word) plus a part of the rest in proportion
 * to how much longer its line is. Null when not even the words fit: then
 * the segments are stacked. Unbounded, the natural widths.
 */
internal fun segmentWidths(natural: List<Int>, shortest: List<Int>, total: Int?): List<Int>? {
    if (total == null) return natural
    val n = natural.size
    val base = when {
        natural.sum() <= total -> natural.map { it + (total - natural.sum()) / n }
        shortest.sum() <= total -> {
            val room = total - shortest.sum()
            val wish = natural.indices.sumOf { natural[it] - shortest[it] }.coerceAtLeast(1)
            natural.indices.map { shortest[it] + (natural[it] - shortest[it]) * room / wish }
        }
        else -> return null
    }
    // The rounding remainder goes to the last segment, so the strip ends at its edge.
    return base.mapIndexed { i, w -> if (i == n - 1) w + total - base.sum() else w }
}

/** Height of a segment's own pill inside its 48 dp target. */
private val SegmentInner = 40.dp

/**
 * TASK-453: [title] stands beside [control] while it fits there on one line,
 * and above it otherwise, the control then across the row. With a weighted
 * title the control took its full width first, and on a narrow screen with
 * a large font the title broke inside a word («wallpape / r», Russian one
 * letter per line). Two lines beside the strip read worse than one above it,
 * so the test is the whole title, not its longest word.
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
            val controlPlaced = controlItem.measure(Constraints.fixedWidth(controlWidth))
            val titlePlaced = titleItem.measure(Constraints(maxWidth = width - gap - controlPlaced.width))
            val height = maxOf(titlePlaced.height, controlPlaced.height)
            layout(width, height) {
                titlePlaced.place(0, (height - titlePlaced.height) / 2)
                controlPlaced.place(width - controlPlaced.width, (height - controlPlaced.height) / 2)
            }
        } else {
            val titlePlaced = titleItem.measure(Constraints(maxWidth = width))
            val controlPlaced = controlItem.measure(Constraints.fixedWidth(width))
            val below = titlePlaced.height + 8.dp.roundToPx()
            layout(width, below + controlPlaced.height) {
                titlePlaced.place(0, 0)
                controlPlaced.place(0, below)
            }
        }
    }
}

@MinPreviews
@Composable
private fun AppearancePreview() {
    MinPreviewSurface {
        Column {
            SettingsGroup { ChatSample(wallpaper = 1) }
            SettingsGroup {
                SegmentRow(
                    title = stringResource(R.string.iface_dark_theme),
                    icon = MinIcons.Contrast,
                    options = listOf(
                        stringResource(R.string.iface_theme_system),
                        stringResource(R.string.iface_theme_light),
                        stringResource(R.string.iface_theme_dark),
                    ),
                    selected = 0,
                    onSelect = {},
                )
                AccentRow(selected = 0, onSelect = {})
                SettingsStackRow(title = stringResource(R.string.iface_wallpaper), icon = MinIcons.Image) {
                    WallpaperChoices(selected = 1, onSelect = {})
                }
                SegmentRow(
                    title = stringResource(R.string.iface_text_size),
                    icon = MinIcons.TextSize,
                    subtitle = stringResource(R.string.iface_text_size_sub),
                    options = List(3) { stringResource(R.string.iface_text_size_letter) },
                    styles = listOf(
                        MaterialTheme.typography.bodySmall,
                        MaterialTheme.typography.bodyLarge,
                        MaterialTheme.typography.headlineSmall,
                    ),
                    selected = 1,
                    onSelect = {},
                )
            }
        }
    }
}

/** TASK-816: the language picker's list, as its sheet shows it (Russian chosen, a German phone). */
@MinPreviews
@Composable
private fun LanguageListPreview() {
    MinPreviewSurface {
        val options = languageOptions(stringResource(R.string.iface_language_system), java.util.Locale.GERMAN)
        ChoiceList(
            title = stringResource(R.string.iface_language),
            choices = options.map { Choice(it.name, it.english) },
            selected = selectedLanguage(options, "ru"),
            onSelect = {},
        )
    }
}
