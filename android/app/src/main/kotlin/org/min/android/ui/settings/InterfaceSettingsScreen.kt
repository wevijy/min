// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.Canvas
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.roundToInt
import org.min.android.MinApp
import org.min.android.R
import org.min.android.store.InterfaceStore
import org.min.android.store.InterfaceStore.ThemeMode
import org.min.android.ui.components.Choice
import org.min.android.ui.components.ChoiceList
import org.min.android.ui.components.ChoiceValueRow
import org.min.android.ui.components.GlassSolidReason
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.systemGlassSolidReason
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsIconSize
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.Trailing
import org.min.android.ui.theme.AccentChoicesDark
import org.min.android.ui.theme.AccentChoicesLight
import org.min.android.ui.theme.ChatWallpaper
import org.min.android.ui.theme.LocalIsDarkTheme
import org.min.android.ui.theme.MESSAGE_TEXT_SP_RANGE
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.PalADarkPrimaryFg
import org.min.android.ui.theme.PalALightPrimaryFg
import org.min.android.ui.theme.TabularFigures
import org.min.android.ui.theme.chatWallpaper
import org.min.android.ui.theme.feedPill
import org.min.android.ui.theme.messageText
import org.min.android.ui.theme.minColorScheme
import org.min.android.ui.theme.minColors
import org.min.android.ui.theme.minPalette

/**
 * UI-REDESIGN M4 + IFACE-BACKING, TASK-674 (6.1): "Appearance" (was
 * "Interface"). Each write goes through the persistent [InterfaceStore] and
 * survives a restart.
 *
 * TASK-815 (round 3, the mockup the user approved 2026-12-17): three blocks.
 * How a chat looks — the message text size on a slider, a live sample of a
 * chat at that size on the chosen wallpaper, and the way to the wallpaper
 * ([onOpenWallpaper]); the theme as three cards with pictures, and the
 * colour; the language.
 */
@Composable
fun InterfaceSettingsScreen(onBack: () -> Unit, onOpenWallpaper: () -> Unit) {
    val ctx = LocalContext.current
    val store = remember(ctx) { MinApp.from(ctx).interfaceStore }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.iface_title), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            MessageSizeGroup(store, onOpenWallpaper)
            // TASK-644: a contrast wish of the system makes the glass solid; say so here.
            SettingsGroup(label = stringResource(R.string.iface_dark_theme), footer = glassSolidNote()) {
                // One child, so the card draws no rule between the cards and the colour.
                Column {
                    ThemeCards(
                        selected = store.themeMode,
                        accent = store.accentIndex,
                        onSelect = { store.setThemeMode(it) },
                        modifier = Modifier.settingTag(Setting.THEME),
                    )
                    AccentRow(
                        selected = store.accentIndex,
                        onSelect = { store.setAccentIndex(it) },
                        modifier = Modifier.settingTag(Setting.ACCENT),
                    )
                }
            }
            SettingsGroup { LanguageRow() }
            Spacer(modifier = Modifier.height(MinSpacing.s24))
        }
    }
}

/** TASK-644: why the bars' glass is solid, or null when the system asks for nothing. */
@Composable
private fun glassSolidNote(): String? = when (systemGlassSolidReason()) {
    GlassSolidReason.CONTRAST -> stringResource(R.string.iface_glass_solid_contrast)
    GlassSolidReason.OUTLINE_TEXT -> stringResource(R.string.iface_glass_solid_outline)
    null -> null
}

/**
 * TASK-815: the slider, the sample it sizes and the way to the wallpaper,
 * on one card: the person sees what the size does to a chat while moving it.
 */
@Composable
private fun MessageSizeGroup(store: InterfaceStore, onOpenWallpaper: () -> Unit) {
    val wallpaper = chatWallpaper(store.wallpaper, store.wallpaperPattern)
    SettingsGroup(
        label = stringResource(R.string.iface_text_size),
        footer = stringResource(R.string.iface_text_size_footer),
    ) {
        Column {
            MessageSizeRow(
                sizeSp = store.messageTextSp,
                onChange = { store.setMessageTextSp(it) },
                modifier = Modifier.settingTag(Setting.TEXT_SIZE),
            )
            ChatSample(wallpaper)
        }
        SettingsRow(
            title = stringResource(R.string.iface_wallpaper),
            modifier = Modifier.settingTag(Setting.WALLPAPER),
            icon = MinIcons.Image,
            end = { WallpaperSwatch(wallpaper) },
            trailing = Trailing.Value(wallpaperName(store.wallpaper, store.wallpaperPattern)),
            onClick = onOpenWallpaper,
        )
    }
}

/**
 * TASK-815 AC#5: message text, 12–22 sp, a step at a time, the number
 * beside it. Each step is written at once, so the sample under the slider
 * (and every chat) follows the thumb. The two letters only picture small
 * and large; the slider speaks for itself.
 */
@Composable
internal fun MessageSizeRow(sizeSp: Int, onChange: (Int) -> Unit, modifier: Modifier = Modifier) {
    val label = stringResource(R.string.iface_text_size)
    val letter = stringResource(R.string.iface_text_size_letter)
    Row(
        modifier = modifier.fillMaxWidth().padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s4),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Text(
            letter,
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.clearAndSetSemantics {},
        )
        Slider(
            value = sizeSp.toFloat(),
            onValueChange = { v -> v.roundToInt().takeIf { it != sizeSp }?.let(onChange) },
            valueRange = MESSAGE_TEXT_SP_RANGE.first.toFloat()..MESSAGE_TEXT_SP_RANGE.last.toFloat(),
            steps = MESSAGE_TEXT_SP_RANGE.last - MESSAGE_TEXT_SP_RANGE.first - 1,
            // Eleven tick dots on the track read as clutter; the number beside it says the step.
            colors = SliderDefaults.colors(activeTickColor = Color.Transparent, inactiveTickColor = Color.Transparent),
            // A screen reader says the size, not a percentage of the track.
            modifier = Modifier.weight(1f).semantics {
                contentDescription = label
                stateDescription = sizeSp.toString()
            },
        )
        Text(
            letter,
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.headlineSmall,
            modifier = Modifier.clearAndSetSemantics {},
        )
        Box(
            modifier = Modifier
                .sizeIn(minWidth = SizeNumberWidth, minHeight = SizeNumberHeight)
                .clip(MinShapes.segmentButton)
                .background(MaterialTheme.minColors.surface2)
                .padding(horizontal = MinSpacing.s4)
                .clearAndSetSemantics {},
            contentAlignment = Alignment.Center,
        ) {
            Text(
                sizeSp.toString(),
                color = MaterialTheme.colorScheme.onSurface,
                style = MaterialTheme.typography.labelLarge.copy(fontFeatureSettings = TabularFigures),
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

private val SizeNumberWidth = 36.dp
private val SizeNumberHeight = 28.dp

/**
 * A date and two bubbles on [wallpaper]: the theme, the colour, the
 * wallpaper and the message size at work. [tall] gives the wallpaper
 * screen's larger sample.
 */
@Composable
internal fun ChatSample(wallpaper: ChatWallpaper, modifier: Modifier = Modifier, tall: Boolean = false) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .then(if (tall) Modifier.heightIn(min = TallSampleHeight) else Modifier)
            .chatWallpaper(wallpaper)
            .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s16),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s8, Alignment.CenterVertically),
    ) {
        Text(
            stringResource(R.string.chat_date_today),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.labelMedium,
            modifier = Modifier
                .align(Alignment.CenterHorizontally)
                .clip(MinShapes.datePill)
                .background(feedPill(MaterialTheme.colorScheme.surface))
                .padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s4),
        )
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

private val TallSampleHeight = 200.dp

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
        Text(text, color = ink, style = MaterialTheme.messageText, modifier = Modifier.weight(1f, fill = false))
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

/** The wallpaper in small, at the end of its row. */
@Composable
private fun WallpaperSwatch(wallpaper: ChatWallpaper) {
    Box(
        Modifier
            .size(WallpaperSwatchSize)
            .clip(MinShapes.mediaBadge)
            .chatWallpaper(wallpaper)
            .border(1.dp, MaterialTheme.minColors.border, MinShapes.mediaBadge),
    )
}

private val WallpaperSwatchSize = 22.dp

/** «Тёплые, Сеть», «Тёплые», «Сеть» or «Нет»: what the wallpaper row says it is. */
@Composable
private fun wallpaperName(color: Int, pattern: Int): String {
    val colorName = wallpaperColorNames().getOrNull(color).takeIf { color > 0 }
    val patternName = wallpaperPatternNames().getOrNull(pattern).takeIf { pattern > 0 }
    return when {
        colorName != null && patternName != null -> stringResource(R.string.iface_wallpaper_value, colorName, patternName)
        else -> colorName ?: patternName ?: stringResource(R.string.iface_wallpaper_none)
    }
}

/**
 * TASK-815 AC#4: the theme as three cards, each a picture of a chat in its
 * theme (the phone's one split corner to corner), one choice among them. The
 * pictures take the picked colour, as the app would.
 */
@Composable
internal fun ThemeCards(selected: ThemeMode, accent: Int, onSelect: (ThemeMode) -> Unit, modifier: Modifier = Modifier) {
    val labels = mapOf(
        ThemeMode.SYSTEM to stringResource(R.string.iface_theme_system),
        ThemeMode.LIGHT to stringResource(R.string.iface_theme_light),
        ThemeMode.DARK to stringResource(R.string.iface_theme_dark),
    )
    val light = remember(accent) { ThemeSample.of(dark = false, accent) }
    val dark = remember(accent) { ThemeSample.of(dark = true, accent) }
    EqualColumns(
        gap = MinSpacing.s8,
        modifier = modifier
            .padding(start = MinSpacing.s16, end = MinSpacing.s16, top = MinSpacing.s16, bottom = MinSpacing.s4)
            .fillMaxWidth()
            .selectableGroup(),
    ) {
        for (mode in ThemeMode.entries) {
            PictureChoice(
                label = labels.getValue(mode),
                selected = mode == selected,
                onClick = { onSelect(mode) },
                modifier = Modifier.testTag(themeCardTag(mode)),
            ) {
                Canvas(Modifier.fillMaxSize().testTag(THEME_CARD_PICTURE)) {
                    when (mode) {
                        ThemeMode.LIGHT -> drawThemeSample(light)
                        ThemeMode.DARK -> drawThemeSample(dark)
                        ThemeMode.SYSTEM -> {
                            drawThemeSample(light)
                            val corner = Path().apply {
                                moveTo(size.width, 0f)
                                lineTo(size.width, size.height)
                                lineTo(0f, size.height)
                                close()
                            }
                            clipPath(corner) { drawThemeSample(dark) }
                        }
                    }
                }
            }
        }
    }
}

/** Test tag of a theme card; the picture inside carries [THEME_CARD_PICTURE]. */
internal fun themeCardTag(mode: ThemeMode) = "theme_card:${mode.name}"

internal const val THEME_CARD_PICTURE = "theme_card_picture"

/** The colours a theme card draws: its theme's page, bubbles and accent, from the theme's own owners. */
private class ThemeSample(val page: Color, val them: Color, val rule: Color, val me: Color, val accent: Color) {
    companion object {
        fun of(dark: Boolean, accent: Int): ThemeSample {
            val scheme = minColorScheme(dark, accent)
            val palette = minPalette(dark, accent)
            return ThemeSample(scheme.background, palette.bubbleThem, palette.border, palette.bubbleMe, scheme.primary)
        }
    }
}

/** A chat in miniature: two of theirs, one of mine between them, and the accent's dot. */
private fun DrawScope.drawThemeSample(s: ThemeSample) {
    drawRect(s.page)
    val inset = MiniInset.toPx()
    val h = MiniBubbleHeight.toPx()
    val r = CornerRadius(h / 2)
    val them = listOf(MiniFirstTop to MINI_FIRST_WIDTH, MiniThirdTop to MINI_THIRD_WIDTH)
    for ((top, part) in them) {
        val at = Offset(inset, top.toPx())
        val sz = Size(size.width * part, h)
        drawRoundRect(s.them, at, sz, r)
        drawRoundRect(s.rule, at, sz, r, style = Stroke(1.dp.toPx()))
    }
    val mine = size.width * MINI_MINE_WIDTH
    drawRoundRect(s.me, Offset(size.width - inset - mine, MiniSecondTop.toPx()), Size(mine, h), r)
    val dot = MiniDot.toPx()
    drawCircle(s.accent, dot / 2, Offset(size.width - inset - dot / 2, size.height - inset - dot / 2))
}

private val MiniInset = 10.dp
private val MiniBubbleHeight = 11.dp
private val MiniFirstTop = 18.dp
private val MiniSecondTop = 36.dp
private val MiniThirdTop = 54.dp
private val MiniDot = 12.dp
private const val MINI_FIRST_WIDTH = 0.44f
private const val MINI_MINE_WIDTH = 0.5f
private const val MINI_THIRD_WIDTH = 0.34f

/**
 * A choice drawn as a picture with its [label] under it — a theme card, a
 * wallpaper pattern. A radio button as a whole; the picked one is ringed in
 * the accent and carries a check, its label in the accent too.
 */
@Composable
internal fun PictureChoice(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    picture: @Composable () -> Unit,
) {
    Column(
        modifier = modifier
            .clip(MinShapes.media)
            .selectable(selected = selected, role = Role.RadioButton, onClick = onClick),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(PictureHeight)
                .then(if (selected) Modifier.border(2.dp, MaterialTheme.colorScheme.primary, MinShapes.media) else Modifier)
                .padding(PictureRing)
                .clip(MinShapes.post)
                .then(if (selected) Modifier else Modifier.border(1.dp, MaterialTheme.minColors.border, MinShapes.post)),
        ) {
            picture()
            if (selected) {
                Box(
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .padding(MinSpacing.s4)
                        .size(PictureBadge)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.primary),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(MinIcons.Check1, null, tint = MaterialTheme.colorScheme.onPrimary, modifier = Modifier.size(PictureBadgeGlyph))
                }
            }
        }
        Text(
            label,
            color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodySmall,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(top = MinSpacing.s8, bottom = MinSpacing.s4),
        )
    }
}

private val PictureHeight = 104.dp
private val PictureRing = 4.dp
private val PictureBadge = 20.dp
private val PictureBadgeGlyph = 14.dp

/**
 * TASK-814: [content]'s items in equal columns, as many to a line as leave
 * each its longest word ([columnsThatFit]); with three to a line «Прохладные»
 * broke inside the word at font 1.3 on a 360 dp phone. TASK-815: never more
 * than [maxPerLine] (the six wallpaper patterns stand three to a line).
 */
@Composable
internal fun EqualColumns(
    gap: Dp,
    modifier: Modifier = Modifier,
    maxPerLine: Int = Int.MAX_VALUE,
    content: @Composable () -> Unit,
) {
    Layout(content = content, modifier = modifier) { items, constraints ->
        val width = constraints.maxWidth
        val gapPx = gap.roundToPx()
        val widest = items.maxOfOrNull { it.minIntrinsicWidth(Constraints.Infinity) } ?: 0
        val perLine = columnsThatFit(minOf(items.size, maxPerLine), widest, width, gapPx)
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
            SettingsGroup(label = stringResource(R.string.iface_text_size)) {
                Column {
                    MessageSizeRow(sizeSp = 15, onChange = {})
                    ChatSample(chatWallpaper(colorIndex = 1, patternIndex = 1))
                }
            }
            SettingsGroup(label = stringResource(R.string.iface_dark_theme)) {
                Column {
                    ThemeCards(selected = ThemeMode.SYSTEM, accent = 0, onSelect = {})
                    AccentRow(selected = 0, onSelect = {})
                }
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
