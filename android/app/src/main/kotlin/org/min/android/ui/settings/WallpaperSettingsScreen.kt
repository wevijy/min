// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.theme.LocalIsDarkTheme
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.WallpaperPattern
import org.min.android.ui.theme.chatWallpaper
import org.min.android.ui.theme.minColors

/**
 * TASK-815 (round 3, approved 2026-12-17): the chat wallpaper, a step under
 * "Appearance". Its colour and its pattern are two choices, as in Telegram:
 * six colours of one lightness ("None" is the page itself) and six patterns
 * of Min's own. A sample of a chat on top shows the pair at work; each pick
 * is written at once and survives a restart.
 */
@Composable
fun WallpaperSettingsScreen(onBack: () -> Unit) {
    val ctx = LocalContext.current
    val store = remember(ctx) { MinApp.from(ctx).interfaceStore }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(title = stringResource(R.string.iface_wallpaper), onBack = onBack)
        Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
            WallpaperPicker(
                color = store.wallpaper,
                pattern = store.wallpaperPattern,
                onColor = { store.setWallpaper(it) },
                onPattern = { store.setWallpaperPattern(it) },
            )
            Spacer(modifier = Modifier.height(MinSpacing.s24))
        }
    }
}

@Composable
private fun WallpaperPicker(color: Int, pattern: Int, onColor: (Int) -> Unit, onPattern: (Int) -> Unit) {
    val colors = wallpaperColorNames()
    SettingsGroup { ChatSample(chatWallpaper(color, pattern), tall = true) }
    SettingsGroup(
        label = stringResource(R.string.iface_wallpaper_color_label, colors.getOrElse(color) { colors.first() }),
        // On near-black fills the colours are all but alike; the pattern tells them apart.
        footer = if (LocalIsDarkTheme.current) stringResource(R.string.iface_wallpaper_dark_hint) else null,
    ) {
        ColorChips(colors, selected = color, onSelect = onColor)
    }
    SettingsGroup(
        label = stringResource(R.string.iface_pattern),
        footer = stringResource(R.string.iface_pattern_footer),
    ) {
        PatternTiles(color = color, selected = pattern, onSelect = onPattern)
    }
}

/** The colour names in the store's order: "None", then the five fills of `ChatWallpaperLight`/`Dark`. */
@Composable
internal fun wallpaperColorNames(): List<String> = listOf(
    stringResource(R.string.iface_wallpaper_none),
    stringResource(R.string.iface_wallpaper_warm),
    stringResource(R.string.iface_wallpaper_cool),
    stringResource(R.string.iface_wallpaper_green),
    stringResource(R.string.iface_wallpaper_lilac),
    stringResource(R.string.iface_wallpaper_rose),
)

/** The pattern names in [WallpaperPattern]'s order. */
@Composable
internal fun wallpaperPatternNames(): List<String> = WallpaperPattern.entries.map {
    stringResource(
        when (it) {
            WallpaperPattern.NONE -> R.string.iface_pattern_none
            WallpaperPattern.MESH -> R.string.iface_pattern_mesh
            WallpaperPattern.DOTS -> R.string.iface_pattern_dots
            WallpaperPattern.WAVES -> R.string.iface_pattern_waves
            WallpaperPattern.RHOMBS -> R.string.iface_pattern_rhombs
            WallpaperPattern.RINGS -> R.string.iface_pattern_rings
        },
    )
}

/**
 * The colours as round swatches, each a radio button named for a screen
 * reader; "None" shows the page with a struck circle. The picked one is
 * ringed in the accent and checked.
 */
@Composable
private fun ColorChips(names: List<String>, selected: Int, onSelect: (Int) -> Unit) {
    val dark = LocalIsDarkTheme.current
    // The check stands on a mid tone in the light theme, on near-black in the dark.
    val check = if (dark) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.surface
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = MinSpacing.s8, vertical = MinSpacing.s8)
            .selectableGroup(),
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s4),
    ) {
        names.forEachIndexed { i, name ->
            val active = i == selected
            Box(
                modifier = Modifier
                    .size(MinDimens.touchTarget)
                    .clip(CircleShape)
                    .selectable(selected = active, role = Role.RadioButton, onClick = { onSelect(i) })
                    .semantics { contentDescription = name },
                contentAlignment = Alignment.Center,
            ) {
                Box(
                    modifier = Modifier
                        .size(ChipRing)
                        .then(if (active) Modifier.border(2.dp, MaterialTheme.colorScheme.primary, CircleShape) else Modifier),
                    contentAlignment = Alignment.Center,
                ) {
                    Box(
                        modifier = Modifier
                            .size(ChipFill)
                            .clip(CircleShape)
                            .background(chatWallpaper(i, 0).fill)
                            .border(1.dp, MaterialTheme.minColors.border, CircleShape),
                        contentAlignment = Alignment.Center,
                    ) {
                        when {
                            i == 0 -> Icon(MinIcons.Block, null, tint = MaterialTheme.minColors.text3, modifier = Modifier.size(ChipGlyph))
                            active -> Icon(MinIcons.Check1, null, tint = check, modifier = Modifier.size(ChipGlyph))
                        }
                    }
                }
            }
        }
    }
}

private val ChipRing = 44.dp
private val ChipFill = 36.dp
private val ChipGlyph = 18.dp

/** The patterns, three to a line, each a picture of a chat on the chosen colour with it. */
@Composable
private fun PatternTiles(color: Int, selected: Int, onSelect: (Int) -> Unit) {
    val names = wallpaperPatternNames()
    EqualColumns(
        gap = MinSpacing.s8,
        maxPerLine = PATTERNS_PER_LINE,
        modifier = Modifier
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12)
            .fillMaxWidth()
            .selectableGroup(),
    ) {
        WallpaperPattern.entries.forEachIndexed { i, _ ->
            val wallpaper = chatWallpaper(color, i)
            val them = MaterialTheme.minColors.bubbleThem
            val me = MaterialTheme.minColors.bubbleMe
            PictureChoice(label = names[i], selected = i == selected, onClick = { onSelect(i) }) {
                Box(
                    Modifier
                        .fillMaxSize()
                        .chatWallpaper(wallpaper)
                        .drawBehind {
                            val h = TileBubbleHeight.toPx()
                            val r = CornerRadius(h / 2)
                            val inset = TileInset.toPx()
                            drawRoundRect(them, Offset(inset, TileFirstTop.toPx()), Size(size.width * TILE_THEM_WIDTH, h), r)
                            val mine = size.width * TILE_MINE_WIDTH
                            drawRoundRect(me, Offset(size.width - inset - mine, TileSecondTop.toPx()), Size(mine, h), r)
                        },
                )
            }
        }
    }
}

private const val PATTERNS_PER_LINE = 3
private val TileInset = 8.dp
private val TileBubbleHeight = 11.dp
private val TileFirstTop = 30.dp
private val TileSecondTop = 50.dp
private const val TILE_THEM_WIDTH = 0.46f
private const val TILE_MINE_WIDTH = 0.52f

@MinPreviews
@Composable
private fun WallpaperPickerPreview() {
    MinPreviewSurface {
        Column { WallpaperPicker(color = 1, pattern = 1, onColor = {}, onPattern = {}) }
    }
}
