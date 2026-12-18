// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.colorspace.ColorSpaces
import androidx.compose.ui.graphics.lerp

/**
 * Palette extension: keys of Min.html that the Material3 ColorScheme does not
 * cover directly (accent/bubble/text2-3 etc.). Access —
 * [MaterialTheme.minColors].
 */
data class MinColors(
    // TASK-394: follows the accent picked in "Interface" (same tone as
    // colorScheme.primary once a swatch other than the brand one is chosen).
    val accent: Color,
    // TASK-394: the brand accent that never follows the pick — the logo mark
    // and the "Local" network chip, whose tone is a status, not decoration.
    val brand: Color,
    val ok: Color,
    val warn: Color,
    val surface2: Color,
    val border: Color,
    val text2: Color,
    val text3: Color,
    val bubbleMe: Color,
    val bubbleThem: Color,
    // UI-TELEGRAM-POLISH-V1: the "calm"/idle tone (prototype --idle) — the channel
    // (unlike a group) in the chat list, calm status tones.
    val idle: Color,
    // "Ink" of the text on the mine bubble (prototype --bubble-me-ink):
    // on the dark bubbleMe a separate warm shade, not onSurface.
    val bubbleMeInk: Color,
    // TASK-190: time, badges and neutral status glyphs on the mine bubble.
    val bubbleMeMeta: Color,
    // TASK-190: the ok tone where it is text or a small glyph.
    val okInk: Color,
    // TASK-190: error text on the mine bubble ("not sent").
    val bubbleMeErrInk: Color,
    // TASK-454: text and glyphs in the accent's tone on its soft fill
    // ([softFill]); follows the pick like [accent].
    val accentInk: Color,
    // TASK-454: text and glyphs in the error's tone on its soft fill.
    val errorInk: Color,
    // TASK-813 step 2: one tone per kind of file, photo to other.
    val fileKinds: List<Color> = FileKindTonesLight,
    // TASK-813 step 2: a check mark on a [fileKinds] tone.
    val fileKindInk: Color = Color.White,
)

/** TASK-454: the soft fill of a tone — an "on" pill, an error pill — under its ink. */
fun softFill(tone: Color): Color = tone.copy(alpha = SOFT_FILL_ALPHA)

private const val SOFT_FILL_ALPHA = 0.14f

/**
 * TASK-454: a tone pulled toward the page text, so it reads at AA on its own
 * soft fill; the plain light amber read under 3:1 there, the dark error 4.25:1.
 */
private fun inkOf(tone: Color, dark: Boolean): Color =
    if (dark) lerp(tone, PalADarkText, INK_PULL_DARK) else lerp(tone, PalALightText, INK_PULL_LIGHT)

private const val INK_PULL_LIGHT = 0.45f
private const val INK_PULL_DARK = 0.4f

/**
 * TASK-814 (decision 2026-12-17, "as in Telegram"): my bubble follows
 * the picked accent. It is the accent's tonal container, not the accent: the
 * accent's hue at a fraction of its chroma, at one lightness per theme (Oklab),
 * so every swatch gives the same contrast to the text, the time and the
 * wallpaper. The single owner of the derivation; call sites read
 * `minColors.bubbleMe`.
 */
internal fun bubbleMeOf(accent: Color, dark: Boolean): Color {
    val lab = accent.convert(ColorSpaces.Oklab)
    val tone = if (dark) BUBBLE_ME_TONE_DARK else BUBBLE_ME_TONE_LIGHT
    return Color(tone, lab.green * BUBBLE_ME_CHROMA, lab.blue * BUBBLE_ME_CHROMA, 1f, ColorSpaces.Oklab)
        .convert(ColorSpaces.Srgb)
}

// Oklab lightness of my bubble: the dark one is the prototype's --bubble-me
// (#2E241E); the light one leaves the time and "not sent" lines at AA.
private const val BUBBLE_ME_TONE_LIGHT = 0.94f
private const val BUBBLE_ME_TONE_DARK = 0.27f
private const val BUBBLE_ME_CHROMA = 0.3f

/**
 * TASK-815 (decided 2026-12-17): the tone of a wallpaper pattern's lines over
 * [fill] — darker by [LINE_STEP_LIGHT] of L* in the light theme, where the
 * bubbles are lighter than the fill and gain from it; lighter by
 * [LINE_STEP_DARK] in the dark one, with more of the fill's own chroma, or
 * the pattern does not show on a near-black fill. The single owner of the
 * derivation; the feed and the pickers draw with it.
 */
internal fun wallpaperLineOf(fill: Color, dark: Boolean): Color {
    val lab = fill.convert(ColorSpaces.CieLab)
    val step = if (dark) LINE_STEP_DARK else LINE_STEP_LIGHT
    val chroma = if (dark) LINE_CHROMA_DARK else 1f
    return Color(lab.red + step, lab.green * chroma, lab.blue * chroma, 1f, ColorSpaces.CieLab)
        .convert(ColorSpaces.Srgb)
}

private const val LINE_STEP_LIGHT = -9f
private const val LINE_STEP_DARK = 5f
private const val LINE_CHROMA_DARK = 1.5f

/**
 * TASK-814: the backing of text laid straight on the chat feed — the date
 * pill, a service line, the empty-chat hint. On a mid-tone wallpaper the
 * page's text tones do not read bare; on this backing the second one reads
 * at AA (it was 0.6 for the date alone: 3.4:1 there).
 */
fun feedPill(surface: Color): Color = surface.copy(alpha = FEED_PILL_ALPHA)

private const val FEED_PILL_ALPHA = 0.85f

private val LightMinColors = MinColors(
    // TASK-814: the accent is swatch 1, as primary; the logo keeps the amber brand.
    accent = PalALightPrimary,
    brand = PalALightAccent,
    ok = PalALightOk,
    warn = PalALightWarn,
    surface2 = PalALightSurface2,
    border = PalALightBorder,
    text2 = PalALightText2,
    text3 = PalALightText3,
    bubbleMe = bubbleMeOf(PalALightPrimary, dark = false),
    bubbleThem = PalALightBubbleThem,
    idle = PalALightIdle,
    bubbleMeInk = PalALightBubbleMeInk,
    bubbleMeMeta = PalALightBubbleMeMeta,
    okInk = PalALightOkInk,
    bubbleMeErrInk = PalALightBubbleMeErrInk,
    accentInk = inkOf(PalALightPrimary, dark = false),
    errorInk = inkOf(PalALightErr, dark = false),
)

private val DarkMinColors = MinColors(
    accent = PalADarkAccent,
    brand = PalADarkAccent,
    ok = PalADarkOk,
    warn = PalADarkWarn,
    surface2 = PalADarkSurface2,
    border = PalADarkBorder,
    text2 = PalADarkText2,
    text3 = PalADarkText3,
    bubbleMe = bubbleMeOf(PalADarkPrimary, dark = true),
    bubbleThem = PalADarkBubbleThem,
    idle = PalADarkIdle,
    bubbleMeInk = PalADarkBubbleMeInk,
    bubbleMeMeta = PalADarkText2,
    okInk = PalADarkOk,
    bubbleMeErrInk = PalADarkBubbleMeErrInk,
    accentInk = inkOf(PalADarkAccent, dark = true),
    errorInk = inkOf(PalADarkErr, dark = true),
    fileKinds = FileKindTonesDark,
    fileKindInk = PalADarkBg,
)

val LocalMinColors = staticCompositionLocalOf { LightMinColors }

/** IFACE-BACKING: whether the dark theme is active (for choosing the chat wallpaper). */
val LocalIsDarkTheme = staticCompositionLocalOf { false }

/** Ergonomic access to [MinColors] from any Composable under [MinTheme]. */
val MaterialTheme.minColors: MinColors
    @Composable get() = LocalMinColors.current

/**
 * IFACE-BACKING: solid-fill wallpaper color by index from
 * [org.min.android.store.InterfaceStore.wallpaper]. Index 0 (or invalid) →
 * `fallback` (the theme background). A thin solid fill, not a photo.
 */
@Composable
fun chatWallpaperColor(index: Int, fallback: Color): Color {
    if (index <= 0) return fallback
    val choices = if (LocalIsDarkTheme.current) ChatWallpaperDark else ChatWallpaperLight
    return choices.getOrNull(index - 1) ?: fallback
}

private val LightColors = lightColorScheme(
    primary = PalALightPrimary,
    onPrimary = PalALightPrimaryFg,
    // UI-TELEGRAM-POLISH-V1: without this M3 takes its own baseline purple for
    // primaryContainer/onPrimaryContainer (for example a FloatingActionButton without an
    // explicit containerColor) — the prototype paints the FAB with the accent (`.fab { background:
    // var(--accent) }`), so the container is the primary itself, not a separate tone.
    primaryContainer = PalALightPrimary,
    onPrimaryContainer = PalALightPrimaryFg,
    background = PalALightBg,
    onBackground = PalALightText,
    surface = PalALightSurface,
    onSurface = PalALightText,
    surfaceVariant = PalALightSurface2,
    onSurfaceVariant = PalALightText2,
    outline = PalALightOutline,
    error = PalALightErr,
    onError = PalALightPrimaryFg,
    // See DarkColors: dialogs, menus and sheets use the prototype's `--surface`.
    surfaceContainerLow = PalALightSurface,
    surfaceContainer = PalALightSurface,
    surfaceContainerHigh = PalALightSurface,
    // TASK-190: the rest of the roles, so no M3 component falls back to the
    // baseline purple (Switch track, divider, selected chip, tooltip).
    // Secondary follows the primary; tertiary is the warm accent.
    secondary = PalALightPrimary,
    onSecondary = PalALightPrimaryFg,
    secondaryContainer = PalALightSurface2,
    onSecondaryContainer = PalALightText,
    tertiary = PalALightAccent,
    onTertiary = PalALightText,
    tertiaryContainer = PalALightSurface2,
    onTertiaryContainer = PalALightText,
    outlineVariant = PalALightBorder,
    surfaceContainerLowest = PalALightSurface,
    surfaceContainerHighest = PalALightSurface2,
    inverseSurface = PalALightText,
    inverseOnSurface = PalALightSurface,
    inversePrimary = PalADarkIdle,
)

private val DarkColors = darkColorScheme(
    primary = PalADarkPrimary,
    onPrimary = PalADarkPrimaryFg,
    // See LightColors: keeps FAB (chat list "+", Nearby "my QR") on the
    // prototype's accent instead of M3's baseline purple default.
    primaryContainer = PalADarkPrimary,
    onPrimaryContainer = PalADarkPrimaryFg,
    background = PalADarkBg,
    onBackground = PalADarkText,
    surface = PalADarkSurface,
    onSurface = PalADarkText,
    surfaceVariant = PalADarkSurface2,
    onSurfaceVariant = PalADarkText2,
    outline = PalADarkOutline,
    error = PalADarkErr,
    onError = PalADarkPrimaryFg,
    // Dialogs (surfaceContainerHigh), menus (surfaceContainer) and bottom
    // sheets (surfaceContainerLow) otherwise fall back to M3's baseline
    // tones; the prototype paints its sheets and menus with `--surface`.
    surfaceContainerLow = PalADarkSurface,
    surfaceContainer = PalADarkSurface,
    surfaceContainerHigh = PalADarkSurface,
    // TASK-190: the rest of the roles, so no M3 component falls back to the
    // baseline purple (Switch track, divider, selected chip, tooltip).
    // Secondary follows the primary; tertiary is the warm accent.
    secondary = PalADarkPrimary,
    onSecondary = PalADarkPrimaryFg,
    secondaryContainer = PalADarkSurface2,
    onSecondaryContainer = PalADarkText,
    tertiary = PalADarkAccent,
    onTertiary = PalADarkPrimaryFg,
    tertiaryContainer = PalADarkSurface2,
    onTertiaryContainer = PalADarkText,
    outlineVariant = PalADarkBorder,
    surfaceContainerLowest = PalADarkSurface,
    surfaceContainerHighest = PalADarkSurface2,
    inverseSurface = PalADarkText,
    inverseOnSurface = PalADarkSurface,
    inversePrimary = PalALightPrimary,
)

/** The scheme for a mode and an accent swatch; index 0 (or unknown) is the brand primary. */
internal fun minColorScheme(dark: Boolean, accentIndex: Int): ColorScheme {
    val base = if (dark) DarkColors else LightColors
    val accents = if (dark) AccentChoicesDark else AccentChoicesLight
    val inks = if (dark) AccentInksDark else AccentInksLight
    val accent = accents.getOrNull(accentIndex)?.takeIf { accentIndex != 0 } ?: return base
    val ink = inks[accentIndex]
    return base.copy(
        primary = accent,
        onPrimary = ink,
        primaryContainer = accent,
        onPrimaryContainer = ink,
        secondary = accent,
        onSecondary = ink,
    )
}

/** Min's extra roles for a mode and an accent swatch (index 0 = brand). */
internal fun minPalette(dark: Boolean, accentIndex: Int = 0): MinColors {
    val base = if (dark) DarkMinColors else LightMinColors
    val accents = if (dark) AccentChoicesDark else AccentChoicesLight
    val accent = accents.getOrNull(accentIndex)?.takeIf { accentIndex != 0 } ?: return base
    return base.copy(accent = accent, accentInk = inkOf(accent, dark), bubbleMe = bubbleMeOf(accent, dark))
}

/**
 * Min theme. Dynamic color is deliberately OFF — the brand color is fixed.
 *
 * IFACE-BACKING: `useDarkTheme`/`accentIndex`/`messageTextSp` come from
 * [org.min.android.store.InterfaceStore] (via MainActivity). The defaults keep
 * the former behaviour (system light/dark, brand primary, messages at
 * bodyLarge), so that existing calls (previews/tests) do not break. The accent
 * replaces `colorScheme.primary`. TASK-815: the size sets message text only
 * ([messageText]); the rest of the type scale follows the phone's font size.
 */
@Composable
fun MinTheme(
    useDarkTheme: Boolean = isSystemInDarkTheme(),
    accentIndex: Int = 0,
    messageTextSp: Int = MESSAGE_TEXT_DEFAULT_SP,
    content: @Composable () -> Unit,
) {
    val colorScheme = minColorScheme(useDarkTheme, accentIndex)
    val messageText = remember(messageTextSp) { messageTextStyle(messageTextSp) }
    CompositionLocalProvider(
        LocalMinColors provides minPalette(useDarkTheme, accentIndex),
        LocalIsDarkTheme provides useDarkTheme,
        LocalMessageTextStyle provides messageText,
    ) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = MinTypography,
            shapes = MinMaterialShapes,
            content = content,
        )
    }
}

/**
 * TASK-415: the picked accent as the dark scheme draws it. The media viewer
 * is dark in both themes, and the light scheme's deep swatches are too dim on black;
 * swatches pair by index, as [minColorScheme] pairs them.
 */
@Composable
fun viewerAccent(): Color {
    val primary = MaterialTheme.colorScheme.primary
    if (LocalIsDarkTheme.current) return primary
    return AccentChoicesDark.getOrNull(AccentChoicesLight.indexOf(primary)) ?: PalADarkPrimary
}
