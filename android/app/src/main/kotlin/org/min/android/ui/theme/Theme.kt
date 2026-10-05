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

/**
 * Палитра-расширение: ключи Min.html, которые Material3 ColorScheme не
 * покрывает напрямую (accent/bubble/text2-3 и т.п.). Доступ —
 * [MaterialTheme.minColors].
 */
data class MinColors(
    val accent: Color,
    val ok: Color,
    val warn: Color,
    val surface2: Color,
    val border: Color,
    val text2: Color,
    val text3: Color,
    val bubbleMe: Color,
    val bubbleThem: Color,
    // UI-TELEGRAM-POLISH-V1: «покой»/идле-тон (прототип --idle) — канал
    // (в отличие от группы) в ленте чатов, спокойные статус-тона.
    val idle: Color,
    // «Чернила» текста на mine-пузыре (прототип --bubble-me-ink):
    // на тёмном bubbleMe отдельный тёплый оттенок, а не onSurface.
    val bubbleMeInk: Color,
    // TASK-190: time, badges and neutral status glyphs on the mine bubble.
    val bubbleMeMeta: Color,
    // TASK-190: the ok tone where it is text or a small glyph.
    val okInk: Color,
    // TASK-190: error text on the mine bubble ("not sent").
    val bubbleMeErrInk: Color,
)

private val LightMinColors = MinColors(
    accent = PalALightAccent,
    ok = PalALightOk,
    warn = PalALightWarn,
    surface2 = PalALightSurface2,
    border = PalALightBorder,
    text2 = PalALightText2,
    text3 = PalALightText3,
    bubbleMe = PalALightBubbleMe,
    bubbleThem = PalALightBubbleThem,
    idle = PalALightIdle,
    bubbleMeInk = PalALightBubbleMeInk,
    bubbleMeMeta = PalALightBubbleMeMeta,
    okInk = PalALightOkInk,
    bubbleMeErrInk = PalALightBubbleMeErrInk,
)

private val DarkMinColors = MinColors(
    accent = PalADarkAccent,
    ok = PalADarkOk,
    warn = PalADarkWarn,
    surface2 = PalADarkSurface2,
    border = PalADarkBorder,
    text2 = PalADarkText2,
    text3 = PalADarkText3,
    bubbleMe = PalADarkBubbleMe,
    bubbleThem = PalADarkBubbleThem,
    idle = PalADarkIdle,
    bubbleMeInk = PalADarkBubbleMeInk,
    bubbleMeMeta = PalADarkText2,
    okInk = PalADarkOk,
    bubbleMeErrInk = PalADarkBubbleMeErrInk,
)

val LocalMinColors = staticCompositionLocalOf { LightMinColors }

/** IFACE-BACKING: активен ли тёмный режим (для выбора обоев чата). */
val LocalIsDarkTheme = staticCompositionLocalOf { false }

/** Эргономичный доступ к [MinColors] из любого Composable под [MinTheme]. */
val MaterialTheme.minColors: MinColors
    @Composable get() = LocalMinColors.current

/**
 * IFACE-BACKING: цвет-заливка обоев чата по индексу из
 * [org.min.android.InterfaceStore.wallpaper]. Индекс 0 (или невалидный) →
 * `fallback` (фон темы). Тонкая solid-заливка, не фото.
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
    // UI-TELEGRAM-POLISH-V1: без этого M3 берёт свой baseline-фиолетовый для
    // primaryContainer/onPrimaryContainer (например, FloatingActionButton без
    // явного containerColor) — прототип красит FAB акцентом (`.fab { background:
    // var(--accent) }`), поэтому контейнер = сам primary, не отдельный тон.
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

/** Min's extra roles for a mode. */
internal fun minPalette(dark: Boolean): MinColors = if (dark) DarkMinColors else LightMinColors

/**
 * Тема Min. Dynamic color ВЫКЛ намеренно — бренд-цвет фиксирован.
 *
 * IFACE-BACKING: `useDarkTheme`/`accentIndex`/`textScale` приходят из
 * [org.min.android.InterfaceStore] (через MainActivity). Дефолты сохраняют
 * прежнее поведение (системный light/dark, бренд-primary, 1.0 scale), чтобы
 * существующие вызовы (превью/тесты) не ломались. Акцент подменяет
 * `colorScheme.primary`; размер текста масштабирует типографику.
 */
@Composable
fun MinTheme(
    useDarkTheme: Boolean = isSystemInDarkTheme(),
    accentIndex: Int = 0,
    textScale: Float = 1f,
    content: @Composable () -> Unit,
) {
    val colorScheme = minColorScheme(useDarkTheme, accentIndex)
    // Мемоизируем scaled-Typography по scale: иначе non-default размер (S/L)
    // аллоцировал бы новый Typography на каждый root-recompose (смена темы/
    // акцента) → лишняя глубокая перекомпозиция MaterialTheme.
    val typography = remember(textScale) { scaledTypography(textScale) }
    CompositionLocalProvider(
        LocalMinColors provides minPalette(useDarkTheme),
        LocalIsDarkTheme provides useDarkTheme,
    ) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = typography,
            shapes = MinMaterialShapes,
            content = content,
        )
    }
}
