package org.min.android.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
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
)

val LocalMinColors = staticCompositionLocalOf { LightMinColors }

/** Эргономичный доступ к [MinColors] из любого Composable под [MinTheme]. */
val MaterialTheme.minColors: MinColors
    @Composable get() = LocalMinColors.current

private val LightColors = lightColorScheme(
    primary = PalALightPrimary,
    onPrimary = PalALightPrimaryFg,
    background = PalALightBg,
    onBackground = PalALightText,
    surface = PalALightSurface,
    onSurface = PalALightText,
    surfaceVariant = PalALightSurface2,
    onSurfaceVariant = PalALightText2,
    outline = PalALightBorder,
    error = PalALightErr,
    onError = PalALightPrimaryFg,
)

private val DarkColors = darkColorScheme(
    primary = PalADarkPrimary,
    onPrimary = PalADarkPrimaryFg,
    background = PalADarkBg,
    onBackground = PalADarkText,
    surface = PalADarkSurface,
    onSurface = PalADarkText,
    surfaceVariant = PalADarkSurface2,
    onSurfaceVariant = PalADarkText2,
    outline = PalADarkBorder,
    error = PalADarkErr,
    onError = PalADarkPrimaryFg,
)

/**
 * Тема Min. Dynamic color ВЫКЛ намеренно — бренд-цвет фиксирован.
 * Следует системному light/dark.
 */
@Composable
fun MinTheme(
    useDarkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    CompositionLocalProvider(
        LocalMinColors provides if (useDarkTheme) DarkMinColors else LightMinColors,
    ) {
        MaterialTheme(
            colorScheme = if (useDarkTheme) DarkColors else LightColors,
            typography = MinTypography,
            content = content,
        )
    }
}
