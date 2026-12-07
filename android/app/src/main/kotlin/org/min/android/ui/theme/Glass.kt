// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * TASK-644: the single switch of the glass. `false` returns both bottom bars
 * to [MinGlass.backing] on every device — the look before TASK-644 — in case
 * the blur turns out to stutter on some phone.
 */
const val GLASS_ENABLED = true

/**
 * TASK-644: the glass of the floating bottom bars (tab bar, chat input). The
 * prototype draws them as `--glass` over `--glass-blur` (`site/prototype/app.css`).
 *
 * Where the platform cannot blur (below API 31), where [GLASS_ENABLED] is off
 * or the screen gives the bar nothing to blur, a bar takes [backing]. When the
 * system asks for more contrast it takes [opaque] (see [opaqueGlass]).
 *
 * Captions on the glass use [ink] and [ink2], never `text2` or the accent:
 * whatever scrolls under the bar (a white photo, a black one) they keep 4.5:1
 * (`ThemeContrastTest.glass_captions_are_readable`).
 */
@Immutable
data class MinGlass(
    /** The tint laid over the blurred content. */
    val tint: Color,
    /** The fill where there is no blur. */
    val backing: Color,
    /** The 1 dp rim of the panel. */
    val edge: Color,
    val edgeWidth: Dp,
    /** Blur radius of the content under the panel; 0 means no blur at all. */
    val blur: Dp,
    /** Saturation lift of the blurred content (`saturate()` in the prototype). */
    val saturation: Float,
    /** Refraction at the rim, API 33+ only: the band's width and the shift in it. */
    val lensHeight: Dp,
    val lensAmount: Dp,
    /** Names and typed text on the glass. */
    val ink: Color,
    /** Muted captions on the glass: an inactive tab, the input hint. */
    val ink2: Color,
)

/** `--glass` of the prototype: rgba(17,23,38,.86). Lower fails 3:1 for the dark "stop" accent icon. */
private const val GLASS_TINT_ALPHA = 0.86f

/** The translucent surface both bars drew before TASK-644. */
private const val BACKING_ALPHA = 0.92f

/** `blur(14px) saturate(1.3)` of the prototype's `--glass-blur`. */
private val GLASS_BLUR = 14.dp
private const val GLASS_SATURATION = 1.3f

/** A narrow band at the rim; the middle of the panel stays undistorted. */
private val LENS_HEIGHT = 12.dp
private val LENS_AMOUNT = 16.dp

private val EDGE_WIDTH = 1.dp

/** How far the muted ink is pulled from `text2` toward `text`: `text2` reads 3.77:1 on dark glass over white. */
private const val INK2_PULL = 0.35f

private fun glassFor(surface: Color, border: Color, text: Color, text2: Color) = MinGlass(
    tint = surface.copy(alpha = GLASS_TINT_ALPHA),
    backing = surface.copy(alpha = BACKING_ALPHA),
    edge = border,
    edgeWidth = EDGE_WIDTH,
    blur = GLASS_BLUR,
    saturation = GLASS_SATURATION,
    lensHeight = LENS_HEIGHT,
    lensAmount = LENS_AMOUNT,
    ink = text,
    ink2 = lerp(text2, text, INK2_PULL),
)

private val LightGlass = glassFor(PalALightSurface, PalALightBorder, PalALightText, PalALightText2)
private val DarkGlass = glassFor(PalADarkSurface, PalADarkBorder, PalADarkText, PalADarkText2)

/** The glass of a mode; the accent does not touch it. */
internal fun minGlass(dark: Boolean): MinGlass = if (dark) DarkGlass else LightGlass

/**
 * The glass made solid: no blur, the surface at full strength. For a system
 * that asks for more contrast (high-contrast text, the contrast level).
 */
fun MinGlass.opaqueGlass(): MinGlass {
    val solid = backing.copy(alpha = 1f)
    return copy(tint = solid, backing = solid, blur = 0.dp, lensHeight = 0.dp, lensAmount = 0.dp)
}

/** Ergonomic access to [MinGlass] from any Composable under [MinTheme]. */
val MaterialTheme.minGlass: MinGlass
    @Composable get() = minGlass(LocalIsDarkTheme.current)
