// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorMatrix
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
 * TASK-644: the glass of the floating bottom bars (tab bar, chat input).
 *
 * Decided 2026-12-07, "like Apple": a light tint over a strong blur, a lens at the
 * rim and a specular highlight along the edge. The tint lets most of the
 * content through, so no single ink can be read over every backdrop; the
 * captions stay readable by a [halo] — a dilated copy of every glyph in the
 * glass colour laid under it — not by a denser fill.
 *
 * Where the platform cannot blur (below API 31), where [GLASS_ENABLED] is off
 * or the screen gives the bar nothing to blur, a bar takes [backing] and no
 * halo. When the system asks for more contrast it takes [opaqueGlass].
 *
 * Captions on the glass use [ink] and [ink2], never `text2` or the accent
 * (`ThemeContrastTest.glass_captions_are_readable`).
 */
@Immutable
data class MinGlass(
    /** The tint laid over the blurred content. */
    val tint: Color,
    /** The fill where there is no blur. */
    val backing: Color,
    /** The 1 dp rim of the backing panel. */
    val edge: Color,
    val edgeWidth: Dp,
    /** Blur radius of the content under the panel; 0 means no blur at all. */
    val blur: Dp,
    /** Saturation lift of the blurred content, see [backdropMatrix]. */
    val saturation: Float,
    /** Refraction at the rim, API 33+ only: the band's width and the shift in it. */
    val lensHeight: Dp,
    val lensAmount: Dp,
    /** The specular highlight along the edge of the blurred panel. */
    val specularWidth: Dp,
    val specularAlpha: Float,
    /** Names and typed text on the glass. */
    val ink: Color,
    /** Muted captions on the glass: an inactive tab, the input hint. */
    val ink2: Color,
    /**
     * Laid under every glyph on the blurred panel, out to [haloRadius]: the
     * glass colour at the alpha the inks need over a white or a black photo.
     */
    val halo: Color,
    val haloRadius: Dp,
    /**
     * How hard the blurred glyph alpha is pushed toward full before [halo]'s
     * own alpha applies: the halo is solid next to a hairline stroke, not faded.
     */
    val haloSpread: Float,
)

/** Decided 2026-12-07: a tint of about 35–45 %, the rest is the content. */
private const val GLASS_TINT_ALPHA = 0.40f

/** The translucent surface both bars drew before TASK-644. */
private const val BACKING_ALPHA = 0.92f

/** Stronger than the prototype's `blur(14px) saturate(1.3)`. */
private val GLASS_BLUR = 20.dp
private const val GLASS_SATURATION = 1.5f

/** The refracting band at the rim and how far it bends the content. */
private val LENS_HEIGHT = 20.dp
private val LENS_AMOUNT = 28.dp

private val SPECULAR_WIDTH = 1.dp
private const val SPECULAR_ALPHA = 1f

private val EDGE_WIDTH = 1.dp

/** How far the muted ink is pulled from `text2` toward `text`. */
private const val INK2_PULL = 0.5f

/**
 * The halo's alpha: `ink2` over a pure white photo under the dark glass needs
 * 0.61 for 4.5:1 (the light glass needs less); 0.70 leaves a margin.
 */
private const val HALO_ALPHA = 0.70f
private val HALO_RADIUS = 2.dp
private const val HALO_SPREAD = 8f

private fun glassFor(surface: Color, border: Color, text: Color, text2: Color) = MinGlass(
    tint = surface.copy(alpha = GLASS_TINT_ALPHA),
    backing = surface.copy(alpha = BACKING_ALPHA),
    edge = border,
    edgeWidth = EDGE_WIDTH,
    blur = GLASS_BLUR,
    saturation = GLASS_SATURATION,
    lensHeight = LENS_HEIGHT,
    lensAmount = LENS_AMOUNT,
    specularWidth = SPECULAR_WIDTH,
    specularAlpha = SPECULAR_ALPHA,
    ink = text,
    ink2 = lerp(text2, text, INK2_PULL),
    halo = surface.copy(alpha = HALO_ALPHA),
    haloRadius = HALO_RADIUS,
    haloSpread = HALO_SPREAD,
)

private val LightGlass = glassFor(PalALightSurface, PalALightBorder, PalALightText, PalALightText2)
private val DarkGlass = glassFor(PalADarkSurface, PalADarkBorder, PalADarkText, PalADarkText2)

/** The glass of a mode; the accent does not touch it. */
internal fun minGlass(dark: Boolean): MinGlass = if (dark) DarkGlass else LightGlass

/**
 * The colour filter on the content under the panel (before the tint). The
 * contrast test runs the same matrix over every backdrop colour it tries.
 */
fun MinGlass.backdropMatrix(): ColorMatrix = ColorMatrix().apply { setToSaturation(saturation) }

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
