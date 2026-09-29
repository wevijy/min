// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import kotlin.math.PI
import kotlin.math.atan2
import kotlin.math.hypot
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow
import kotlin.math.roundToInt

/**
 * A free avatar colour picked on the colour wheel: hue 0..359, saturation and
 * lightness 0..100 (CSS `hsl()` units, as in the web prototype).
 */
data class AvatarColor(val h: Int, val s: Int, val l: Int)

/**
 * How an [AvatarColor] is painted: the gradient runs from the colour itself to
 * the same hue and saturation at [secondLightness]; the initial is white when
 * [whiteInk], black otherwise. [worstContrast] is the initial's contrast
 * against the worse of the two stops.
 */
data class AvatarLook(val secondLightness: Int, val whiteInk: Boolean, val worstContrast: Double)

/** Lightness range of the picker's slider. */
val AVATAR_LIGHTNESS_RANGE = 10..90

private const val LIGHTNESS_SHIFT = 10

/** Hue derived from a name — the same formula as the web prototype's `hueOf`. */
fun nameHue(name: String): Int {
    val code0 = name.firstOrNull()?.code ?: 0
    val code1 = name.getOrNull(1)?.code ?: 0
    return (code0 * 37 + code1 * 7) % 360
}

/** CSS `hsl()` to gamma-encoded sRGB channels in 0..1, in the order r, g, b. */
internal fun hslToRgb(h: Int, s: Int, l: Int): DoubleArray {
    val sf = s / 100.0
    val lf = l / 100.0
    val a = sf * min(lf, 1 - lf)
    fun f(n: Int): Double {
        val k = (n + h / 30.0) % 12
        return lf - a * max(-1.0, min(k - 3, min(9 - k, 1.0)))
    }
    return doubleArrayOf(f(0), f(8), f(4))
}

private fun relativeLuminance(rgb: DoubleArray): Double {
    val lin = rgb.map { c -> if (c <= 0.04045) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4) }
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
}

private fun contrast(y1: Double, y2: Double): Double = (max(y1, y2) + 0.05) / (min(y1, y2) + 0.05)

/**
 * Ink and second stop for [c]: the ink with the larger WCAG contrast wins, and
 * the second stop moves lightness away from the ink, so it never contrasts
 * worse than the picked colour itself. For any colour the winner is at least
 * √21 ≈ 4.58:1, which clears AA for normal text.
 */
fun avatarLook(c: AvatarColor): AvatarLook {
    val y = relativeLuminance(hslToRgb(c.h, c.s, c.l))
    val onWhite = contrast(y, 1.0)
    val onBlack = contrast(y, 0.0)
    val white = onWhite >= onBlack
    val l2 = if (white) max(0, c.l - LIGHTNESS_SHIFT) else min(100, c.l + LIGHTNESS_SHIFT)
    val y2 = relativeLuminance(hslToRgb(c.h, c.s, l2))
    val worst = min(if (white) onWhite else onBlack, contrast(y2, if (white) 1.0 else 0.0))
    return AvatarLook(secondLightness = l2, whiteInk = white, worstContrast = worst)
}

/**
 * Colour under a point of the wheel. [dx], [dy] are offsets from the centre
 * (y grows downwards), [radius] is the wheel's radius. Hue runs clockwise from
 * the top; saturation grows with distance and saturates at the rim.
 */
fun wheelPick(dx: Float, dy: Float, radius: Float, lightness: Int): AvatarColor {
    val deg = atan2(dx.toDouble(), -dy.toDouble()) * 180 / PI
    val hue = ((deg + 360) % 360).roundToInt() % 360
    val sat = (min(1.0, hypot(dx.toDouble(), dy.toDouble()) / radius) * 100).roundToInt()
    return AvatarColor(hue, sat, lightness)
}
