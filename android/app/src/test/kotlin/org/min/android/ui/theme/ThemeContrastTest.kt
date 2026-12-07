// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.luminance
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-190: text on the theme's own surfaces meets WCAG AA (4.5:1).
 *
 * The light theme's third text tone read 3.04:1 on white, and every
 * selectable accent kept the brand's white `onPrimary` — 3.18:1 on the amber
 * accent. The rule runs over every accent in both schemes, so a new swatch
 * is checked the day it is added.
 */
class ThemeContrastTest {

    private val aa = 4.5

    private fun contrast(a: Color, b: Color): Double {
        val hi = maxOf(a.luminance(), b.luminance()) + 0.05
        val lo = minOf(a.luminance(), b.luminance()) + 0.05
        return (hi / lo).toDouble()
    }

    @Test
    fun text_on_every_accent_is_readable() {
        val failures = mutableListOf<String>()
        var considered = 0
        for (dark in listOf(false, true)) {
            val count = (if (dark) AccentChoicesDark else AccentChoicesLight).size
            for (index in 0 until count) {
                val scheme = minColorScheme(dark, index)
                for ((name, pair) in listOf(
                    "onPrimary" to (scheme.onPrimary to scheme.primary),
                    "onPrimaryContainer" to (scheme.onPrimaryContainer to scheme.primaryContainer),
                )) {
                    considered++
                    val ratio = contrast(pair.first, pair.second)
                    if (ratio < aa) failures += "dark=$dark accent=$index $name %.2f".format(ratio)
                }
            }
        }
        assertTrue("no accents considered", considered > 0)
        assertTrue("below AA: $failures", failures.isEmpty())
    }

    /**
     * TASK-555 AC#1: the accent is text as well as fill — the active tab, the
     * folder, every `TextButton`. Each selectable accent reads at AA as text
     * on the page and on a surface.
     */
    @Test
    fun accentTextContrastOnBackground() {
        val failures = mutableListOf<String>()
        var considered = 0
        for (dark in listOf(false, true)) {
            val count = (if (dark) AccentChoicesDark else AccentChoicesLight).size
            for (index in 0 until count) {
                val scheme = minColorScheme(dark, index)
                for ((name, ground) in listOf("background" to scheme.background, "surface" to scheme.surface)) {
                    considered++
                    val ratio = contrast(scheme.primary, ground)
                    if (ratio < aa) failures += "dark=$dark accent=$index on $name %.2f".format(ratio)
                }
            }
        }
        assertTrue("considered $considered", considered == 16)
        assertTrue("accent text below AA: $failures", failures.isEmpty())
    }

    @Test
    fun the_third_text_tone_is_readable_on_the_page() {
        val failures = mutableListOf<String>()
        for (dark in listOf(false, true)) {
            val scheme = minColorScheme(dark, 0)
            val ink = minPalette(dark).text3
            for ((name, ground) in listOf("surface" to scheme.surface, "background" to scheme.background)) {
                val ratio = contrast(ink, ground)
                if (ratio < aa) failures += "dark=$dark text3 on $name %.2f".format(ratio)
            }
        }
        assertTrue("below AA: $failures", failures.isEmpty())
    }

    /** Every use of `warn` is text (lock countdowns, backup and recovery notes); it read 3.0:1 in light. */
    @Test
    fun warning_text_is_readable_on_the_page() {
        val failures = mutableListOf<String>()
        for (dark in listOf(false, true)) {
            val scheme = minColorScheme(dark, 0)
            val ink = minPalette(dark).warn
            for ((name, ground) in listOf("surface" to scheme.surface, "background" to scheme.background)) {
                val ratio = contrast(ink, ground)
                if (ratio < aa) failures += "dark=$dark warn on $name %.2f".format(ratio)
            }
        }
        assertTrue("below AA: $failures", failures.isEmpty())
    }

    /**
     * Time and status on the mine bubble, and the ok tone where it is text
     * (typing, online): text2 read 4.23:1 on the light mine bubble, ok 3.44:1
     * on white, and the delivered check 2.49:1 on the bubble. A glyph needs 3:1.
     */
    @Test
    fun bubble_meta_and_ok_text_are_readable() {
        val glyph = 3.0
        val failures = mutableListOf<String>()
        for (dark in listOf(false, true)) {
            val scheme = minColorScheme(dark, 0)
            val palette = minPalette(dark)
            val checks = listOf(
                Triple("bubbleMeMeta on bubbleMe", contrast(palette.bubbleMeMeta, palette.bubbleMe), aa),
                Triple("okInk on surface", contrast(palette.okInk, scheme.surface), aa),
                Triple("okInk on background", contrast(palette.okInk, scheme.background), aa),
                Triple("okInk check on bubbleMe", contrast(palette.okInk, palette.bubbleMe), glyph),
                Triple("bubbleMeErrInk on bubbleMe", contrast(palette.bubbleMeErrInk, palette.bubbleMe), aa),
            )
            for ((name, ratio, floor) in checks) {
                if (ratio < floor) failures += "dark=$dark $name %.2f".format(ratio)
            }
        }
        assertTrue("below AA: $failures", failures.isEmpty())
    }

    /**
     * The border and thumb of an unchecked Switch are `outline`; it sat at
     * 1.1..1.3:1 on the page and the Switch track. A control boundary needs 3:1.
     */
    @Test
    fun outline_is_visible_on_every_ground() {
        val failures = mutableListOf<String>()
        for (dark in listOf(false, true)) {
            val scheme = minColorScheme(dark, 0)
            val grounds = listOf(
                "surface" to scheme.surface,
                "background" to scheme.background,
                "surfaceContainerHighest" to scheme.surfaceContainerHighest,
            )
            for ((name, ground) in grounds) {
                val ratio = contrast(scheme.outline, ground)
                if (ratio < 3.0) failures += "dark=$dark outline on $name %.2f".format(ratio)
            }
        }
        assertTrue("below 3:1: $failures", failures.isEmpty())
    }

    /**
     * TASK-644: captions on the bottom bars' glass. Content scrolls under the
     * bar, so the ground is the tint over anything from black to white; the
     * composite's luminance is monotone in the backdrop's, so its extremes
     * bound every case once the ink lies outside that range. Both the glass
     * tint and the backing without blur are checked; the inactive icon needs
     * 3:1. The active icon sits on its accent pill and is not held here: the
     * dark "stop" accent reads 2.5:1 on it over pure white (TASK-644 notes).
     */
    @Test
    fun glass_captions_are_readable() {
        val glyph = 3.0
        val failures = mutableListOf<String>()
        var considered = 0
        for (dark in listOf(false, true)) {
            val glass = minGlass(dark)
            for ((fillName, fill) in listOf("tint" to glass.tint, "backing" to glass.backing)) {
                val onBlack = fill.compositeOver(Color.Black)
                val onWhite = fill.compositeOver(Color.White)
                val lo = minOf(onBlack.luminance(), onWhite.luminance())
                val hi = maxOf(onBlack.luminance(), onWhite.luminance())
                fun worst(ink: Color) = minOf(contrast(ink, onBlack), contrast(ink, onWhite))
                fun check(name: String, ink: Color, floor: Double) {
                    considered++
                    if (ink.luminance() in lo..hi) failures += "dark=$dark $fillName $name inside the ground's range"
                    val ratio = worst(ink)
                    if (ratio < floor) failures += "dark=$dark $fillName $name %.2f".format(ratio)
                }
                check("ink", glass.ink, aa)
                check("ink2", glass.ink2, aa)
                check("inactive icon text2", minPalette(dark).text2, glyph)
            }
        }
        assertTrue("considered $considered", considered == 2 * 2 * 3)
        assertTrue("below floor: $failures", failures.isEmpty())
    }

    /**
     * TASK-454: the transport pills of the Nearby card — accent ink on the
     * accent's soft fill for every pick, error ink on the error's soft fill,
     * text2 on surface2 — laid on the card's surface. The light amber accent
     * read under 3:1 on its own soft fill.
     */
    @Test
    fun the_transport_pills_are_readable() {
        val failures = mutableListOf<String>()
        var considered = 0
        for (dark in listOf(false, true)) {
            val count = (if (dark) AccentChoicesDark else AccentChoicesLight).size
            for (index in 0 until count) {
                val scheme = minColorScheme(dark, index)
                val palette = minPalette(dark, index)
                val checks = listOf(
                    "accentInk on soft accent" to
                        contrast(palette.accentInk, softFill(palette.accent).compositeOver(scheme.surface)),
                    "errorInk on soft error" to
                        contrast(palette.errorInk, softFill(scheme.error).compositeOver(scheme.surface)),
                    "text2 on surface2" to contrast(palette.text2, palette.surface2),
                )
                for ((name, ratio) in checks) {
                    considered++
                    if (ratio < aa) failures += "dark=$dark accent=$index $name %.2f".format(ratio)
                }
            }
        }
        assertTrue("no pills considered", considered > 0)
        assertTrue("below AA: $failures", failures.isEmpty())
    }
}
