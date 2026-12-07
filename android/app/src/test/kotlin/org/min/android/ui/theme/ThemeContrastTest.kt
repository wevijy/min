// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorMatrix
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
     * TASK-644: captions on the bottom bars' glass, over the worst photo.
     *
     * Decided 2026-12-07 chose a light tint (35–45 %), so the content shows
     * through and no ink reads on the tint alone: the captions are held by
     * the halo ([MinGlass.halo], laid under every glyph by `glassInk`). The
     * ground next to a glyph is therefore halo over tint over the backdrop as
     * the glass filters it ([backdropMatrix], the very matrix the panel uses).
     * The backdrop runs over a 17-step grid of the whole RGB cube — pure white
     * and pure black included; the blur only averages such colours, and the
     * filter is affine, so a blurred photo stays inside what the grid spans.
     *
     * Model: next to a stroke the halo is at its full alpha — `glassInk`
     * pushes the blurred glyph alpha up by [MinGlass.haloSpread] and clamps it
     * before the halo alpha applies. An emulator screenshot checks this.
     *
     * Without blur (below API 31, the switch off) the backing carries no halo
     * and the inks must read on it bare. Text needs 4.5:1, an icon 3:1. The
     * active tab's icon is `onPrimary` on a solid accent pill: the photo
     * cannot reach it, so it is held against the pill for every accent (it read
     * 2.5:1 with the dark "stop" accent on the old 20 % pill over white).
     */
    @Test
    fun glass_captions_are_readable() {
        val glyph = 3.0
        val failures = mutableListOf<String>()
        var considered = 0
        val steps = 17
        val levels = (0 until steps).map { it / (steps - 1f) }
        val photo = levels.flatMap { r -> levels.flatMap { g -> levels.map { b -> Color(r, g, b) } } }
        for (dark in listOf(false, true)) {
            val glass = minGlass(dark)
            assertTrue("dark=$dark tint ${glass.tint.alpha} is not the user's 35–45 %", glass.tint.alpha in 0.35f..0.45f)
            assertTrue("dark=$dark the halo is a backing", glass.halo.alpha < 1f)
            val matrix = glass.backdropMatrix()
            val nearGlyph = photo.map { glass.halo.compositeOver(glass.tint.compositeOver(matrix.filter(it))) }
            val bare = photo.map { glass.backing.compositeOver(it) }
            for ((ground, grounds) in listOf("halo on tint" to nearGlyph, "backing" to bare)) {
                for ((name, ink, floor) in listOf(
                    Triple("ink", glass.ink, aa),
                    Triple("ink2", glass.ink2, aa),
                    Triple("inactive icon ink2", glass.ink2, glyph),
                )) {
                    considered++
                    val ratio = grounds.minOf { contrast(ink, it) }
                    if (ratio < floor) failures += "dark=$dark $ground $name %.2f".format(ratio)
                }
            }
            val count = (if (dark) AccentChoicesDark else AccentChoicesLight).size
            for (index in 0 until count) {
                val scheme = minColorScheme(dark, index)
                considered++
                val ratio = contrast(scheme.onPrimary, scheme.primary)
                if (ratio < glyph) failures += "dark=$dark accent=$index active icon on its pill %.2f".format(ratio)
            }
        }
        assertTrue("considered $considered", considered == 2 * (2 * 3 + 4))
        assertTrue("below floor: $failures", failures.isEmpty())
    }

    /** Android's colour-matrix arithmetic: offsets in 0..255, the result clamped. */
    private fun ColorMatrix.filter(c: Color): Color {
        val m = values
        fun row(i: Int): Float {
            val v = m[i * 5] * c.red + m[i * 5 + 1] * c.green + m[i * 5 + 2] * c.blue +
                m[i * 5 + 3] * c.alpha + m[i * 5 + 4] / 255f
            return v.coerceIn(0f, 1f)
        }
        return Color(row(0), row(1), row(2), row(3))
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
