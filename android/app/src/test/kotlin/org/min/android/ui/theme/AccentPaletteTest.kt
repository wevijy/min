// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.graphics.luminance
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.math.abs
import kotlin.math.atan2
import kotlin.math.cbrt
import kotlin.math.cos
import kotlin.math.exp
import kotlin.math.hypot
import kotlin.math.pow
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * TASK-814 item 1, the decisions of 2026-12-17: (a) the swatches of a
 * theme are clearly apart — the light teal and green read ΔE2000 17.5 and
 * "the colour did not change"; (b) a swatch index is one hue in both themes —
 * swatch 1 was orange in the dark theme and teal in the light; (c) my bubbles
 * follow the picked accent, as in Telegram — `bubbleMe` was one fixed tone per
 * theme whatever the pick. Item 2: the wallpapers were the bubble colours
 * themselves, so one bubble or the other merged with the feed.
 */
class AccentPaletteTest {

    private fun swatches(dark: Boolean) = if (dark) AccentChoicesDark else AccentChoicesLight

    private fun contrast(a: Color, b: Color): Double {
        val hi = maxOf(a.luminance(), b.luminance()) + 0.05
        val lo = minOf(a.luminance(), b.luminance()) + 0.05
        return hi / lo
    }

    @Test
    fun accent_swatches_are_apart_within_a_theme() {
        val failures = mutableListOf<String>()
        var considered = 0
        for (dark in listOf(false, true)) {
            val p = swatches(dark)
            for (i in p.indices) for (j in i + 1 until p.size) {
                considered++
                val d = deltaE2000(p[i], p[j])
                if (d < MIN_SWATCH_DISTANCE) failures += "dark=$dark ${i + 1}-${j + 1} ΔE2000 %.1f".format(d)
            }
        }
        assertEquals("pairs considered", 12, considered)
        assertTrue("swatches too close: $failures", failures.isEmpty())
    }

    @Test
    fun each_swatch_keeps_its_hue_in_both_themes() {
        val failures = mutableListOf<String>()
        assertEquals("one swatch list per theme, same length", AccentChoicesLight.size, AccentChoicesDark.size)
        for (i in AccentChoicesLight.indices) {
            val d = hueDistance(AccentChoicesLight[i], AccentChoicesDark[i])
            if (d > MAX_HUE_SHIFT) failures += "swatch ${i + 1}: hue light vs dark %.1f°".format(d)
        }
        assertTrue("one index, two hues: $failures", failures.isEmpty())
    }

    /**
     * My bubble is a tonal container of the picked accent in its theme — the
     * accent's hue, a visible tint, not the raw accent — and everything drawn
     * on it reads: the text and the "not sent" line at AA, the time at AA,
     * the delivered (accent) and read checks as glyphs at 3:1. `minColors.accent`
     * is the picked swatch for every index, the first one included.
     */
    @Test
    fun my_bubble_follows_the_accent_and_its_text_reads() {
        val failures = mutableListOf<String>()
        var considered = 0
        for (dark in listOf(false, true)) {
            val bubbles = mutableListOf<Color>()
            for (index in swatches(dark).indices) {
                considered++
                val scheme = minColorScheme(dark, index)
                val palette = minPalette(dark, index)
                val accent = scheme.primary
                val me = palette.bubbleMe
                bubbles += me
                val where = "dark=$dark accent=${index + 1}"
                if (palette.accent != accent) failures += "$where minColors.accent ${palette.accent} is not the swatch $accent"
                if (hueDistance(me, accent) > MAX_BUBBLE_HUE_SHIFT) {
                    failures += "$where bubble hue off the accent by %.1f°".format(hueDistance(me, accent))
                }
                if (chroma(me) < MIN_BUBBLE_CHROMA) failures += "$where bubble is grey, chroma %.1f".format(chroma(me))
                for ((name, ink, floor) in listOf(
                    Triple("text", palette.bubbleMeInk, AA),
                    Triple("time", palette.bubbleMeMeta, AA),
                    Triple("not sent", palette.bubbleMeErrInk, AA),
                    Triple("delivered check", accent, GLYPH),
                    Triple("ok check", palette.okInk, GLYPH),
                )) {
                    val ratio = contrast(ink, me)
                    if (ratio < floor) failures += "$where $name on my bubble %.2f".format(ratio)
                }
            }
            for (i in bubbles.indices) for (j in i + 1 until bubbles.size) {
                if (deltaE2000(bubbles[i], bubbles[j]) < MIN_BUBBLE_APART) {
                    failures += "dark=$dark bubbles of swatches ${i + 1} and ${j + 1} look alike"
                }
            }
        }
        assertEquals("swatches considered", AccentChoicesLight.size + AccentChoicesDark.size, considered)
        assertTrue("my bubble: $failures", failures.isEmpty())
    }

    /**
     * TASK-814 AC#2: both bubbles stand out from every wallpaper, for every
     * accent (my bubble follows it): at 3:1 in the light theme; in the dark
     * one at [DARK_BUBBLE_ON_WALLPAPER], the user's choice of dark wallpapers.
     * "None" is the theme's own page, not a wallpaper; its numbers are in the
     * task notes.
     *
     * TASK-815 AC#2 (decided 2026-12-17): five colours besides "None" — warm,
     * cool, green, lilac, pink — of one lightness and chroma per theme, the
     * new ones the warm one turned in hue, so each gives the bubbles the same
     * contrast; and their hues apart, or two names would be one colour.
     */
    @Test
    fun wallpaper_palette_keeps_bubble_contrast() {
        val failures = mutableListOf<String>()
        var considered = 0
        for (dark in listOf(false, true)) {
            val wallpapers = if (dark) ChatWallpaperDark else ChatWallpaperLight
            assertEquals("wallpaper colours besides None, dark=$dark", WALLPAPER_COLOURS, wallpapers.size)
            val lightness = wallpapers.map { lab(it)[0] }
            val chromas = wallpapers.map { chroma(it) }
            if (lightness.max() - lightness.min() > MAX_WALLPAPER_L_SPREAD) {
                failures += "dark=$dark L* apart: ${lightness.joinToString { "%.2f".format(it) }}"
            }
            if (chromas.max() - chromas.min() > MAX_WALLPAPER_CHROMA_SPREAD) {
                failures += "dark=$dark chroma apart: ${chromas.joinToString { "%.2f".format(it) }}"
            }
            for (i in wallpapers.indices) for (j in i + 1 until wallpapers.size) {
                val d = hueDistance(wallpapers[i], wallpapers[j])
                if (d < MIN_WALLPAPER_HUE_APART) failures += "dark=$dark wallpapers ${i + 1} and ${j + 1} hue %.1f° apart".format(d)
            }
            for ((w, wallpaper) in wallpapers.withIndex()) {
                // The task's record: the weakest pair of each wallpaper, mine and theirs.
                val mine = swatches(dark).indices.minOf { contrast(minPalette(dark, it).bubbleMe, wallpaper) }
                val theirs = contrast(minPalette(dark).bubbleThem, wallpaper)
                println("dark=$dark wallpaper=${w + 1} L* %.2f chroma %.2f mine ≥ %.2f theirs %.2f".format(lightness[w], chromas[w], mine, theirs))
                for (index in swatches(dark).indices) {
                    val palette = minPalette(dark, index)
                    val floor = if (dark) DARK_BUBBLE_ON_WALLPAPER else BUBBLE_ON_WALLPAPER
                    for ((name, bubble) in listOf("mine" to palette.bubbleMe, "theirs" to palette.bubbleThem)) {
                        considered++
                        val ratio = contrast(bubble, wallpaper)
                        if (ratio < floor) {
                            failures += "dark=$dark wallpaper=${w + 1} accent=${index + 1} $name %.2f".format(ratio)
                        }
                    }
                }
            }
        }
        assertEquals("bubble × wallpaper × accent × theme", 2 * WALLPAPER_COLOURS * 4 * 2, considered)
        assertTrue("wallpaper palette: $failures", failures.isEmpty())
    }

    /**
     * TASK-815 AC#3 (decided 2026-12-17): the lines of a pattern show on their
     * fill — darker by about L* 9 in the light theme, lighter by about L* 5
     * in the dark — and never take a bubble's edge away: a bubble stands out
     * from a line at 3:1 in the light theme, at [DARK_BUBBLE_ON_LINE] in the
     * dark (a line 1–1.5 dp wide, the bubble's edge lies on the fill). The
     * table it prints, the page ("None") included, is the task's record.
     */
    @Test
    fun pattern_lines_keep_bubble_contrast() {
        val failures = mutableListOf<String>()
        var considered = 0
        for (dark in listOf(false, true)) {
            val page = minColorScheme(dark, 0).background
            val fills = if (dark) ChatWallpaperDark else ChatWallpaperLight
            for ((w, fill) in (listOf(page) + fills).withIndex()) {
                val line = wallpaperLineOf(fill, dark)
                val step = lab(line)[0] - lab(fill)[0]
                val shows = contrast(line, fill)
                val row = StringBuilder("dark=$dark fill=$w line L* step %+.2f, line on fill %.3f".format(step, shows))
                var worst = Double.MAX_VALUE
                for (index in swatches(dark).indices) {
                    val palette = minPalette(dark, index)
                    for (bubble in listOf(palette.bubbleMe, palette.bubbleThem)) worst = minOf(worst, contrast(bubble, line))
                }
                println("$row, weakest bubble on line %.3f".format(worst))
                // The page is the theme's own, not a wallpaper (TASK-814): its row is printed, not held.
                if (w == 0) continue
                val wantStep = if (dark) LINE_STEP_DARK else LINE_STEP_LIGHT
                if (abs(step - wantStep) > LINE_STEP_TOLERANCE) failures += "$row: step off $wantStep"
                if (shows < MIN_LINE_ON_FILL) failures += "$row: the line does not show"
                val floor = if (dark) DARK_BUBBLE_ON_LINE else BUBBLE_ON_WALLPAPER
                for (index in swatches(dark).indices) {
                    val palette = minPalette(dark, index)
                    for ((name, bubble) in listOf("mine" to palette.bubbleMe, "theirs" to palette.bubbleThem)) {
                        considered++
                        val ratio = contrast(bubble, line)
                        if (ratio < floor) failures += "dark=$dark fill=$w accent=${index + 1} $name on the line %.3f".format(ratio)
                    }
                }
            }
        }
        assertEquals("bubble × line × accent × theme", 2 * WALLPAPER_COLOURS * 4 * 2, considered)
        assertTrue("pattern lines: $failures", failures.isEmpty())
    }

    /**
     * Text laid straight on the feed — the date, a service line, the
     * empty-chat hint, all in the second text tone — sits on [feedPill] over
     * the page or a wallpaper, and reads at AA on each.
     */
    @Test
    fun text_on_the_feed_reads_on_every_wallpaper() {
        val failures = mutableListOf<String>()
        var considered = 0
        for (dark in listOf(false, true)) {
            val scheme = minColorScheme(dark, 0)
            val palette = minPalette(dark)
            val grounds = listOf(scheme.background) + if (dark) ChatWallpaperDark else ChatWallpaperLight
            for ((w, ground) in grounds.withIndex()) {
                val pill = feedPill(scheme.surface).compositeOver(ground)
                considered++
                val ratio = contrast(palette.text2, pill)
                if (ratio < AA) failures += "dark=$dark wallpaper=$w text2 on the feed pill %.2f".format(ratio)
            }
        }
        assertEquals("ground × theme", (1 + WALLPAPER_COLOURS) * 2, considered)
        assertTrue("feed text below AA: $failures", failures.isEmpty())
    }

    private companion object {
        const val AA = 4.5
        const val GLYPH = 3.0
        const val BUBBLE_ON_WALLPAPER = 3.0

        // Decision 2026-12-17: dark-theme wallpapers are dark, as in
        // Telegram, and the bubbles stand out from them below 3:1. Measured
        // minimum 1.19 (theirs on the warm one); the floor leaves 0.04.
        const val DARK_BUBBLE_ON_WALLPAPER = 1.15

        // TASK-815 (decided 2026-12-17): the thin lines of a dark pattern.
        const val DARK_BUBBLE_ON_LINE = 1.05
        const val WALLPAPER_COLOURS = 5
        const val MAX_WALLPAPER_L_SPREAD = 0.5
        const val MAX_WALLPAPER_CHROMA_SPREAD = 2.0
        const val MIN_WALLPAPER_HUE_APART = 25.0
        const val LINE_STEP_LIGHT = -9.0
        const val LINE_STEP_DARK = 5.0
        const val LINE_STEP_TOLERANCE = 1.0
        const val MIN_LINE_ON_FILL = 1.08
        const val MIN_SWATCH_DISTANCE = 25.0
        const val MAX_HUE_SHIFT = 15.0
        const val MAX_BUBBLE_HUE_SHIFT = 10.0
        const val MIN_BUBBLE_CHROMA = 5.0
        const val MIN_BUBBLE_APART = 5.0
    }
}

/** CIE Lab (D65) of an sRGB colour, as `target/gate-logs/bg/814/de.py` computes it. */
internal fun lab(c: Color): DoubleArray {
    fun lin(x: Float): Double = if (x <= 0.04045f) x / 12.92 else ((x + 0.055) / 1.055).pow(2.4)
    val r = lin(c.red)
    val g = lin(c.green)
    val b = lin(c.blue)
    val x = (0.4124 * r + 0.3576 * g + 0.1805 * b) / 0.95047
    val y = 0.2126 * r + 0.7152 * g + 0.0722 * b
    val z = (0.0193 * r + 0.1192 * g + 0.9505 * b) / 1.08883
    fun f(t: Double) = if (t > 216.0 / 24389) cbrt(t) else (24389.0 / 27 * t + 16) / 116
    val fx = f(x)
    val fy = f(y)
    val fz = f(z)
    return doubleArrayOf(116 * fy - 16, 500 * (fx - fy), 200 * (fy - fz))
}

internal fun chroma(c: Color): Double = lab(c).let { hypot(it[1], it[2]) }

/** Distance of two hue angles (CIE LCh), 0..180°. */
internal fun hueDistance(a: Color, b: Color): Double {
    fun h(c: Color) = lab(c).let { Math.toDegrees(atan2(it[2], it[1])).mod(360.0) }
    val d = abs(h(a) - h(b))
    return minOf(d, 360 - d)
}

/** CIEDE2000 colour difference (Sharma, Wu, Dalal 2005). */
internal fun deltaE2000(c1: Color, c2: Color): Double {
    val (l1, a1, b1) = lab(c1).toList()
    val (l2, a2, b2) = lab(c2).toList()
    val cBar = (hypot(a1, b1) + hypot(a2, b2)) / 2
    val g = 0.5 * (1 - sqrt(cBar.pow(7) / (cBar.pow(7) + 25.0.pow(7))))
    val a1p = (1 + g) * a1
    val a2p = (1 + g) * a2
    val c1p = hypot(a1p, b1)
    val c2p = hypot(a2p, b2)
    val h1p = Math.toDegrees(atan2(b1, a1p)).mod(360.0)
    val h2p = Math.toDegrees(atan2(b2, a2p)).mod(360.0)
    val dL = l2 - l1
    val dC = c2p - c1p
    var dh = h2p - h1p
    if (c1p * c2p == 0.0) dh = 0.0 else if (dh > 180) dh -= 360 else if (dh < -180) dh += 360
    val dH = 2 * sqrt(c1p * c2p) * sin(Math.toRadians(dh / 2))
    val lBar = (l1 + l2) / 2
    val cBarP = (c1p + c2p) / 2
    val hBar = when {
        c1p * c2p == 0.0 -> h1p + h2p
        abs(h1p - h2p) <= 180 -> (h1p + h2p) / 2
        else -> (h1p + h2p + 360) / 2
    }
    val t = 1 - 0.17 * cos(Math.toRadians(hBar - 30)) + 0.24 * cos(Math.toRadians(2 * hBar)) +
        0.32 * cos(Math.toRadians(3 * hBar + 6)) - 0.2 * cos(Math.toRadians(4 * hBar - 63))
    val dTheta = 30 * exp(-((hBar - 275) / 25).pow(2))
    val rc = 2 * sqrt(cBarP.pow(7) / (cBarP.pow(7) + 25.0.pow(7)))
    val sl = 1 + 0.015 * (lBar - 50).pow(2) / sqrt(20 + (lBar - 50).pow(2))
    val sc = 1 + 0.045 * cBarP
    val sh = 1 + 0.015 * cBarP * t
    val rt = -sin(Math.toRadians(2 * dTheta)) * rc
    return sqrt((dL / sl).pow(2) + (dC / sc).pow(2) + (dH / sh).pow(2) + rt * (dC / sc) * (dH / sh))
}
