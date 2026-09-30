// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.ui.graphics.Color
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
}
