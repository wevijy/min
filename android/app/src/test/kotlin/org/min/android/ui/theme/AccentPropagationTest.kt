// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * TASK-394 (B): the "Interface" accent swapped only `colorScheme.primary/secondary`,
 * while `LocalMinColors.accent` stayed the brand tone — so tiles and highlights drawn
 * with `minColors.accent` (the "Interface" and "Backup" tiles, Privacy toggles, Nearby)
 * kept the old colour next to rows that had already changed.
 *
 * Now `minColors.accent` follows the chosen swatch; `minColors.brand` is the one tone
 * that stays fixed (the logo and the "Local" status chip, named exceptions).
 */
class AccentPropagationTest {

    @Test
    fun extra_accent_follows_the_chosen_swatch() {
        var considered = 0
        for (dark in listOf(false, true)) {
            val swatches = if (dark) AccentChoicesDark else AccentChoicesLight
            val base = minPalette(dark)
            for (index in swatches.indices) {
                considered++
                val palette = minPalette(dark, index)
                val scheme = minColorScheme(dark, index)
                val expected = if (index == 0) base.accent else swatches[index]
                assertEquals("dark=$dark accent=$index: minColors.accent", expected, palette.accent)
                if (index != 0) {
                    assertEquals("dark=$dark accent=$index: same tone as primary", scheme.primary, palette.accent)
                }
                // TASK-814: in light the brand (logo amber) is not swatch 1 (orange).
                assertEquals("dark=$dark accent=$index: brand stays", base.brand, palette.brand)
            }
        }
        assertEquals("swatches considered", AccentChoicesDark.size + AccentChoicesLight.size, considered)
    }
}
