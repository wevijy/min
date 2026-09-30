// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-190: roles the schemes left unset fell back to M3's baseline purple
 * and lavender. They surface without any call site naming them: the Switch
 * track (surfaceContainerHighest), HorizontalDivider (outlineVariant),
 * selected chips and segments (secondaryContainer), tooltips (inverse*).
 * Every such role must come from Min's palette, not the baseline.
 */
class ThemeRolesTest {

    private fun roles(scheme: ColorScheme): List<Pair<String, Color>> = listOf(
        "secondary" to scheme.secondary,
        "onSecondary" to scheme.onSecondary,
        "secondaryContainer" to scheme.secondaryContainer,
        "onSecondaryContainer" to scheme.onSecondaryContainer,
        "tertiary" to scheme.tertiary,
        "onTertiary" to scheme.onTertiary,
        "tertiaryContainer" to scheme.tertiaryContainer,
        "onTertiaryContainer" to scheme.onTertiaryContainer,
        "outlineVariant" to scheme.outlineVariant,
        "surfaceContainerHighest" to scheme.surfaceContainerHighest,
        "surfaceContainerLowest" to scheme.surfaceContainerLowest,
        "inverseSurface" to scheme.inverseSurface,
        "inverseOnSurface" to scheme.inverseOnSurface,
        "inversePrimary" to scheme.inversePrimary,
    )

    /** Colours Min sets on purpose: the roles it has always set, and its own palette, both modes. */
    private fun palette(): Set<Color> = listOf(false, true).flatMap { dark ->
        val scheme = minColorScheme(dark, 0)
        val extra = minPalette(dark)
        listOf(
            scheme.primary, scheme.onPrimary, scheme.background, scheme.onBackground,
            scheme.surface, scheme.onSurface, scheme.surfaceVariant, scheme.onSurfaceVariant,
            scheme.outline, scheme.error, scheme.onError,
            extra.accent, extra.ok, extra.surface2, extra.border, extra.text2, extra.text3, extra.idle,
        )
    }.toSet()

    @Test
    fun no_role_falls_back_to_the_m3_baseline() {
        val min = palette()
        val leaks = mutableListOf<String>()
        var considered = 0
        for (dark in listOf(false, true)) {
            val baseline = roles(if (dark) darkColorScheme() else lightColorScheme()).toMap()
            for ((name, value) in roles(minColorScheme(dark, 0))) {
                considered++
                // A baseline value that happens to be a Min colour (white) is not a leak.
                if (value == baseline.getValue(name) && value !in min) leaks += "dark=$dark $name"
            }
        }
        assertTrue("no roles considered", considered == 28)
        assertTrue("baseline roles: $leaks", leaks.isEmpty())
    }
}
