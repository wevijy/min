// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.material3.Shapes
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.MainSourceTree

/**
 * TASK-186: corners and durations have one owner, `ui/theme/` (`Shape.kt`,
 * `Motion.kt`). A call site that builds its own `RoundedCornerShape(…)` or
 * `tween(<ms>)` starts a second scale the next change will miss.
 *
 * Reads source text with comments and strings masked. The positive control
 * is the theme package itself: it must show the forms the rule looks for,
 * so a matcher that sees nothing cannot pass with zero.
 */
class ThemeTokensPolicyTest {

    private val inlineShape = Regex("""\bRoundedCornerShape\s*\(""")
    private val inlineTween = Regex("""\btween\s*\(\s*\d""")
    private val themeDir = "ui/theme/"

    @Test
    fun corners_and_durations_come_from_the_theme() {
        var files = 0
        var inTheme = 0
        val offenders = mutableListOf<String>()
        for (file in MainSourceTree.files()) {
            files++
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            val rel = MainSourceTree.relative(file)
            val hits = inlineShape.findAll(mask) + inlineTween.findAll(mask)
            if (rel.startsWith(themeDir)) {
                inTheme += hits.count()
                continue
            }
            hits.forEach { offenders += "$rel:${MainSourceTree.lineAt(text, it.range.first)}" }
        }
        println("ThemeTokensPolicyTest: $files files, $inTheme token definitions in $themeDir")
        assertTrue("theme shows no shape definitions — the matcher is blind ($inTheme)", inTheme >= 10)
        assertEquals("inline corners or durations outside $themeDir (of $files files)", emptyList<String>(), offenders)
    }

    /**
     * Stock components keep Material's own radii: moving them onto the
     * prototype's is a visible change of its own, not part of the token.
     */
    @Test
    fun material_shapes_are_material_defaults() {
        val stock = Shapes()
        assertEquals(stock.extraSmall, MinMaterialShapes.extraSmall)
        assertEquals(stock.small, MinMaterialShapes.small)
        assertEquals(stock.medium, MinMaterialShapes.medium)
        assertEquals(stock.large, MinMaterialShapes.large)
        assertEquals(stock.extraLarge, MinMaterialShapes.extraLarge)
    }
}
