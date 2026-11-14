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
     * TASK-559: text sizes come from the type scale in `ui/theme/Typography.kt`
     * — only it follows the S/M/L text-size setting. A `14.sp` at a call site
     * stays 14 whatever the user picked, and starts a second scale.
     */
    @Test
    fun noFontSizeLiteralsOutsideTheme() {
        val inlineSize = Regex("""\b\d+(\.\d+)?f?\.sp\b""")
        var files = 0
        val offenders = mutableListOf<String>()
        for (file in MainSourceTree.files()) {
            files++
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            val rel = MainSourceTree.relative(file)
            if (rel.startsWith(themeDir)) continue
            val hits = inlineSize.findAll(mask)
            hits.forEach { offenders += "$rel:${MainSourceTree.lineAt(text, it.range.first)}" }
        }
        // Live controls: the matcher finds the form it bans, and the walk read
        // the tree. The theme spells sizes through `s(size, …)`, so it shows none.
        assertTrue("the matcher is blind", inlineSize.containsMatchIn("Text(x, fontSize = 13.sp)"))
        assertTrue("the walk read too few files ($files)", files >= MIN_FILES)
        assertEquals("font sizes outside $themeDir (of $files files)", emptyList<String>(), offenders)
    }

    /**
     * TASK-605: colours have one owner, `ui/theme/Color.kt`. A hex colour at a
     * call site does not follow the dark/light scheme or the accent choice.
     * Bitmap pixels are content, not interface colour, and stay out: the QR
     * raster must be pure black on white for any scanner (`Qr.kt`), and the
     * previews paint a fake photo (`ImageViewerDialog.kt`).
     */
    @Test
    fun colours_come_from_the_theme() {
        val inlineColour = Regex("""\bColor\s*\(\s*0x""")
        var files = 0
        var inTheme = 0
        val offenders = mutableListOf<String>()
        for (file in MainSourceTree.files()) {
            files++
            val text = file.readText()
            val mask = MainSourceTree.masked(text)
            val rel = MainSourceTree.relative(file)
            val hits = inlineColour.findAll(mask)
            if (rel.startsWith(themeDir)) {
                inTheme += hits.count()
                continue
            }
            hits.forEach { offenders += "$rel:${MainSourceTree.lineAt(text, it.range.first)}" }
        }
        // Live controls: the banned form is seen, and the palette shows it.
        assertTrue("the matcher is blind to Color(0x…)", inlineColour.containsMatchIn("Color(0xFF35566B)"))
        assertTrue("theme shows no colour definitions — the matcher is blind ($inTheme)", inTheme >= 10)
        assertTrue("the walk read too few files ($files)", files >= MIN_FILES)
        assertEquals("hex colours outside $themeDir (of $files files)", emptyList<String>(), offenders)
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

    private companion object {
        /** The tree holds well over this many sources; fewer means the walk broke. */
        const val MIN_FILES = 100
    }
}
