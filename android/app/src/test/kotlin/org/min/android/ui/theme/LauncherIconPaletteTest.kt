// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.ui.graphics.toArgb
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-389: the launcher icon is drawn in the brand-kit colours (`site/brand-kit.html`:
 * ground `#0A0E16`, left stroke `#E8EBF2`, right stroke `#E8944A`), which are the dark
 * palette tokens [PalADarkBg], [PalADarkText] and [PalADarkPrimary].
 *
 * The icon lived on the old light palette for months because its colours were hex
 * literals inside the vector drawables, which nothing compared with the theme. Now the
 * drawables reference `@color/ic_launcher_*` and this test ties those resources to the
 * Kotlin tokens — a text parse, the same instrument as [org.min.android.MainSourceTree].
 */
class LauncherIconPaletteTest {

    private fun resRoot(): File {
        val candidates = listOf(File("src/main/res"), File("app/src/main/res"), File("android/app/src/main/res"))
        val root = candidates.firstOrNull { it.isDirectory }
        assertTrue("src/main/res not found (cwd=${File(".").absolutePath}) — the probe is broken", root != null)
        return root!!
    }

    private fun colorResource(name: String): Int {
        val file = File(resRoot(), "values/colors.xml")
        assertTrue("missing ${file.path}", file.isFile)
        val match = Regex("""<color\s+name="$name">#([0-9A-Fa-f]{6,8})</color>""").find(file.readText())
        assertTrue("no <color name=\"$name\"> in ${file.path}", match != null)
        val hex = match!!.groupValues[1]
        val argb = if (hex.length == 6) "FF$hex" else hex
        return argb.toLong(16).toInt()
    }

    @Test
    fun launcher_colour_resources_are_the_brand_tokens() {
        assertEquals("ground", PalADarkBg.toArgb(), colorResource("ic_launcher_ground"))
        assertEquals("left stroke", PalADarkText.toArgb(), colorResource("ic_launcher_stroke_left"))
        assertEquals("right stroke", PalADarkPrimary.toArgb(), colorResource("ic_launcher_stroke_right"))
    }

    @Test
    fun launcher_layers_reference_resources_not_literals() {
        val drawables = listOf("ic_launcher_background.xml", "ic_launcher_foreground.xml")
        var colourAttributes = 0
        for (name in drawables) {
            val file = File(resRoot(), "drawable/$name")
            assertTrue("missing ${file.path}", file.isFile)
            val attributes = Regex("""android:(fill|stroke)Color="([^"]*)"""").findAll(file.readText()).toList()
            colourAttributes += attributes.size
            for (attribute in attributes) {
                val value = attribute.groupValues[2]
                assertTrue("$name: colour literal $value, expected @color/ic_launcher_*", value.startsWith("@color/ic_launcher_"))
            }
        }
        // background: one fill; foreground: two strokes. Fewer means the parse missed the shape.
        assertEquals("colour attributes examined", 3, colourAttributes)
    }
}
