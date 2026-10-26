// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.width
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.LARGE_FONT_SCALE
import org.min.android.ui.WithFontScale
import org.min.android.ui.assertWholeText
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-453 AC#2: on a 360 dp screen at font scale 1.3 the segment strip of
 * «Interface» took its full width and left the title less than its longest
 * word, so «Chat wallpaper» broke inside a word («wallpape / r»), and the
 * Russian titles stood one letter per line.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE) // real font metrics: legacy mode never breaks a line
class SegmentRowWrapTest {

    @get:Rule
    val compose = createComposeRule()

    private fun narrowLargeFont(title: String, options: List<String>) {
        compose.setContent {
            WithFontScale(LARGE_FONT_SCALE) {
                MinTheme {
                    Box(Modifier.width(360.dp)) {
                        SegmentRow(title = title, options = options, selected = 0, onSelect = {})
                    }
                }
            }
        }
    }

    @Test
    fun the_wallpaper_title_keeps_its_words_whole() {
        val options = listOf("None", "Warm", "Cool")
        narrowLargeFont("Chat wallpaper", options)
        compose.assertWholeText("Chat wallpaper")
        options.forEach { compose.assertWholeText(it) }
    }

    @Test
    fun the_russian_wallpaper_title_keeps_its_words_whole() {
        narrowLargeFont("Обои чата", listOf("Нет", "Тёплые", "Прохладные"))
        compose.assertWholeText("Обои чата")
        // Not every segment: under Robolectric's wider font the Russian strip is
        // wider than the screen, while on the emulator it fits (320 of 328 dp).
        compose.assertWholeText("Тёплые")
    }

    @Test
    fun with_room_the_title_stays_beside_the_strip() {
        compose.setContent {
            MinTheme {
                Box(Modifier.width(480.dp)) {
                    SegmentRow(title = "Text size", options = listOf("S", "M", "L"), selected = 0, onSelect = {})
                }
            }
        }
        val title = compose.onNodeWithText("Text size", useUnmergedTree = true).fetchSemanticsNode().boundsInRoot
        val strip = compose.onNodeWithText("S", useUnmergedTree = true).fetchSemanticsNode().boundsInRoot
        assertTrue("strip $strip is not right of title $title", strip.left > title.right)
        assertTrue("strip $strip is not level with title $title", strip.top < title.bottom && strip.bottom > title.top)
    }

    @Test
    fun the_theme_title_keeps_its_words_whole() {
        val options = listOf("System", "Light", "Dark")
        narrowLargeFont("Dark theme", options)
        compose.assertWholeText("Dark theme")
        options.forEach { compose.assertWholeText(it) }
    }
}
