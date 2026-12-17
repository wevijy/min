// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.test.junit4.v2.createComposeRule
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.WithFontScale
import org.min.android.ui.assertWholeText
import org.min.android.ui.theme.MinTheme
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-814 (decided 2026-12-17): on a 360 dp phone «Appearance» broke
 * «Основно|й цвет» at font 1.0 — the title took what the four 48 dp swatches
 * left — and «Прохладны|е» at 1.3, a third of the row being narrower than
 * the word. Every label of the screen stays whole at 1.0, 1.3 and 2.0.
 */
@RunWith(ParameterizedRobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE) // real font metrics: legacy mode never breaks a line
@Config(qualifiers = "ru-w360dp-h740dp")
class AppearanceLabelsWholeTest(private val fontScale: Float) {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun appearance_labels_break_between_words_only() {
        compose.setContent {
            WithFontScale(fontScale) { MinTheme(useDarkTheme = false) { InterfaceSettingsScreen(onBack = {}) } }
        }
        val app = RuntimeEnvironment.getApplication()
        listOf(R.string.iface_accent, R.string.iface_wallpaper_none, R.string.iface_wallpaper_warm, R.string.iface_wallpaper_cool)
            .map { app.getString(it) }
            .forEach { compose.assertWholeText(it) }
    }

    companion object {
        @JvmStatic
        @ParameterizedRobolectricTestRunner.Parameters(name = "font={0}")
        fun scales(): List<Array<Any>> = listOf(1f, 1.3f, 2f).map { arrayOf<Any>(it) }
    }
}

/** TASK-814: the reflow rule of the wallpaper samples, without a render. */
class ColumnsThatFitTest {
    @Test
    fun columns_reflow_before_a_word_breaks() {
        org.junit.Assert.assertEquals("all three fit", 3, columnsThatFit(count = 3, widest = 80, total = 300, gap = 8))
        // (300 - 16) / 3 = 94: one px short of a 95 px word, two to a line.
        org.junit.Assert.assertEquals("two to a line", 2, columnsThatFit(count = 3, widest = 95, total = 300, gap = 8))
        org.junit.Assert.assertEquals("one to a line", 1, columnsThatFit(count = 3, widest = 200, total = 300, gap = 8))
        org.junit.Assert.assertEquals("never zero", 1, columnsThatFit(count = 3, widest = 400, total = 300, gap = 8))
    }
}
