// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createComposeRule
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.store.InterfaceStore.ThemeMode
import org.min.android.ui.WithFontScale
import org.min.android.ui.assertWholeText
import org.min.android.ui.theme.MinTheme
import org.robolectric.ParameterizedRobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-814 (decided 2026-12-17): on a 360 dp phone "Appearance" in Russian
 * broke "Main color" inside a word at font 1.0 — the title took what the four 48 dp swatches
 * left — and "Cool" at 1.3, a third of the row being narrower than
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
            WithFontScale(fontScale) { MinTheme(useDarkTheme = false) { InterfaceSettingsScreen(onBack = {}, onOpenWallpaper = {}) } }
        }
        val app = RuntimeEnvironment.getApplication()
        // TASK-815: the theme cards stand where the wallpaper strip stood; the wallpapers moved a step down.
        listOf(R.string.iface_accent, R.string.iface_wallpaper).map { app.getString(it) }.forEach { compose.assertWholeText(it) }
        // "As on the phone" is the language row's value too; each card's own label is the one read.
        val themes = mapOf(
            ThemeMode.SYSTEM to R.string.iface_theme_system,
            ThemeMode.LIGHT to R.string.iface_theme_light,
            ThemeMode.DARK to R.string.iface_theme_dark,
        )
        for ((mode, label) in themes) compose.assertWholeText(app.getString(label), within = hasTestTag(themeCardTag(mode)))
    }

    /** TASK-815: the pattern tiles, three to a line at 1.0, keep their names whole at every size. */
    @Test
    fun wallpaper_labels_break_between_words_only() {
        compose.setContent {
            WithFontScale(fontScale) { MinTheme(useDarkTheme = false) { WallpaperSettingsScreen(onBack = {}) } }
        }
        val app = RuntimeEnvironment.getApplication()
        listOf(
            R.string.iface_pattern_none,
            R.string.iface_pattern_mesh,
            R.string.iface_pattern_dots,
            R.string.iface_pattern_waves,
            R.string.iface_pattern_rhombs,
            R.string.iface_pattern_rings,
            R.string.iface_pattern_footer,
        ).map { app.getString(it) }.forEach { compose.assertWholeText(it) }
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
