// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.app.UiModeManager
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.about.AboutScreen
import org.min.android.ui.components.GlassProbe
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * TASK-644: when the system's contrast wish makes the glass solid, the
 * Appearance screen says so in one line, so the person sees the cause on the
 * phone without a report. The same probe finds the line's absence with the
 * contrast at 0 (the control). And a debug build carries the probe switch on
 * About, which flips the bars to blur and tint only and is kept.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], qualifiers = "w360dp-h2000dp")
class GlassSolidNoteTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication() as MinApp

    @After
    fun forgetProbe() = GlassProbe.reset()

    private fun count(text: String): Int =
        compose.onAllNodes(hasText(text, substring = true), useUnmergedTree = true).fetchSemanticsNodes().size

    private fun appearanceAt(contrast: Float): Pair<Int, Int> {
        shadowOf(app.getSystemService(UiModeManager::class.java)).setContrast(contrast)
        compose.setContent { MinTheme(useDarkTheme = false) { InterfaceSettingsScreen(onBack = {}, onOpenWallpaper = {}) } }
        val control = count(app.getString(R.string.iface_wallpaper))
        return control to count(app.getString(R.string.iface_glass_solid_contrast))
    }

    @Test
    fun appearance_says_why_the_glass_is_solid() {
        assertEquals("the wallpaper row (control) and the line", 1 to 1, appearanceAt(HIGH))
    }

    /** TASK-644, 2026-12-18: medium contrast keeps the glass, so there is nothing to explain. */
    @Test
    fun appearance_is_quiet_at_medium_contrast() {
        assertEquals("the wallpaper row (control) and no line", 1 to 0, appearanceAt(MEDIUM))
    }

    @Test
    fun appearance_is_quiet_without_a_contrast_wish() {
        assertEquals("the wallpaper row (control) and no line", 1 to 0, appearanceAt(0f))
    }

    @Test
    fun about_has_the_glass_probe_in_a_debug_build() {
        val prefs = app.prefs
        prefs.edit().remove(GlassProbe.KEY).commit()
        compose.setContent { MinTheme(useDarkTheme = false) { AboutScreen(onBack = {}, onOpenLicenses = {}) } }
        val title = app.getString(R.string.about_glass_probe)
        assertEquals(1, count(title))
        compose.onNodeWithText(title).performClick()
        compose.waitForIdle()
        assertTrue("on for the bars", GlassProbe.current)
        assertTrue("kept", prefs.getBoolean(GlassProbe.KEY, false))
    }

    private companion object {
        const val HIGH = 1f
        const val MEDIUM = 0.5f
    }
}
