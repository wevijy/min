// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.Context
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsNotSelected
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.hasAnyDescendant
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.store.InterfaceStore
import org.min.android.store.InterfaceStore.ThemeMode
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-815 AC#4 (decided 2026-12-17): the theme is three cards with pictures —
 * "As on the phone", "Light", "Dark" — one choice among them, and the choice
 * survives a restart of the app: a store built anew over the same prefs
 * reads it back, and the screen marks that card and no other.
 */
@RunWith(RobolectricTestRunner::class)
@Config(qualifiers = "ru-w360dp-h740dp")
class ThemeCardsTest {

    @get:Rule
    val compose = createComposeRule()

    private fun card(mode: ThemeMode) = compose.onNodeWithTag("theme_card:${mode.name}", useUnmergedTree = true)

    @Test
    fun theme_choice_survives_restart() {
        val app = RuntimeEnvironment.getApplication() as MinApp
        app.interfaceStore.setThemeMode(ThemeMode.SYSTEM)
        compose.setContent { MinTheme(useDarkTheme = false) { InterfaceSettingsScreen(onBack = {}, onOpenWallpaper = {}) } }

        var checked = 0
        for (pick in listOf(ThemeMode.DARK, ThemeMode.LIGHT, ThemeMode.SYSTEM, ThemeMode.DARK)) {
            card(pick).performScrollTo().performClick()
            compose.waitForIdle()
            // A restart: a new store over the same file, as MinApp builds it.
            val reborn = InterfaceStore(app.getSharedPreferences(MinApp.PREFS, Context.MODE_PRIVATE))
            assertEquals("theme after a restart, picked $pick", pick, reborn.themeMode)
            for (mode in ThemeMode.entries) {
                // Each card carries a picture of its theme, not a word alone.
                card(mode).assert(hasAnyDescendant(hasTestTag("theme_card_picture")))
                if (mode == pick) card(mode).assertIsSelected() else card(mode).assertIsNotSelected()
            }
            checked++
        }
        assertEquals("picks checked", 4, checked)
    }
}
