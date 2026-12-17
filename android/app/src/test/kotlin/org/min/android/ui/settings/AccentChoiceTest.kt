// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.AccentChoicesDark
import org.min.android.ui.theme.AccentChoicesLight
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-814 item 1 (decided 2026-12-16: "Main color does not always switch; in
 * the light theme colour 1 turns into colour 3"). Every tap on a swatch must
 * reach the theme, and the pick must survive a switch of the theme: the
 * same swatch index, drawn in the other theme's palette.
 *
 * Measured on the emulator before this test (2026-12-16, `min_test`): 6 of 6
 * taps in the light theme and 5 of 5 in the dark changed the primary to the
 * picked swatch, and light → dark → light kept the index. The pick applies;
 * what the user saw is the palette (see the task notes), so this test pins
 * the behaviour rather than catching a fault.
 */
@RunWith(RobolectricTestRunner::class)
class AccentChoiceTest {

    @get:Rule
    val compose = createComposeRule()

    private fun swatch(i: Int) = RuntimeEnvironment.getApplication()
        .getString(R.string.iface_accent_option, i + 1, AccentChoicesLight.size)

    @Test
    fun accent_choice_survives_theme_switch() {
        var dark by mutableStateOf(false)
        var picked by mutableIntStateOf(0)
        var primary = Color.Unspecified
        compose.setContent {
            MinTheme(useDarkTheme = dark, accentIndex = picked) {
                val now = MaterialTheme.colorScheme.primary
                SideEffect { primary = now }
                AccentRow(selected = picked, onSelect = { picked = it })
            }
        }
        var checked = 0
        // Every order of taps a person makes: forward, back, and the same swatch twice.
        for (i in listOf(2, 1, 3, 0, 2, 0, 0)) {
            for (theme in listOf(false, true, false)) {
                dark = theme
                compose.waitForIdle()
                compose.onNodeWithContentDescription(swatch(i)).performClick()
                compose.waitForIdle()
                val palette = if (theme) AccentChoicesDark else AccentChoicesLight
                assertEquals("tap on swatch $i (dark=$theme) reaches the theme", palette[i], primary)
                compose.onNodeWithContentDescription(swatch(i)).assertIsSelected()
                // The other theme draws the same index in its own palette.
                dark = !theme
                compose.waitForIdle()
                val other = if (!theme) AccentChoicesDark else AccentChoicesLight
                assertEquals("swatch $i after the switch to dark=${!theme}", other[i], primary)
                compose.onNodeWithContentDescription(swatch(i)).assertIsSelected()
                checked++
            }
        }
        assertEquals("taps checked", 21, checked)
    }
}
