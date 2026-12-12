// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.store.InterfaceStore.ThemeMode

/**
 * TASK-680: `enableEdgeToEdge()` with the default `SystemBarStyle.auto` took the icon
 * contrast from the phone's `uiMode`. With the app theme set to «Тёмная» on a light
 * phone the status icons stayed dark on a dark screen and the navigation bar light.
 * The bars must follow the theme the app actually draws.
 */
class SystemBarsTest {

    @Test
    fun system_bars_follow_the_app_theme_not_the_phone() {
        val failures = mutableListOf<String>()
        var considered = 0
        for (phoneDark in listOf(false, true)) {
            for (mode in listOf(ThemeMode.LIGHT, ThemeMode.DARK, ThemeMode.SYSTEM)) {
                considered++
                val appDark = resolveAppDark(mode, phoneDark)
                val expected = SystemBarAppearance(
                    lightStatusBars = !appDark,
                    lightNavigationBars = !appDark,
                )
                val actual = systemBarAppearance(mode, phoneDark)
                if (actual != expected) {
                    failures += "phoneDark=$phoneDark app=$mode: expected $expected, got $actual"
                }
            }
        }
        assertEquals("combinations considered", 6, considered)
        assertEquals(failures.joinToString("\n"), emptyList<String>(), failures)
    }

    @Test
    fun explicit_app_theme_ignores_the_phone() {
        for (phoneDark in listOf(false, true)) {
            assertEquals(true, resolveAppDark(ThemeMode.DARK, phoneDark))
            assertEquals(false, resolveAppDark(ThemeMode.LIGHT, phoneDark))
            assertEquals(phoneDark, resolveAppDark(ThemeMode.SYSTEM, phoneDark))
        }
    }
}
