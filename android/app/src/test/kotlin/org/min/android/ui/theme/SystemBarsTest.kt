// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.store.InterfaceStore.ThemeMode

/**
 * TASK-680: `enableEdgeToEdge()` with the default `SystemBarStyle.auto` took the icon
 * contrast from the phone's `uiMode`. With the app theme set to «Тёмная» on a light
 * phone the status icons stayed dark on a dark screen and the navigation bar light.
 * The bars must follow the theme the app actually draws, except where the system
 * draws the bar content in the phone's theme: the buttons of the 3-button navigation.
 */
class SystemBarsTest {

    @Test
    fun system_bars_follow_the_app_theme_not_the_phone() {
        val failures = mutableListOf<String>()
        var considered = 0
        for (buttonNav in listOf(false, true)) {
            for (phoneDark in listOf(false, true)) {
                for (mode in listOf(ThemeMode.LIGHT, ThemeMode.DARK, ThemeMode.SYSTEM)) {
                    considered++
                    val appDark = resolveAppDark(mode, phoneDark)
                    val actual = systemBarAppearance(mode, phoneDark, buttonNav)
                    val case = "buttonNav=$buttonNav phoneDark=$phoneDark app=$mode: $actual"
                    // The status bar is always drawn over the app's own top bar.
                    if (actual.lightStatusBars != !appDark) failures += "status: $case"
                    // The gesture handle is drawn over the app's content.
                    if (!buttonNav && actual.lightNavigationBars != !appDark) failures += "nav: $case"
                }
            }
        }
        assertEquals("combinations considered", 12, considered)
        assertEquals(failures.joinToString("\n"), emptyList<String>(), failures)
    }

    /**
     * Launcher3's taskbar, which draws the 3-button bar on the API 35 emulator, colours
     * the buttons by the phone's theme whatever the app asks for (emulator 2026-12-12:
     * dark app on a light phone 71 on 21, 2.0:1; light app on a dark phone 199 on 254,
     * 1.7:1). The bar under them must then be in the phone's theme, on an opaque enough
     * scrim of our own: the system's dark contrast scrim over a light app gave 199 on 138.
     */
    @Test
    fun three_button_nav_keeps_the_phone_contrast() {
        val failures = mutableListOf<String>()
        var considered = 0
        for (buttonNav in listOf(false, true)) {
            for (phoneDark in listOf(false, true)) {
                for (mode in listOf(ThemeMode.LIGHT, ThemeMode.DARK, ThemeMode.SYSTEM)) {
                    considered++
                    val actual = systemBarAppearance(mode, phoneDark, buttonNav)
                    val case = "buttonNav=$buttonNav phoneDark=$phoneDark app=$mode: $actual"
                    if (actual.navigationBarScrim != buttonNav) failures += "scrim: $case"
                    if (buttonNav && actual.lightNavigationBars != !phoneDark) failures += "nav: $case"
                }
            }
        }
        assertEquals("combinations considered", 12, considered)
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
