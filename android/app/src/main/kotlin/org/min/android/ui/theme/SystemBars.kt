// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import org.min.android.store.InterfaceStore

/**
 * How the system bars draw their icons: `true` = a light bar appearance, i.e. dark
 * icons (for a light screen behind the bar); `false` = light icons over a dark screen.
 */
data class SystemBarAppearance(
    val lightStatusBars: Boolean,
    val lightNavigationBars: Boolean,
)

/** The app's resolved theme: the Settings → Appearance choice, the phone only for SYSTEM. */
fun resolveAppDark(mode: InterfaceStore.ThemeMode, phoneDark: Boolean): Boolean = when (mode) {
    InterfaceStore.ThemeMode.SYSTEM -> phoneDark
    InterfaceStore.ThemeMode.LIGHT -> false
    InterfaceStore.ThemeMode.DARK -> true
}

/**
 * TASK-680: the bar appearance for the app's theme [mode] on a phone whose own theme is
 * [phoneDark]. The bars follow the theme the app draws, not the phone's: a dark app on a
 * light phone needs light icons, the default `SystemBarStyle.auto` gave dark ones.
 */
fun systemBarAppearance(mode: InterfaceStore.ThemeMode, phoneDark: Boolean): SystemBarAppearance {
    val light = !resolveAppDark(mode, phoneDark)
    return SystemBarAppearance(lightStatusBars = light, lightNavigationBars = light)
}
