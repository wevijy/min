// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.theme

import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.tappableElement
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import org.min.android.store.InterfaceStore

/**
 * How the system bars draw their icons: `true` = a light bar appearance, i.e. dark
 * icons (for a light screen behind the bar); `false` = light icons over a dark screen.
 * [navigationBarScrim]: the navigation bar gets our own scrim, [BUTTON_NAV_LIGHT_SCRIM]
 * or [BUTTON_NAV_DARK_SCRIM] by [lightNavigationBars]; otherwise it stays transparent.
 */
data class SystemBarAppearance(
    val lightStatusBars: Boolean,
    val lightNavigationBars: Boolean,
    val navigationBarScrim: Boolean,
)

/**
 * TASK-680: the scrim under the 3-button bar on a light phone: white at 90 %, the
 * framework's own light contrast scrim.
 */
const val BUTTON_NAV_LIGHT_SCRIM: Int = 0xE6FFFFFF.toInt()

/**
 * TASK-680: the scrim under the 3-button bar on a dark phone: the same 90 % in the dark
 * grey of androidx's dark scrim. The system's dark contrast scrim is 50 %, and over a
 * light app it left the phone's light buttons at 199 on 138 (emulator, 2.0:1).
 */
const val BUTTON_NAV_DARK_SCRIM: Int = 0xE61B1B1B.toInt()

/** The app's resolved theme: the Settings → Appearance choice, the phone only for SYSTEM. */
fun resolveAppDark(mode: InterfaceStore.ThemeMode, phoneDark: Boolean): Boolean = when (mode) {
    InterfaceStore.ThemeMode.SYSTEM -> phoneDark
    InterfaceStore.ThemeMode.LIGHT -> false
    InterfaceStore.ThemeMode.DARK -> true
}

/**
 * TASK-680: the bar appearance for the app's theme [mode] on a phone whose own theme is
 * [phoneDark], with button navigation [buttonNav] or the gesture handle.
 *
 * The status bar and the gesture handle are drawn over the app's own screen, so they
 * follow the theme the app draws: a dark app on a light phone needs light icons, the
 * default `SystemBarStyle.auto` gave dark ones. The 3-button bar does not: Launcher3's
 * taskbar colours its buttons by the phone's theme whatever the app asks for, so the
 * bar under them follows the phone, on a scrim of our own.
 */
fun systemBarAppearance(
    mode: InterfaceStore.ThemeMode,
    phoneDark: Boolean,
    buttonNav: Boolean,
): SystemBarAppearance {
    val light = !resolveAppDark(mode, phoneDark)
    return SystemBarAppearance(
        lightStatusBars = light,
        lightNavigationBars = if (buttonNav) !phoneDark else light,
        navigationBarScrim = buttonNav,
    )
}

/**
 * Whether the navigation bar shows buttons (3- or 2-button navigation): its buttons are
 * tappable, the gesture handle is not, so only button navigation has a tappable-element
 * inset at the bottom or, in landscape, at a side.
 */
@Composable
fun isButtonNavigation(): Boolean {
    val insets = WindowInsets.tappableElement
    val density = LocalDensity.current
    val direction = LocalLayoutDirection.current
    return insets.getBottom(density) > 0 ||
        insets.getLeft(density, direction) > 0 ||
        insets.getRight(density, direction) > 0
}
