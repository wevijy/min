// SPDX-License-Identifier: Apache-2.0
package org.min.android.navigation

import androidx.navigation.NavController
import org.min.android.ui.settings.Setting
import org.min.android.ui.settings.SettingJump
import org.min.android.ui.settings.SettingsPage
import org.min.android.ui.settings.isSection
import org.min.android.ui.settings.opens

/**
 * TASK-726: the route of each settings page, for a search hit to open it;
 * null for the Settings tab itself, which a hit never opens (a section row
 * opens its section). No `else`: a new page does not compile without one.
 */
fun settingsRoute(page: SettingsPage): String? = when (page) {
    SettingsPage.HUB -> null
    SettingsPage.ACCOUNT -> Routes.IDENTITY
    SettingsPage.BACKUP -> Routes.BACKUP
    SettingsPage.PHRASE -> Routes.PHRASE
    SettingsPage.PASSWORD -> Routes.RECOVERY
    SettingsPage.PRIVACY -> Routes.PRIVACY
    SettingsPage.NOTIFICATIONS -> Routes.NOTIFICATIONS
    SettingsPage.NETWORK -> Routes.NET
    SettingsPage.DATA -> Routes.DATA
    SettingsPage.APPEARANCE -> Routes.INTERFACE
    SettingsPage.ABOUT -> Routes.ABOUT
}

/** Opens [setting]'s page from the search, its row aimed to light up there (a section opens unlit). */
internal fun openFromSearch(nav: NavController, setting: Setting) {
    val route = settingsRoute(setting.opens()) ?: return
    SettingJump.aim(if (setting.isSection) null else setting)
    nav.navigate(route)
}
