// SPDX-License-Identifier: Apache-2.0
package org.min.android.navigation

import androidx.activity.OnBackPressedDispatcher
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.components.MinTab
import org.robolectric.RobolectricTestRunner

/**
 * TASK-399 (decision 2026-10-20): Back goes to the previous screen
 * inside a tab, to "Chats" from the root of another tab, and from the root
 * of "Chats" to the system (Min goes to the background). Field: one Back on
 * the root of "Settings" sent Min to the background.
 *
 * The graph here has the shape of [MinNavGraph]: the tabs are one
 * destination with the tab in saveable state, a screen opened from a tab is
 * a destination on top.
 */
@RunWith(RobolectricTestRunner::class)
class TabRootBackTest {

    @get:Rule
    val compose = createComposeRule()

    private lateinit var nav: NavHostController
    private lateinit var dispatcher: OnBackPressedDispatcher
    private var tab = MinTab.Chats.route

    private fun setGraph(withHandler: Boolean = true) {
        compose.setContent {
            nav = rememberNavController()
            dispatcher = LocalOnBackPressedDispatcherOwner.current!!.onBackPressedDispatcher
            NavHost(navController = nav, startDestination = "main") {
                composable("main") {
                    var current by rememberSaveable { mutableStateOf(tab) }
                    tab = current
                    if (withHandler) TabRootBackHandler(tab = current, onTab = { current = it })
                }
                composable("child") {}
            }
        }
    }

    private fun openTab(route: String) {
        tab = route
    }

    private fun back() {
        compose.runOnUiThread { dispatcher.onBackPressed() }
        compose.waitForIdle()
    }

    private fun route(): String? = nav.currentBackStackEntry?.destination?.route

    @Test
    fun inside_a_tab_back_returns_to_the_previous_screen() {
        openTab(MinTab.Settings.route)
        setGraph()
        compose.runOnUiThread { nav.navigate("child") }
        compose.waitForIdle()
        assertEquals("execution proof: the screen is on top", "child", route())

        back()

        assertEquals("main", route())
        assertEquals("the tab is kept", MinTab.Settings.route, tab)
    }

    @Test
    fun the_root_of_settings_goes_to_chats() {
        openTab(MinTab.Settings.route)
        setGraph()
        assertTrue("Back is handled in the app", dispatcher.hasEnabledCallbacks())

        back()

        assertEquals(MinTab.Chats.route, tab)
        assertEquals("main", route())
        assertFalse("then Chats leaves Back to the system", dispatcher.hasEnabledCallbacks())
    }

    @Test
    fun the_root_of_nearby_goes_to_chats() {
        openTab(MinTab.Nearby.route)
        setGraph()
        back()
        assertEquals(MinTab.Chats.route, tab)
    }

    @Test
    fun the_root_of_chats_leaves_back_to_the_system() {
        setGraph()
        assertEquals(MinTab.Chats.route, tab)
        assertFalse("nothing in the app takes Back: Min goes to the background", dispatcher.hasEnabledCallbacks())
    }

    /** Control: without the handler the root of "Settings" left Back to the system — the field report. */
    @Test
    fun control_without_the_handler_settings_root_leaves_the_app() {
        openTab(MinTab.Settings.route)
        setGraph(withHandler = false)
        assertFalse(dispatcher.hasEnabledCallbacks())
    }
}
