// SPDX-License-Identifier: Apache-2.0
package org.min.android.navigation

import androidx.activity.OnBackPressedDispatcher
import androidx.activity.compose.LocalOnBackPressedDispatcherOwner
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeLeft
import androidx.navigation.NavHostController
import androidx.navigation.compose.rememberNavController
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-734: a `min://intro` link opened while a screen sits on top of the tabs
 * (Settings → Nodes, an open chat) popped back to the tabs but left the user on
 * the tab they came from; the "Add …?" sheet waited on Contacts until the tab
 * was tapped. From a tab itself it worked. Driven through the real
 * [MinNavGraph], the way `MainActivity` hands it the link.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class IntroLinkFromAnyScreenTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = ApplicationProvider.getApplicationContext<android.app.Application>()
    private var round by mutableIntStateOf(0)
    private var link by mutableStateOf<String?>(null)
    private lateinit var nav: NavHostController
    private lateinit var dispatcher: OnBackPressedDispatcher

    /** Where the user is when the link comes: a tab, then maybe a screen over it. */
    private data class Start(val name: String, val tab: Int?, val screen: String?)

    private val starts = listOf(
        Start("Chats tab", null, null),
        Start("Contacts tab", R.string.tab_nearby, null),
        Start("Settings tab", R.string.tab_settings, null),
        Start("Settings → Nodes", R.string.tab_settings, Routes.NODES),
        Start("Settings → Network", R.string.tab_settings, Routes.NET),
        Start("Chats → a chat", null, "${Routes.CHAT}/${"ab".repeat(16)}/Boris"),
        Start("Contacts → a chat", R.string.tab_nearby, "${Routes.CHAT}/${"cd".repeat(16)}/Vera"),
    )

    private fun show() {
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                // A new round is a fresh app: its own back stack and tab.
                key(round) {
                    val controller = rememberNavController()
                    nav = controller
                    dispatcher = LocalOnBackPressedDispatcherOwner.current!!.onBackPressedDispatcher
                    MinNavGraph(
                        isOnboarded = true,
                        deepLinkIntro = link,
                        onDeepLinkIntroConsumed = { link = null },
                        navController = controller,
                    )
                }
            }
        }
        compose.waitForIdle()
    }

    private fun route() = nav.currentBackStackEntry?.destination?.route

    private fun sheetsOpen() = compose.onAllNodesWithText(app.getString(R.string.card_tab_scan))
        .fetchSemanticsNodes().size

    @Test
    fun an_intro_link_opens_its_sheet_from_any_screen() {
        show()
        var tried = 0
        for (start in starts) {
            compose.runOnUiThread { round++ }
            compose.waitForIdle()
            assertEquals("premise (${start.name}): a fresh app is on the tabs", Routes.MAIN, route())
            start.tab?.let { tab ->
                compose.onNode(hasText(app.getString(tab)) and hasClickAction()).performClick()
                compose.waitForIdle()
            }
            start.screen?.let { screen ->
                compose.runOnUiThread { nav.navigate(screen) }
                compose.waitForIdle()
                assertEquals("premise (${start.name}): the screen is on top", screen.substringBefore('/'), route()?.substringBefore('/'))
            }
            assertEquals("premise (${start.name}): no sheet yet", 0, sheetsOpen())

            compose.runOnUiThread { link = LINK }
            compose.waitForIdle()

            assertEquals("${start.name}: back on the tabs", Routes.MAIN, route())
            assertTrue("${start.name}: the card sheet is up, on Contacts", sheetsOpen() > 0)
            tried++
        }
        assertEquals("execution proof: every start was tried", starts.size, tried)
    }

    /**
     * The cure's other side: the pager still reports the page a swipe settles
     * on. Seen through TASK-399's Back: off "Chats" the app takes Back.
     */
    @Test
    fun a_swipe_still_sets_the_tab() {
        show()
        assertFalse("premise: on Chats Back is the system's", dispatcher.hasEnabledCallbacks())
        compose.onRoot().performTouchInput { swipeLeft() }
        compose.waitForIdle()
        assertTrue("after the swipe the tab is Contacts: Back is the app's", dispatcher.hasEnabledCallbacks())
    }

    private companion object {
        const val LINK = "min://intro?v=1&c=AAAA"
    }
}
