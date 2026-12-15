// SPDX-License-Identifier: Apache-2.0
package org.min.android.navigation

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.navigation.NavHostController
import androidx.navigation.compose.rememberNavController
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.identity.AddressWidth
import org.min.android.ui.settings.Setting
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-764 (decision 2, 2026-12-15): the nodes are ONE list, as
 * TASK-720 made them, but inside "Network" — no screen of their own. Driven
 * through the real [MinNavGraph] the way `MainActivity` hands it a
 * `min://node` link: the link lands on Network, its "Add this node?" dialog
 * is up, and the node list is on that screen.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class NodeListInNetworkTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = ApplicationProvider.getApplicationContext<android.app.Application>()
    private var link by mutableStateOf<String?>(null)
    private lateinit var nav: NavHostController

    @Test
    fun the_node_list_lives_in_network() {
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                val controller = rememberNavController()
                nav = controller
                MinNavGraph(
                    isOnboarded = true,
                    deepLinkNode = link,
                    onDeepLinkNodeConsumed = { link = null },
                    navController = controller,
                )
            }
        }
        compose.waitForIdle()
        assertEquals("premise: the app is on the tabs", Routes.MAIN, nav.currentBackStackEntry?.destination?.route)

        compose.runOnUiThread { link = "min://node?h=203.0.113.7&p=4242&id=${"5e".repeat(AddressWidth.BYTES)}&n=Kolya" }
        compose.waitForIdle()

        assertEquals("a node link lands on Network", Routes.NET, nav.currentBackStackEntry?.destination?.route)
        assertTrue(
            "the «Add this node?» dialog is up over it",
            compose.onAllNodesWithText(app.getString(R.string.net_node_link_title)).fetchSemanticsNodes().isNotEmpty(),
        )
        assertEquals(
            "the one node list is on the Network screen",
            1,
            compose.onAllNodes(hasTestTag("setting:${Setting.NODES.name}"), useUnmergedTree = true).fetchSemanticsNodes().size,
        )
        // Control: the matcher finds a row the Network screen always draws.
        assertEquals(
            1,
            compose.onAllNodes(hasTestTag("setting:${Setting.WIFI.name}"), useUnmergedTree = true).fetchSemanticsNodes().size,
        )
    }
}
