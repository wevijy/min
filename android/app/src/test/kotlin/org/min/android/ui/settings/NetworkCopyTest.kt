// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.service.NodeViewModel
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowLooper

/**
 * TASK-811 (decided 2026-12-16): Network says nothing a person reads as "this
 * could be switched off": no "Always" at the end of the Bluetooth row or the
 * relay row, and no "Only while charging". The rows themselves are the
 * control: the same probe finds their titles on the same screen.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h2000dp")
class NetworkCopyTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication() as MinApp

    private fun count(text: String, substring: Boolean = false): Int =
        compose.onAllNodes(hasText(text, substring = substring), useUnmergedTree = true).fetchSemanticsNodes().size

    /** TASK-925: what a node is stands before the list, not in small print under it. */
    @Test
    fun the_node_is_explained_above_the_list() {
        val vm = NodeViewModel(app)
        ShadowLooper.idleMainLooper()
        compose.setContent { MinTheme { NetSettingsScreen(nodeVm = vm, onBack = {}) } }
        compose.waitForIdle()
        fun top(id: Int) = compose.onNodeWithText(app.getString(id), useUnmergedTree = true).fetchSemanticsNode().boundsInRoot.top
        assertTrue("the phrase stands above the rows", top(R.string.nodes_intro) < top(R.string.net_node_add))
    }

    @Test
    fun network_screen_has_no_always_label() {
        val vm = NodeViewModel(app)
        ShadowLooper.idleMainLooper()
        compose.setContent { MinTheme { NetSettingsScreen(nodeVm = vm, onBack = {}) } }
        compose.waitForIdle()
        assertTrue("the Bluetooth row is drawn", count(app.getString(R.string.net_ble_title)) > 0)
        assertTrue("the relay row is drawn", count(app.getString(R.string.net_relay_title)) > 0)
        assertEquals("no «Always» on Network", 0, count("Always"))
        assertEquals("no «Only while charging» on Network", 0, count("Only while charging", substring = true))
    }
}
