// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.onNodeWithContentDescription
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.NodePing
import org.min.android.ui.chat.Age
import org.min.android.ui.chat.AgeUnit
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-718 (design review findings 21–22): the server row says its state in
 * words and connects only by its own control. TASK-878: that control is a
 * switch, and a tap on the row opens the node's page without connecting.
 */
@RunWith(RobolectricTestRunner::class)
class ServerRowStatesTest {

    @get:Rule
    val compose = createComposeRule()

    private fun s(id: Int, vararg args: Any) = RuntimeEnvironment.getApplication().getString(id, *args)

    @Test
    fun server_row_states_are_named() {
        val toggled = mutableListOf<String>()
        val opened = mutableListOf<String>()
        val kolya = "Kolya · 203.0.113.7:4242"
        val relay = "relay.example.org:4242"
        compose.setContent {
            MinTheme {
                Column {
                    NodeRow(
                        addr = kolya,
                        verified = true,
                        active = true,
                        linked = true,
                        mailHere = true,
                        ping = NodePing.Answered(48),
                        onOpen = { opened += kolya },
                        onToggle = { toggled += kolya },
                    )
                    NodeRow(
                        addr = relay,
                        verified = true,
                        active = false,
                        linked = false,
                        seen = Age(5, AgeUnit.MIN),
                        onOpen = { opened += relay },
                        onToggle = { toggled += relay },
                    )
                }
            }
        }
        val state = listOf(s(R.string.net_node_connected), s(R.string.net_node_ping, 48), s(R.string.net_node_keeps_mail))
        compose.onNodeWithText(state.joinToString(" · ")).assertExists()
        val seen = s(R.string.net_node_seen, "5 min")
        compose.onNodeWithText("${s(R.string.net_node_saved)} · $seen").assertExists()

        // A tap on the row opens the page and connects nothing.
        compose.onNodeWithText(relay).performClick()
        assertEquals(listOf(relay), opened)
        assertEquals(emptyList<String>(), toggled)

        // The switch is named after its node, and does not open the page.
        compose.onNodeWithContentDescription(s(R.string.net_node_switch_cd, kolya)).assertIsOn().performClick()
        compose.onNodeWithContentDescription(s(R.string.net_node_switch_cd, relay)).assertIsOff().performClick()
        assertEquals(listOf(kolya, relay), toggled)
        assertEquals(listOf(relay), opened)
    }
}
