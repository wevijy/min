// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.assertHasNoClickAction
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.chat.Age
import org.min.android.ui.chat.AgeUnit
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-718 (design review findings 21–22): the server row says its state in
 * words — connected or not, "mail here", when it was last on contact — and
 * connects only by its own button, not by a tap anywhere on the row.
 */
@RunWith(RobolectricTestRunner::class)
class ServerRowStatesTest {

    @get:Rule
    val compose = createComposeRule()

    private fun s(id: Int, vararg args: Any) = RuntimeEnvironment.getApplication().getString(id, *args)

    @Test
    fun server_row_states_are_named() {
        var taps = 0
        compose.setContent {
            MinTheme {
                Column {
                    NodeRow(
                        addr = "Kolya · 203.0.113.7:4242",
                        verified = true,
                        active = true,
                        linked = true,
                        mailHere = true,
                        onConnect = { taps++ },
                        onDelete = {},
                    )
                    NodeRow(
                        addr = "relay.example.org:4242",
                        verified = true,
                        active = false,
                        linked = false,
                        seen = Age(5, AgeUnit.MIN),
                        onConnect = { taps += 10 },
                        onDelete = {},
                    )
                }
            }
        }
        val connected = s(R.string.net_node_connected)
        val mailHere = s(R.string.net_node_mail_here)
        compose.onNodeWithText("$connected · $mailHere").assertExists()
        val seen = s(R.string.net_node_seen, "5 min")
        compose.onNodeWithText("${s(R.string.net_node_saved)} · $seen").assertExists()

        // The row itself is not a button: a tap on the name connects nothing.
        compose.onNodeWithText("Kolya · 203.0.113.7:4242").assertHasNoClickAction()
        compose.onNodeWithText("relay.example.org:4242").assertHasNoClickAction()

        // The explicit buttons say what they do, and do it.
        compose.onNode(hasText(s(R.string.net_node_disconnect)) and hasClickAction()).performClick()
        assertEquals(1, taps)
        compose.onNode(hasText(s(R.string.net_node_connect)) and hasClickAction()).performClick()
        assertEquals(11, taps)
    }
}
