// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.NodePing
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** TASK-878: a saved node's page — change the address, share, remove. */
@RunWith(RobolectricTestRunner::class)
class NodePageTest {

    @get:Rule
    val compose = createComposeRule()

    private val w = "n1.${"ab".repeat(32)}.0-0"
    private val node = "min://node?h=203.0.113.7&p=24123&w=$w&n=Kolya"
    private val saved = mutableListOf<String>()
    private var left = 0
    private var deleted = 0
    private var refusal: Int? = null

    private fun s(id: Int, vararg args: Any) = RuntimeEnvironment.getApplication().getString(id, *args)

    private fun show() = compose.setContent {
        MinTheme {
            NodePage(
                node = node, active = true, linked = true, ping = NodePing.Answered(48), mailHere = true,
                onBack = { left++ }, onActive = {}, onMailHere = {},
                onSave = {
                    saved += it
                    refusal
                },
                onDelete = { deleted++ },
            )
        }
    }

    private fun button(id: Int) = compose.onNode(hasText(s(id)) and hasClickAction())

    @Test
    fun the_address_is_changed_in_place() {
        show()
        compose.onNodeWithText(s(R.string.nodes_mail_here)).assertIsOn()
        // Nothing typed, nothing to save.
        button(R.string.node_save).assertDoesNotExist()

        compose.onNodeWithText("24123").performScrollTo().performTextReplacement("70000")
        button(R.string.node_save).performScrollTo().performClick()
        compose.onNodeWithText(s(R.string.node_address_invalid)).assertExists()
        assertEquals(emptyList<String>(), saved)

        // A refusal of the list is said at the field, and the text stays.
        refusal = R.string.net_node_duplicate
        compose.onNodeWithText("70000").performTextReplacement("443")
        button(R.string.node_save).performScrollTo().performClick()
        compose.onNodeWithText(s(R.string.net_node_duplicate)).assertExists()
        compose.onNodeWithText("443").assertExists()

        refusal = null
        button(R.string.node_save).performClick()
        val moved = "min://node?h=203.0.113.7&p=443&w=$w&n=Kolya"
        assertEquals(listOf(moved, moved), saved)
    }

    @Test
    fun leaving_with_a_typed_address_asks_first() {
        show()
        compose.onNodeWithText("203.0.113.7").performScrollTo().performTextReplacement("node.example.org")
        compose.onNodeWithContentDescription(s(R.string.nav_back)).performClick()
        assertEquals(0, left)
        button(R.string.form_discard).performClick()
        assertEquals(1, left)
    }

    @Test
    fun leaving_an_untouched_page_does_not_ask() {
        show()
        compose.onNodeWithContentDescription(s(R.string.nav_back)).performClick()
        assertEquals(1, left)
    }

    @Test
    fun sharing_offers_the_code_and_the_link() {
        show()
        button(R.string.node_share).performScrollTo().performClick()
        compose.onNodeWithText(s(R.string.node_share_body)).assertExists()
        button(R.string.node_share_send).assertExists()
        button(R.string.node_share_copy).assertExists()
    }
}
