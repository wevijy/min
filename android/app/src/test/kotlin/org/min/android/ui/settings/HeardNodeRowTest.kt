// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.identity.AddressWidth
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/** TASK-930: a tap on a heard node did nothing; it takes the node off the list. */
@RunWith(RobolectricTestRunner::class)
class HeardNodeRowTest {

    @get:Rule
    val compose = createComposeRule()

    private fun s(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    @Test
    fun a_heard_node_can_be_taken_off_the_list() {
        var removed = 0
        val node = MailOnlyNode("ab".repeat(AddressWidth.BYTES), "Library node", takesMail = true, lastSeenMs = 1_000L)
        compose.setContent {
            MinTheme { MailNodeRow(node, mailHere = true, seen = null, onMailHere = {}, onRemove = { removed++ }) }
        }
        compose.onNodeWithText("Library node").performClick()
        compose.onNodeWithText(s(R.string.nodes_heard_remove_body_mail)).assertIsDisplayed()
        assertEquals("only after the confirmation", 0, removed)
        compose.onNodeWithText(s(R.string.nodes_heard_remove_confirm)).performClick()
        assertEquals(1, removed)
        compose.onNodeWithText(s(R.string.nodes_heard_remove_title)).assertDoesNotExist()
    }
}
