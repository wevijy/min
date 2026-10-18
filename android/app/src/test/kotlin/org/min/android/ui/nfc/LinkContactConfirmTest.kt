// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nfc

import androidx.compose.foundation.layout.Column
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.addrHex
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-396 follow-up (security review of `4168b265`): a card from a link
 * (pasted, or opened as `min://intro`) shows "Add <name> to contacts?" with
 * the ID, and reaches the contact list only on that button. A tap or a
 * camera scan is added at once and asks nothing.
 */
@RunWith(RobolectricTestRunner::class)
class LinkContactConfirmTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()
    private val bob = addrHex("b0")

    private fun show(source: CardSource, added: MutableList<String>) {
        compose.setContent {
            // The screen stacks the notice in a column; without one the
            // siblings overlap and a click lands on the top one.
            MinTheme {
                Column {
                    NfcNoticeRow(NfcNotice.Added("Bob", bob, source), onOpenChat = { _, _ -> }, onAddContact = { added += it })
                }
            }
        }
    }

    @Test
    fun a_link_card_is_added_only_on_the_confirm() {
        val added = mutableListOf<String>()
        show(CardSource.LINK, added)

        compose.onNodeWithText(app.getString(R.string.intro_link_confirm, "Bob")).assertExists()
        assertEquals("nothing added before the confirm", emptyList<String>(), added)

        compose.onNodeWithText(app.getString(R.string.intro_link_confirm_add)).performClick()
        compose.waitForIdle()

        assertEquals(listOf(bob), added)
        compose.onNodeWithText(app.getString(R.string.intro_link_confirmed, "Bob")).assertExists()
        compose.onAllNodesWithText(app.getString(R.string.intro_link_confirm_add)).assertCountEquals(0)
    }

    @Test
    fun a_tapped_card_asks_nothing() {
        val added = mutableListOf<String>()
        show(CardSource.NFC, added)

        compose.onAllNodesWithText(app.getString(R.string.intro_link_confirm_add)).assertCountEquals(0)
        compose.onNodeWithText(app.getString(R.string.nfc_added, "Bob")).assertExists()
    }
}
