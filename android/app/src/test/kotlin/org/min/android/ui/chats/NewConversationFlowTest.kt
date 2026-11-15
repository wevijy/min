// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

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
import org.min.android.ui.nearby.ContactRow
import org.min.android.ui.nearby.Presence
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-455: the "+" of the chat list works as in Telegram — the contacts,
 * a tap opens the chat, and the first row adds a contact through the same
 * card sheet as Nearby. Groups and channels stay hidden while
 * [GROUPS_AND_CHANNELS_SHOWN] is off.
 */
@RunWith(RobolectricTestRunner::class)
class NewConversationFlowTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()
    private val anya = ContactRow("a3f91c278e40aa01a3f91c278e40aa01", "Аня", Presence.Away(0L))
    private val opened = mutableListOf<Pair<String, String>>()
    private var closed = 0

    private fun open(contacts: List<ContactRow>) {
        compose.setContent {
            MinTheme {
                NewConversationFlow(
                    contacts = contacts,
                    onClose = { closed++ },
                    onOpenChat = { hash, name -> opened += hash to name },
                    onNewGroup = {},
                    onNewChannel = {},
                    onCardImported = { _, _ -> },
                    onAddContact = {},
                    isContact = { false },
                )
            }
        }
        compose.waitForIdle()
    }

    @Test
    fun a_contact_tap_opens_the_chat() {
        open(listOf(anya))
        compose.onNodeWithText("Аня").performClick()
        compose.waitForIdle()
        assertEquals(listOf(anya.hash to "Аня"), opened)
    }

    @Test
    fun add_contact_opens_the_nearby_card_sheet() {
        open(listOf(anya))
        compose.onNodeWithText(app.getString(R.string.nearby_add_contact)).performClick()
        compose.waitForIdle()
        // CardSheetState.ADD_CONTACT opens on "Show", as the Nearby FAB does.
        compose.onNodeWithText(app.getString(R.string.card_show_hint)).assertExists()
        assertEquals(0, closed)
    }

    @Test
    fun the_empty_state_leads_to_add_contact() {
        open(emptyList())
        compose.onNodeWithText(app.getString(R.string.new_conv_no_contacts)).performClick()
        compose.waitForIdle()
        compose.onNodeWithText(app.getString(R.string.card_show_hint)).assertExists()
    }

    @Test
    fun groups_and_channels_are_hidden_while_the_flag_is_off() {
        open(listOf(anya))
        compose.onAllNodesWithText(app.getString(R.string.new_conv_group_title)).assertCountEquals(0)
        compose.onAllNodesWithText(app.getString(R.string.new_conv_channel_title)).assertCountEquals(0)
    }
}
