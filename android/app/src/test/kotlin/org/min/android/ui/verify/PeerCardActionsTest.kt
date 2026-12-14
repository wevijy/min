// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.verify

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isPopup
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.chat.ChatElement
import org.min.android.ui.chat.ChatHeader
import org.min.android.ui.chats.ChatsPlace
import org.min.android.ui.nearby.Presence
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-678 (question 6 of the design page `chats-v1`, decisions
 * 2026-12-09 and 2026-12-12): what is done about a person sits on their
 * card — rename, mute, disappearing messages, the check, then Block and
 * Delete contact in red at the bottom, each behind the confirmation the
 * chat row asks. The chat's «⋮» loses «Verify contact»: the name opens the
 * card, and the card holds the check.
 */
@RunWith(RobolectricTestRunner::class)
@Config(qualifiers = "w360dp-h740dp")
class PeerCardActionsTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private fun s(id: Int) = app.getString(id)

    private fun shown(text: String) = compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    @Test
    fun peer_card_lists_actions_in_agreed_order() {
        var blocked = 0
        var deleted = 0
        compose.setContent {
            MinTheme {
                PeerCard(
                    peerHashHex = "a3f91c278e40aa01a3f91c278e40aa01",
                    peerName = "Аня",
                    photo = null,
                    where = "рядом · Bluetooth",
                    verified = false,
                    muted = true,
                    onMuted = {},
                    ttlSeconds = null,
                    onTtl = {},
                    onRename = {},
                    onBlock = { blocked++ },
                    onDelete = { deleted++ },
                    checks = {
                        PeerChecks(
                            peerName = "Аня",
                            number = "12043 88715 30962 47118 59230 06481 73359 21907",
                            verified = false,
                            onVerified = {},
                            onScan = {},
                            addresses = {},
                            qr = { Box(Modifier.size(200.dp)) },
                        )
                    },
                    link = {},
                )
            }
        }
        compose.waitForIdle()

        val agreed = listOf(
            ChatsPlace.PEER_NAME, // 1. name, where, whether verified
            ChatsPlace.PEER_STATUS,
            ChatsPlace.PEER_RENAME, // 2.
            ChatsPlace.PEER_MUTE, // 3.
            ChatsPlace.PEER_EPHEMERAL, // 4.
            ChatsPlace.PEER_MEET, // 5. the check: QR in person, the number
            ChatsPlace.PEER_REMOTE,
            ChatsPlace.PEER_BLOCK, // 6. in red at the bottom
            ChatsPlace.PEER_DELETE,
        )
        val tops = agreed.map { top(it) }
        assertEquals("the card's parts top to bottom, as agreed", agreed, agreed.sortedBy { tops[agreed.indexOf(it)] })
        assertEquals("each part is placed once", agreed.size, tops.toSet().size)

        val all = compose.onAllNodes(tagFrom("place:"), useUnmergedTree = true)
        val placed = all.fetchSemanticsNodes()
        assertTrue("control: the probe sees the card's places", placed.size >= agreed.size)
        val lastTwo = placed.sortedBy { it.positionInRoot.y }.takeLast(2).map { it.config[SemanticsProperties.TestTag] }
        assertEquals("Block and Delete close the card", listOf("place:PEER_BLOCK", "place:PEER_DELETE"), lastTwo)

        assertEquals(
            "mute is a switch, and it shows the state",
            ToggleableState.On,
            compose.onNodeWithTag("place:${ChatsPlace.PEER_MUTE.name}").fetchSemanticsNode().config.getOrNull(SemanticsProperties.ToggleableState),
        )
        assertTrue("rename", shown(s(R.string.chat_rename_contact)))
        assertTrue("disappearing messages with the chat's value", shown(s(R.string.chat_ephemeral)) && shown(s(R.string.chat_ephemeral_off)))

        // The confirmations the chat row asks, before anything happens.
        compose.onNodeWithTag("place:${ChatsPlace.PEER_BLOCK.name}").performScrollTo().performClick()
        compose.waitForIdle()
        assertTrue("Block asks first", shown(app.getString(R.string.chat_block_dialog_title, "Аня")))
        assertEquals("nothing blocked before the answer", 0, blocked)
        inDialog(s(R.string.chat_block_contact)).performClick()
        compose.waitForIdle()
        assertEquals("blocked after «Block»", 1, blocked)

        compose.onNodeWithTag("place:${ChatsPlace.PEER_DELETE.name}").performScrollTo().performClick()
        compose.waitForIdle()
        assertTrue("Delete asks first", shown(app.getString(R.string.chat_delete_dialog_body, "Аня")))
        assertEquals("nothing deleted before the answer", 0, deleted)
        inDialog(s(R.string.chat_delete_confirm)).performClick()
        compose.waitForIdle()
        assertEquals("deleted after «Delete»", 1, deleted)
    }

    @Test
    fun chat_menu_has_no_verify_item() {
        compose.setContent {
            MinTheme {
                ChatHeader(
                    peerName = "Boris", peerPhoto = null, isSaved = false, peerStatus = null, verified = false,
                    presence = Presence.Away(0L), isPeerTyping = false,
                    pqBinding = null, ttlSel = 3600, ttlMenuOpen = false, onTtlMenuOpen = {}, onTtlSelect = {},
                    muted = true, onMutedToggle = {},
                    searchOpen = false, onSearchToggle = {}, onBack = {},
                    onOpenProfile = {},
                )
            }
        }
        compose.onNodeWithTag("chat:${ChatElement.MENU.name}").performClick()
        compose.waitForIdle()
        assertTrue("control: the menu is open", shown(s(R.string.chat_mute_notifs)))
        val menuItems = compose.onAllNodes(hasClickAction() and hasAnyAncestor(isPopup())).fetchSemanticsNodes()
        assertEquals("two items, no «Verify contact»: the name opens the card that holds it", 2, menuItems.size)
        val items = compose.onAllNodes(tagFrom("chat:MENU_"), useUnmergedTree = true)
            .fetchSemanticsNodes().map { it.config[SemanticsProperties.TestTag] }.toSet()
        assertEquals(
            "the menu keeps the two quick toggles",
            setOf("chat:${ChatElement.MENU_EPHEMERAL.name}", "chat:${ChatElement.MENU_MUTE.name}"),
            items,
        )
        // The same state the card shows: muted, and the timer of one hour.
        assertTrue("mute is checked", shown(s(R.string.chat_ephemeral_1h)))
        val checked = compose.onAllNodesWithText(s(R.string.chat_mute_notifs), useUnmergedTree = false)
            .fetchSemanticsNodes().single().config.getOrNull(SemanticsProperties.ContentDescription).orEmpty()
        assertTrue("the mute item says it is on: $checked", s(R.string.menu_item_checked) in checked)
    }

    /** Nodes whose test tag starts with [prefix]. */
    private fun tagFrom(prefix: String) = SemanticsMatcher("tag starts with $prefix") {
        it.config.getOrNull(SemanticsProperties.TestTag)?.startsWith(prefix) == true
    }

    /** The button [label] of the open dialog — the card's own row may say the same word. */
    private fun inDialog(label: String) = compose.onNode(hasText(label) and hasClickAction() and hasAnyAncestor(isDialog()))

    private fun top(place: ChatsPlace): Float =
        compose.onNodeWithTag("place:${place.name}", useUnmergedTree = true).fetchSemanticsNode().positionInRoot.y
}
