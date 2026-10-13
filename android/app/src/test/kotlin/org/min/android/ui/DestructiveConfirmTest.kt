// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui

import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.longClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.store.GroupRole
import org.min.android.R
import org.min.android.ui.chats.DirectRow
import org.min.android.ui.chats.FeedItem
import org.min.android.ui.groups.MembersRolesDialog
import org.min.android.ui.rosters.MembersDialog
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import uniffi.min_ffi.FfiRosterRole
import uniffi.min_ffi.RosterMemberInfo

/**
 * TASK-190: blocking a contact, removing a group member and removing a
 * roster member each take one tap in a menu and cannot be undone from the
 * same place, so each asks first. The action runs only on the confirmation.
 */
@RunWith(RobolectricTestRunner::class)
class DestructiveConfirmTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    @Test
    fun block_asks_before_blocking() {
        var blocked = 0
        val item = FeedItem.Direct(
            peerHashHex = "ab".repeat(16),
            title = "Alice",
            subtitle = "",
            lastActivityMs = 0L,
            unread = 0,
        )
        compose.setContent {
            MinTheme {
                DirectRow(
                    item = item,
                    photo = null,
                    onOpen = {},
                    onTogglePin = {},
                    onRename = {},
                    onBlock = { blocked++ },
                    onDelete = {},
                )
            }
        }
        compose.onNodeWithText("Alice").performTouchInput { longClick() }
        compose.onNodeWithText(app.getString(R.string.chat_block_contact)).performClick()
        compose.waitForIdle()
        assertEquals("blocked on the menu tap", 0, blocked)
        compose.onNodeWithText(app.getString(R.string.chat_block_dialog_title, "Alice"))
            .assertExists()
        compose.onNodeWithText(app.getString(R.string.chat_block_contact)).performClick()
        compose.waitForIdle()
        assertEquals(1, blocked)
    }

    @Test
    fun group_kick_asks_before_removing() {
        val kicked = mutableListOf<String>()
        val bob = "cd".repeat(16)
        compose.setContent {
            MinTheme {
                MembersRolesDialog(
                    members = listOf(
                        Triple("ef".repeat(16), "Me", GroupRole.Owner),
                        Triple(bob, "Bob", GroupRole.Member),
                    ),
                    selfDestHex = "ef".repeat(16),
                    selfRole = GroupRole.Owner,
                    onChangeRole = { _, _ -> },
                    onKick = { kicked += it },
                    onDismiss = {},
                )
            }
        }
        compose.onNodeWithContentDescription(app.getString(R.string.group_members_actions))
            .performClick()
        compose.onNodeWithText(app.getString(R.string.group_members_kick)).performClick()
        compose.waitForIdle()
        assertEquals("kicked on the menu tap", emptyList<String>(), kicked)
        compose.onNodeWithText(app.getString(R.string.group_kick_dialog_title, "Bob"))
            .assertExists()
        compose.onNodeWithText(app.getString(R.string.group_members_kick)).performClick()
        compose.waitForIdle()
        assertEquals(listOf(bob), kicked)
    }

    @Test
    fun roster_remove_asks_and_rereads_after_the_removal() {
        val removed = mutableListOf<String>()
        var reads = 0
        val member = RosterMemberInfo(
            memberIdentityHex = "12".repeat(64),
            memberDestHashHex = "34".repeat(16),
            role = FfiRosterRole.MEMBER,
            addedAtMs = 0L,
        )
        compose.setContent {
            MinTheme {
                MembersDialog(
                    rosterIdHex = "56".repeat(16),
                    membersProvider = {
                        reads++
                        if (removed.isEmpty()) listOf(member) else emptyList()
                    },
                    nameFor = { null },
                    canRemove = true,
                    onRemove = { removed += it.memberIdentityHex },
                    blockedProvider = { emptyList() },
                    onBlock = {},
                    onUnblock = {},
                    onDismiss = {},
                )
            }
        }
        compose.waitForIdle()
        compose.onNodeWithText(app.getString(R.string.rosters_member_remove)).performClick()
        compose.waitForIdle()
        assertEquals("removed on the list tap", emptyList<String>(), removed)
        compose.onNodeWithText(app.getString(R.string.rosters_member_remove_title))
            .assertExists()
        val readsBefore = reads
        compose.onNodeWithText(app.getString(R.string.rosters_member_remove)).performClick()
        compose.waitForIdle()
        assertEquals(listOf(member.memberIdentityHex), removed)
        // The list is re-read after the removal, so the member is gone.
        assertEquals("list not re-read after removal", readsBefore + 1, reads)
        compose.onNodeWithText(app.getString(R.string.rosters_members_empty)).assertExists()
    }
}
