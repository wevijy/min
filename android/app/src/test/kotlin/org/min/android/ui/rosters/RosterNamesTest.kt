// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.rosters

import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.assertCountEquals
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import uniffi.min_ffi.FfiRosterRole
import uniffi.min_ffi.RosterMemberInfo

/**
 * TASK-190: the roster screen named members and relayed authors by a hex
 * prefix of their key. It now uses the contact name of the member's address,
 * and an author it cannot place keeps the prefix.
 */
@RunWith(RobolectricTestRunner::class)
class RosterNamesTest {

    @get:Rule
    val compose = createComposeRule()

    private val ed = "ab".repeat(32)
    private val dest = "34".repeat(24)
    private val member = RosterMemberInfo(
        // x25519 (64 hex) || ed25519 (64 hex) || rest of the hybrid identity.
        memberIdentityHex = "12".repeat(32) + ed.uppercase() + "56".repeat(32),
        memberDestHashHex = dest,
        role = FfiRosterRole.MEMBER,
        addedAtMs = 0L,
    )
    private val names = mapOf(dest to "Alice")

    @Test
    fun relayed_author_is_named_through_the_member_list() {
        val label = relayAuthorLabel(ed, edToDestMap(listOf(member)), names::get)
        assertEquals("Alice", label)
    }

    @Test
    fun relayed_author_without_a_contact_name_shows_the_address_prefix() {
        val label = relayAuthorLabel(ed, edToDestMap(listOf(member)), { null })
        assertEquals(dest.take(8), label)
    }

    @Test
    fun unknown_relayed_author_keeps_the_key_prefix() {
        val label = relayAuthorLabel(ed, emptyMap(), names::get)
        assertEquals("${ed.take(8)}…", label)
    }

    @Test
    fun members_dialog_shows_the_contact_name_not_the_identity_hex() {
        compose.setContent {
            MinTheme {
                MembersDialog(
                    rosterIdHex = "56".repeat(16),
                    membersProvider = { listOf(member) },
                    nameFor = names::get,
                    canRemove = false,
                    onRemove = {},
                    blockedProvider = { emptyList() },
                    onBlock = {},
                    onUnblock = {},
                    onDismiss = {},
                )
            }
        }
        compose.waitForIdle()
        compose.onNodeWithText("Alice", substring = true).assertExists()
        compose.onAllNodesWithText(member.memberIdentityHex.take(16), substring = true)
            .assertCountEquals(0)
    }
}
