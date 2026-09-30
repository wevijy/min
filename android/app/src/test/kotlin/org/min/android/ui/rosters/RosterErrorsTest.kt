// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.rosters

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import kotlinx.coroutines.CompletableDeferred
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import uniffi.min_ffi.FfiRosterPolicy
import uniffi.min_ffi.FfiRosterRole
import uniffi.min_ffi.RosterInfo

/**
 * TASK-190: a roster error replaced the whole list and stayed until the
 * next successful load; the invite prompt could accept the same invite
 * twice while the first accept was still running.
 */
@RunWith(RobolectricTestRunner::class)
class RosterErrorsTest {

    @get:Rule
    val compose = createComposeRule()

    private val ctx = RuntimeEnvironment.getApplication()
    private fun s(id: Int) = ctx.getString(id)

    private val roster = RosterInfo(
        rosterIdHex = "00112233445566778899aabbccddeeff",
        ownerIdentityHex = "",
        ownerDestHashHex = "",
        name = "Garden club",
        policy = FfiRosterPolicy.GROUP,
        myRole = FfiRosterRole.MEMBER,
        createdAtMs = 0,
        joinedAtMs = 0,
    )

    @Test
    fun error_is_shown_above_the_list_and_can_be_closed() {
        var error by mutableStateOf<Int?>(R.string.rosters_err_accept)
        compose.setContent {
            RostersList(
                rosters = listOf(roster),
                error = error,
                onDismissError = { error = null },
                onOpenRoster = { _, _ -> },
            )
        }
        compose.onNodeWithText(s(R.string.rosters_err_accept)).assertExists()
        compose.onNodeWithText("Garden club").assertExists()
        compose.onNodeWithText(s(R.string.close)).performClick()
        compose.onAllNodesWithText(s(R.string.rosters_err_accept)).assertCountEquals(0)
        compose.onNodeWithText("Garden club").assertExists()
    }

    @Test
    fun error_on_an_empty_list_does_not_also_say_empty() {
        compose.setContent {
            RostersList(
                rosters = emptyList(),
                error = R.string.rosters_err_load,
                onDismissError = {},
                onOpenRoster = { _, _ -> },
            )
        }
        compose.onNodeWithText(s(R.string.rosters_err_load)).assertExists()
        compose.onAllNodesWithText(s(R.string.rosters_empty)).assertCountEquals(0)
    }

    @Test
    fun accept_runs_once_while_the_first_accept_is_in_flight() {
        var accepts = 0
        val pending = CompletableDeferred<Int?>()
        compose.setContent {
            RosterInvitePrompt(
                inviteKey = roster.rosterIdHex,
                name = roster.name,
                onAccept = { accepts += 1; pending.await() },
                onDecline = {},
            )
        }
        val accept = compose.onNodeWithText(s(R.string.rosters_invite_accept))
        accept.performClick()
        compose.waitForIdle()
        accept.performClick()
        compose.waitForIdle()
        assertEquals("accept started twice", 1, accepts)
        pending.complete(R.string.rosters_err_accept)
        compose.waitForIdle()
        compose.onNodeWithText(s(R.string.rosters_err_accept)).assertExists()
    }
}
