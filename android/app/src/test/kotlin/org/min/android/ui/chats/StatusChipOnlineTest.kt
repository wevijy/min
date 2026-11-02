// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.NodeUiState
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-556: with contacts answering through a node over TCP, the chip under
 * "Chats" said "No network · will send later" — `online` was never passed.
 */
@RunWith(RobolectricTestRunner::class)
class StatusChipOnlineTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private fun shown(text: String) = compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    @Test
    fun statusChipOnlineWithTcpContacts() {
        val ui = mutableStateOf(NodeUiState(farContacts = setOf("ab".repeat(16))))
        compose.setContent { MinTheme { ChatsStatusChip(ui = ui.value, onClick = {}) } }
        compose.waitForIdle()
        assertTrue("online through the network", shown(app.getString(R.string.status_online, 0)))
        assertTrue(!shown(app.getString(R.string.status_offline)))

        // Control: nobody heard at all is still "No network".
        ui.value = NodeUiState()
        compose.waitForIdle()
        assertTrue(shown(app.getString(R.string.status_offline)))
    }
}
