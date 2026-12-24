// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinDimens
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-190: removing a node is a named action, not a "✕". TASK-878: it is a
 * row of the node's page, and it asks before it removes.
 */
@RunWith(RobolectricTestRunner::class)
class DeleteButtonLabelTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun removing_a_node_is_named_and_asks() {
        val app = RuntimeEnvironment.getApplication()
        var deleted = 0
        compose.setContent {
            MinTheme {
                NodePage(
                    node = "relay.example.org:4242", active = false, linked = false, ping = null, mailHere = null,
                    onBack = {}, onActive = {}, onMailHere = {}, onSave = { null }, onDelete = { deleted++ },
                )
            }
        }
        compose.onNodeWithText(app.getString(R.string.net_node_delete_cd))
            .performScrollTo()
            .assertHasClickAction()
            .assertHeightIsAtLeast(MinDimens.touchTarget)
            .performClick()
        assertEquals("asked first", 0, deleted)
        compose.onNodeWithText(app.getString(R.string.net_node_delete_confirm)).performClick()
        assertEquals(1, deleted)
    }
}
