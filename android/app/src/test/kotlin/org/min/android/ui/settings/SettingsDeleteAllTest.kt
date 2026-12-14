// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.identity.DeleteAllDataRow
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-563: "Delete all data" erases only after the confirmation;
 * cancelling erases nothing. TASK-720: the row stands in Account by "Log
 * out" (its place is checked by `every_setting_has_a_place`).
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(qualifiers = "w360dp-h740dp")
class SettingsDeleteAllTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()

    private fun s(id: Int) = app.getString(id)

    private fun shown(text: String) = compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    @Test
    fun settingsDeleteAllDataErasesAfterConfirm() {
        var wipes = 0
        compose.setContent {
            MinTheme {
                DeleteAllDataRow(
                    wipeAll = { _, _ ->
                        wipes++
                        true
                    },
                )
            }
        }
        val row = compose.onNode(hasText(s(R.string.s_delete_all)) and hasClickAction())
        row.performClick()
        compose.waitForIdle()
        assertTrue("it asks first", shown(s(R.string.wipe_all_title)))
        assertEquals("and erases nothing yet", 0, wipes)

        // Control: cancelling erases nothing.
        compose.onNode(hasText(app.getString(R.string.cancel)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals(0, wipes)

        row.performClick()
        compose.waitForIdle()
        compose.onNode(hasText(s(R.string.wipe_all_confirm)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals("the confirmation erases", 1, wipes)
    }

    /**
     * TASK-443 (decided 2026-11-03): the confirmation offers to erase
     * `Download/Min` too, where "Share" leaves plain copies. Ticked by
     * default (maintainer 2026-12-14, privacy first: the decision names the
     * box, not its default); the tick is what the wipe is told.
     */
    @Test
    fun wipeDialogErasesDownloadsMinOnlyWhenTicked() {
        val asked = mutableListOf<Boolean>()
        compose.setContent {
            MinTheme {
                DeleteAllDataRow(
                    wipeAll = { _, eraseDownloads ->
                        asked += eraseDownloads
                        true
                    },
                )
            }
        }
        val row = compose.onNode(hasText(s(R.string.s_delete_all)) and hasClickAction())
        val box = compose.onNode(hasText(s(R.string.wipe_all_downloads)) and hasClickAction())
        val confirm = compose.onNode(hasText(s(R.string.wipe_all_confirm)) and hasClickAction())

        row.performClick()
        compose.waitForIdle()
        box.assertIsOn()
        confirm.performClick()
        compose.waitForIdle()
        assertEquals("ticked by default: Download/Min goes too", listOf(true), asked)

        row.performClick()
        compose.waitForIdle()
        box.assertIsOn()
        box.performClick()
        compose.waitForIdle()
        box.assertIsOff()
        confirm.performClick()
        compose.waitForIdle()
        assertEquals("unticked: Download/Min stays", listOf(true, false), asked)
    }
}
