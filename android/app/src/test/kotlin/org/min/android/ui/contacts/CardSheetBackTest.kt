// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import androidx.activity.ComponentDialog
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowDialog

/**
 * TASK-414 AC#2, the half the pure model cannot see: the system Back inside
 * the sheet's own window. The sheet is a dialog with its own back
 * dispatcher, so the instrument is that dispatcher, not the activity's — a
 * handler registered on the wrong one would leave Back closing the whole
 * sheet from the "Tap" page.
 */
@RunWith(RobolectricTestRunner::class)
class CardSheetBackTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()
    private var dismissed = 0

    private fun open(initial: CardSheetState) {
        compose.setContent {
            MinTheme {
                ContactCardSheet(
                    initial = initial,
                    onDismiss = { dismissed++ },
                    onOpenChat = { _, _ -> },
                    onCardImported = { _, _ -> },
                    onAddContact = {},
                    isContact = { false },
                )
            }
        }
        compose.waitForIdle()
    }

    private fun systemBack() {
        val sheet = ShadowDialog.getShownDialogs().filter { it.isShowing }
        assertEquals("sheet windows on screen", 1, sheet.size)
        compose.runOnUiThread { (sheet.single() as ComponentDialog).onBackPressedDispatcher.onBackPressed() }
        compose.waitForIdle()
    }

    private fun openTap() {
        compose.onNodeWithText(app.getString(R.string.card_tap)).performScrollTo().performClick()
        compose.waitForIdle()
        compose.onNodeWithText(app.getString(R.string.nfc_title)).assertExists()
        compose.onAllNodesWithText(app.getString(R.string.card_tab_show)).assertCountEquals(0)
    }

    @Test
    fun back_from_tap_opened_on_show_returns_to_show() {
        open(CardSheetState.ADD_CONTACT)
        compose.onNodeWithText(app.getString(R.string.card_show_hint)).assertExists()
        openTap()

        systemBack()

        assertEquals("Back on the page must not close the sheet", 0, dismissed)
        compose.onAllNodesWithText(app.getString(R.string.nfc_title)).assertCountEquals(0)
        compose.onNodeWithText(app.getString(R.string.card_show_hint)).assertExists()
    }

    @Test
    fun back_from_tap_opened_on_scan_returns_to_scan() {
        open(CardSheetState(CardSheetMode.SCAN))
        openTap()

        systemBack()

        assertEquals(0, dismissed)
        compose.onNodeWithText(app.getString(R.string.card_link_label)).assertExists()
    }

    @Test
    fun back_on_a_tab_closes_the_sheet() {
        // Control arm: the same instrument does close the sheet from a tab.
        open(CardSheetState.ADD_CONTACT)

        systemBack()

        assertEquals(1, dismissed)
    }
}
