// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import android.view.WindowManager
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MinApp
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.shadows.ShadowDialog

/**
 * TASK-401: the card scanner moved from its own Activity into the card sheet
 * (TASK-396), and the sheet sets FLAG_SECURE itself through
 * `MinSheet(secure = nav.tab == CardSheetMode.SCAN && !nav.tap)`. The reason is the one of
 * TASK-213: the scanner films what grants access, so the filming side is
 * secure whatever the user's toggles say (`ScannerWindowSecurityTest`).
 *
 * The sheet is a window of its own, so the instrument is the flags of the
 * dialog window the sheet opens, not the activity's. The show half is a
 * separate arm: its flag is measured and pinned as it is today — whether it
 * must be secure is an open decision (TASK-401 AC#2), not a consequence of
 * this test.
 */
@RunWith(RobolectricTestRunner::class)
class CardSheetWindowSecurityTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication() as MinApp

    private fun open(mode: CardSheetMode) {
        // Control of the scene: the user's own toggle is off (the default).
        assertFalse("scene: selfScreenSecurity must be off", app.selfScreenSecurity)
        compose.setContent {
            MinTheme {
                ContactCardSheet(
                    initial = CardSheetState(mode),
                    onDismiss = {},
                    onOpenChat = { _, _ -> },
                    onCardImported = { _, _ -> },
                    onAddContact = {},
                    isContact = { false },
                )
            }
        }
        compose.waitForIdle()
    }

    /** Flags of the one sheet window on screen; the count is the reading's counter. */
    private fun sheetFlags(): Int {
        val shown = ShadowDialog.getShownDialogs().filter { it.isShowing }
        assertEquals("sheet windows on screen", 1, shown.size)
        return shown.single().window!!.attributes.flags
    }

    private fun secure(flags: Int) = flags and WindowManager.LayoutParams.FLAG_SECURE != 0

    @Test
    fun the_scan_sheet_window_is_secure_with_every_toggle_off() {
        open(CardSheetMode.SCAN)
        assertTrue(
            "the card scanner can be captured while it films a card",
            secure(sheetFlags()),
        )
    }

    @Test
    fun switching_to_scan_inside_an_open_sheet_makes_its_window_secure() {
        open(CardSheetMode.SHOW)
        compose.onNodeWithText(app.getString(R.string.card_tab_scan)).performClick()
        compose.waitForIdle()
        assertTrue(
            "the sheet opened on its show half stays capturable after the switch to scan",
            secure(sheetFlags()),
        )
    }

    @Test
    fun the_show_sheet_window_is_not_secure_today() {
        open(CardSheetMode.SHOW)
        // Observation, not a requirement: see TASK-401 AC#2.
        assertFalse("the show half of the card sheet carries FLAG_SECURE", secure(sheetFlags()))
    }
}
