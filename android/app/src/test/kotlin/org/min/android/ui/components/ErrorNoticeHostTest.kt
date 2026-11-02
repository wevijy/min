// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.NodeUiState
import org.min.android.service.SET_TRANSPORT_ERRORS
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-516 (AC 2): the chat list draws no error of its own, so the host
 * composed over every screen in `MinNavGraph` is what shows a failure left
 * in [NodeUiState.error] there — TASK-492's "the chat is hidden, but its
 * history was not erased" above all, which no screen showed before. The
 * host here gets the slot exactly as the graph hands it over.
 */
@RunWith(RobolectricTestRunner::class)
class ErrorNoticeHostTest {

    @get:Rule
    val compose = createComposeRule()

    private val ctx = RuntimeEnvironment.getApplication()

    @Test
    fun the_chat_list_shows_a_forget_that_left_the_history() {
        var ui by mutableStateOf(NodeUiState(error = R.string.err_forget_contact))
        compose.mainClock.autoAdvance = false
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                ErrorNoticeHost(error = ui.error, onShown = { ui = ui.copy(error = null) })
            }
        }
        compose.mainClock.advanceTimeBy(1_000)

        compose.onNodeWithText(ctx.getString(R.string.err_forget_contact)).assertIsDisplayed()
        assertNull("the notice is taken once and does not come back on the next screen", ui.error)
    }

    @Test
    fun an_error_its_screen_shows_inline_is_left_to_that_screen() {
        val error = R.string.err_wifi_iface_missing
        var ui by mutableStateOf(NodeUiState(error = error))
        compose.mainClock.autoAdvance = false
        compose.setContent {
            CompositionLocalProvider(LocalInlineErrors provides InlineErrors()) {
                MinTheme(useDarkTheme = false) {
                    ShowsErrorsInline(SET_TRANSPORT_ERRORS)
                    ErrorNoticeHost(error = ui.error, onShown = { ui = ui.copy(error = null) })
                }
            }
        }
        compose.mainClock.advanceTimeBy(1_000)

        compose.onNodeWithText(ctx.getString(error)).assertDoesNotExist()
        assertEquals("the screen still has it to show", error, ui.error)
    }

    /** TASK-554 AC#3: a failure stays on screen until the user closes it. */
    @Test
    fun actionableErrorStaysUntilDismissed() {
        var ui by mutableStateOf(NodeUiState(error = R.string.err_group_action))
        compose.mainClock.autoAdvance = false
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                ErrorNoticeHost(error = ui.error, onShown = { ui = ui.copy(error = null) })
            }
        }
        // Past the ~10 s a timed snackbar lived.
        compose.mainClock.advanceTimeBy(60_000)
        val text = ctx.getString(R.string.err_group_action)
        compose.onNodeWithText(text).assertIsDisplayed()

        compose.onNodeWithContentDescription(ctx.getString(androidx.compose.material3.R.string.m3c_snackbar_dismiss)).performClick()
        compose.mainClock.advanceTimeBy(1_000)
        compose.onNodeWithText(text).assertDoesNotExist()
    }
}
