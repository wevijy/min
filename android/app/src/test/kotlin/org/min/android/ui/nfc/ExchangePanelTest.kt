// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nfc

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.ProgressBarRangeInfo
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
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
import org.min.android.addrHex
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-398 (artboard `Exchange`): the ring with the percent and "stage N of
 * 5", the stage list, and the end of a tap — "Message" and "Another one"
 * after a mutual exchange, a plain "touch again" line after a one-way one.
 */
@RunWith(RobolectricTestRunner::class)
class ExchangePanelTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()
    private val bob = addrHex("b0")

    private class Calls {
        var cancelled = 0
        var another = 0
        val opened = mutableListOf<Pair<String, String>>()
    }

    private fun show(
        progress: ExchangeProgress?,
        result: ExchangeResult? = null,
        peer: NfcNotice.Added? = null,
        calls: Calls = Calls(),
    ): Calls {
        compose.setContent {
            // The screen scrolls; the buttons sit below the fold of the test window.
            MinTheme {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    ExchangePanel(
                        progress = progress,
                        result = result,
                        peer = peer,
                        onCancel = { calls.cancelled++ },
                        onOpenChat = { h, n -> calls.opened += h to n },
                        onAnother = { calls.another++ },
                    )
                }
            }
        }
        return calls
    }

    @Test
    fun before_the_phones_meet_it_says_how_to_hold_them() {
        show(progress = null)
        compose.onNodeWithText(app.getString(R.string.nfc_ready_title)).assertExists()
        compose.onAllNodesWithText(app.getString(R.string.nfc_cancel)).assertCountEquals(0)
    }

    @Test
    fun a_running_tap_shows_the_percent_the_stage_and_the_parts() {
        val calls = show(ExchangeProgress(ExchangeRole.READER, ExchangeStage.RECEIVING, 6, 9))

        compose.onNodeWithText("35%").assertExists()
        compose.onNodeWithText(app.getString(R.string.nfc_ring_stage, 2, 5)).assertExists()
        compose.onNodeWithText(app.getString(R.string.nfc_running_title)).assertExists()
        compose.onNodeWithText(app.resources.getQuantityString(R.plurals.nfc_stage_parts, 9, 6, 9)).assertExists()
        compose.onNode(
            SemanticsMatcher.expectValue(SemanticsProperties.ProgressBarRangeInfo, ProgressBarRangeInfo(0.35f, 0f..1f)),
        ).assertExists()

        compose.onNodeWithText(app.getString(R.string.nfc_cancel)).performScrollTo().performClick()
        compose.waitForIdle()
        assertEquals(1, calls.cancelled)
    }

    @Test
    fun a_mutual_exchange_offers_to_write_or_take_another() {
        val calls = show(
            ExchangeProgress(ExchangeRole.CARD, ExchangeStage.DONE),
            result = ExchangeResult.MUTUAL,
            peer = NfcNotice.Added("Bob", bob, CardSource.NFC),
        )

        compose.onNodeWithText(app.getString(R.string.nfc_ring_done)).assertExists()
        compose.onNodeWithText(app.getString(R.string.nfc_done_title)).assertExists()
        compose.onNodeWithText("Bob").assertExists()
        compose.onAllNodesWithText(app.getString(R.string.nfc_cancel)).assertCountEquals(0)

        compose.onNodeWithText(app.getString(R.string.btn_write)).performScrollTo().performClick()
        compose.onNodeWithText(app.getString(R.string.nfc_another)).performScrollTo().performClick()
        compose.waitForIdle()
        assertEquals(listOf(bob to "Bob"), calls.opened)
        assertEquals(1, calls.another)
    }

    @Test
    fun a_peer_on_an_older_build_gets_a_touch_again_line() {
        show(
            ExchangeProgress(ExchangeRole.CARD, ExchangeStage.SENDING, 30, 30),
            result = ExchangeResult.OURS_ONLY_OLD_PEER,
        )
        compose.onNodeWithText(app.getString(R.string.nfc_result_ours_old)).assertExists()
        compose.onAllNodesWithText(app.getString(R.string.nfc_done_title)).assertCountEquals(0)
        compose.onAllNodesWithText(app.getString(R.string.btn_write)).assertCountEquals(0)
    }

    @Test
    fun their_card_without_ours_still_opens_their_chat() {
        val calls = show(
            ExchangeProgress(ExchangeRole.READER, ExchangeStage.DONE),
            result = ExchangeResult.THEIRS_ONLY_RETRY,
            peer = NfcNotice.Added("Bob", bob, CardSource.NFC),
        )
        compose.onNodeWithText(app.getString(R.string.nfc_result_theirs_retry)).assertExists()
        compose.onNodeWithText(app.getString(R.string.btn_write)).performScrollTo().performClick()
        compose.waitForIdle()
        assertEquals(listOf(bob to "Bob"), calls.opened)
    }
}
