// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nfc

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.addrHex
import org.min.android.ui.contacts.CardScanPane
import org.min.android.ui.contacts.CardSheetEffect
import org.min.android.ui.contacts.CardSheetEvent
import org.min.android.ui.contacts.CardSheetMode
import org.min.android.ui.contacts.CardSheetState
import org.min.android.ui.contacts.reduce
import org.min.android.ui.nearby.shortId
import org.min.android.ui.theme.MinTheme
import org.min.android.uri.IntroUri
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-396 follow-up (security review of `4168b265`), TASK-414 (artboards
 * `Scan2Link`, `Scan2Error`): a card from a link pasted on "Scan" shows
 * "Add <name> to contacts?" with the ID, and reaches the contact list only on
 * that button; a link that is not a card is an error and imports nothing. A
 * camera scan is added at once and asks nothing.
 *
 * The pane runs on the real [reduce]; the import's answer is handed in by
 * hand, as the sheet does with the VM's notice.
 */
@RunWith(RobolectricTestRunner::class)
class LinkContactConfirmTest {

    @get:Rule
    val compose = createComposeRule()

    private val app = RuntimeEnvironment.getApplication()
    private val bob = addrHex("b0")
    private val link = IntroUri.build(ByteArray(64) { it.toByte() })

    private class Host {
        val effects = mutableListOf<CardSheetEffect>()
        var dispatch: (CardSheetEvent) -> Unit = {}
    }

    private fun show(notice: NfcNotice? = null): Host {
        val host = Host()
        compose.setContent {
            var nav by remember { mutableStateOf(CardSheetState(CardSheetMode.SCAN)) }
            host.dispatch = { event ->
                val step = reduce(nav, event)
                nav = step.state
                step.effect?.let { host.effects += it }
            }
            MinTheme {
                // The sheet stacks the pane in a scrolling column.
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    CardScanPane(
                        scan = null,
                        notice = notice,
                        link = nav.link,
                        onFrame = {},
                        onWrite = { _, _ -> },
                        onAnother = {},
                        onPaste = { host.dispatch(CardSheetEvent.Paste(it)) },
                        onClearLink = { host.dispatch(CardSheetEvent.ClearLink) },
                        onConfirmLink = { host.dispatch(CardSheetEvent.ConfirmLink) },
                        onWriteLink = { host.dispatch(CardSheetEvent.WriteLink) },
                        onPickFile = {},
                        onTap = {},
                    )
                }
            }
        }
        return host
    }

    private fun clip(text: String) {
        val cm = app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("link", text))
    }

    private fun paste() {
        compose.onNodeWithText(app.getString(R.string.card_link_paste)).performScrollTo().performClick()
        compose.waitForIdle()
    }

    @Test
    fun a_link_card_is_added_only_on_the_confirm() {
        val host = show()
        clip(link)
        paste()
        assertEquals(listOf(CardSheetEffect.PeekLink(link)), host.effects)

        compose.runOnIdle { host.dispatch(CardSheetEvent.LinkRead(link, "Bob", bob)) }
        compose.onNodeWithText(app.getString(R.string.intro_link_confirm, "Bob")).assertExists()
        compose.onNodeWithText(app.getString(R.string.intro_link_confirm_id, shortId(bob))).assertExists()
        compose.onNodeWithText(app.getString(R.string.card_link_paused)).assertExists()
        assertEquals("nothing added before the confirm", 0, host.effects.count { it is CardSheetEffect.AddContact })

        compose.onNodeWithText(app.getString(R.string.intro_link_confirm_add)).performScrollTo().performClick()
        compose.waitForIdle()

        assertEquals(listOf(CardSheetEffect.PeekLink(link), CardSheetEffect.ImportLink(link)), host.effects)
        // TASK-584: the contact follows the import the confirm started.
        compose.runOnIdle { host.dispatch(CardSheetEvent.CardImported(bob, CardSource.LINK)) }
        assertEquals(CardSheetEffect.AddContact(bob), host.effects.last())
        compose.onNodeWithText(app.getString(R.string.intro_link_confirmed, "Bob")).assertExists()
        compose.onAllNodesWithText(app.getString(R.string.intro_link_confirm_add)).assertCountEquals(0)
    }

    /** TASK-927: the button takes the card in; it does not open a chat over nothing. */
    @Test
    fun write_on_an_unanswered_link_starts_the_import() {
        val host = show()
        clip(link)
        paste()
        compose.runOnIdle { host.dispatch(CardSheetEvent.LinkRead(link, "Bob", bob)) }

        compose.onNodeWithText(app.getString(R.string.btn_write)).performScrollTo().performClick()
        compose.waitForIdle()

        assertEquals(listOf(CardSheetEffect.PeekLink(link), CardSheetEffect.ImportLink(link)), host.effects)
    }

    @Test
    fun a_link_that_is_not_a_card_is_told_and_imports_nothing() {
        val host = show()
        clip("https://example.org/hello")
        paste()

        compose.onNodeWithText(app.getString(R.string.card_link_bad)).assertExists()
        compose.onNodeWithText("https://example.org/hello").assertExists()
        assertEquals(emptyList<CardSheetEffect>(), host.effects)

        compose.onNodeWithContentDescription(app.getString(R.string.card_link_clear_cd)).performClick()
        compose.waitForIdle()
        compose.onAllNodesWithText(app.getString(R.string.card_link_bad)).assertCountEquals(0)
        compose.onNodeWithText(app.getString(R.string.card_link_paste)).assertExists()
    }

    @Test
    fun a_filmed_card_asks_nothing() {
        show(NfcNotice.Added("Bob", bob, CardSource.CAMERA))

        compose.onAllNodesWithText(app.getString(R.string.intro_link_confirm_add)).assertCountEquals(0)
        compose.onNodeWithText(app.getString(R.string.card_scan_in_contacts, shortId(bob))).assertExists()
    }

    @Test
    fun a_link_card_notice_is_not_taken_for_a_filmed_one() {
        // The VM's notice of a link import must not show the camera's "in contacts".
        show(NfcNotice.Added("Bob", bob, CardSource.LINK))

        compose.onAllNodesWithText(app.getString(R.string.card_scan_in_contacts, shortId(bob))).assertCountEquals(0)
    }
}
