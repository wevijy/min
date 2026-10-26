// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.verify

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-470: «Проверить контакт» shows the contact's and our own address —
 * the value the CLI prints as `lxmf_destination=` and takes in `/to` — so
 * a phone contact can be told apart from a PC node.
 */
@RunWith(RobolectricTestRunner::class)
class VerifyAddressesTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication()

    /** `min run --identity bob`, field round 2026-10-26 (`target/gate-logs/field-wifi-1.log`). */
    private val bobLxmf = "c99781df2ad95eedab7f60a32fabce57e29f8d41707a895d"
    private val bobShown = "c997 81df 2ad9 5eed\nab7f 60a3 2fab ce57\ne29f 8d41 707a 895d"
    private val ownLxmf = "0123456789abcdef0123456789abcdef0123456789abcdef"

    private fun show() = compose.setContent {
        MinTheme { VerifyAddresses(peerHashHex = bobLxmf, ownHashHex = ownLxmf) }
    }

    private fun clip(): String? =
        (app.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
            .primaryClip?.getItemAt(0)?.text?.toString()

    @Test
    fun the_shown_address_reads_as_the_cli_value() {
        assertEquals(bobShown, addressLines(bobLxmf))
        assertEquals(bobLxmf, addressLines(bobLxmf).filterNot(Char::isWhitespace))
    }

    @Test
    fun both_addresses_are_shown_grouped() {
        show()
        compose.onNodeWithText(bobShown, useUnmergedTree = true).assertExists()
        compose.onNodeWithText(addressLines(ownLxmf), useUnmergedTree = true).assertExists()
        compose.onNodeWithText(app.getString(R.string.verify_peer_address), useUnmergedTree = true).assertExists()
        compose.onNodeWithText(app.getString(R.string.verify_own_address), useUnmergedTree = true).assertExists()
    }

    /** The copy is the bare CLI value, ready for `/to`, without the reading spaces. */
    @Test
    fun a_tap_copies_the_bare_address() {
        show()
        compose.onNodeWithText(app.getString(R.string.verify_peer_address), substring = true).performClick()
        compose.waitForIdle()
        assertEquals(bobLxmf, clip())
        compose.onNodeWithText(app.getString(R.string.verify_own_address), substring = true).performClick()
        compose.waitForIdle()
        assertEquals(ownLxmf, clip())
    }
}
