// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.contacts

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.nfc.CardSource
import org.min.android.ui.nfc.NfcNotice
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-556: a card refused after a camera scan or a pasted link said "tap
 * the phones together again" — advice for the one carrier the user did not
 * use. The refusal speaks of the carrier that brought the card.
 */
@RunWith(RobolectricTestRunner::class)
class ScanFailureCopyTest {

    @get:Rule
    val compose = createComposeRule()

    private fun s(id: Int) = RuntimeEnvironment.getApplication().getString(id)

    private fun shown(id: Int) = compose.onAllNodesWithText(s(id)).fetchSemanticsNodes().isNotEmpty()

    @Test
    fun scanFailureCopyMatchesCarrier() {
        val source = mutableStateOf(CardSource.CAMERA)
        compose.setContent {
            MinTheme { ScanFailure(NfcNotice.Rejected("bad signature"), source.value) }
        }
        compose.waitForIdle()
        assertTrue("camera: says to scan again", shown(R.string.card_scan_rejected))
        assertTrue("camera: no tap advice", !shown(R.string.nfc_err_rejected))

        source.value = CardSource.LINK
        compose.waitForIdle()
        assertTrue("link: says to get the link again", shown(R.string.card_link_rejected))
        assertTrue("link: no tap advice", !shown(R.string.nfc_err_rejected))

        // Control: a tap keeps the tap advice.
        source.value = CardSource.NFC
        compose.waitForIdle()
        assertTrue("nfc: the tap advice stays", shown(R.string.nfc_err_rejected))
    }
}
