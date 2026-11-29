// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.verify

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
 * TASK-633 п.3: the banner "check via QR when you meet" led to a screen
 * with our QR only; the other side's QR could not be scanned from it. The
 * screen now carries "Scan their QR", which opens the card sheet on Scan.
 */
@RunWith(RobolectricTestRunner::class)
class VerifyScanTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun the_verify_screen_offers_a_scan() {
        var scans = 0
        compose.setContent { MinTheme(useDarkTheme = false) { VerifyScanButton(onScan = { scans++ }) } }
        compose.onNodeWithText(RuntimeEnvironment.getApplication().getString(R.string.verify_scan)).performClick()
        assertEquals(1, scans)
    }
}
