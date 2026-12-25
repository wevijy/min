// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.view.View
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.unit.dp
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.MainSourceTree
import org.min.android.R
import org.robolectric.RobolectricTestRunner

/** TASK-884: the screen does not go out while a QR code is on it or is being read. */
@RunWith(RobolectricTestRunner::class)
class QrKeepsScreenOnTest {

    @get:Rule
    val rule = createComposeRule()

    private val image = ApplicationProvider.getApplicationContext<android.content.Context>().getString(R.string.qr_image_cd)

    private fun heldWhileShown(code: @Composable () -> Unit) {
        lateinit var view: View
        var open by mutableStateOf(true)
        rule.setContent {
            view = LocalView.current
            if (open) code() else Text("closed")
        }
        rule.waitUntil(10_000) { rule.onAllNodesWithContentDescription(image).fetchSemanticsNodes().isNotEmpty() }
        rule.onNodeWithContentDescription(image).assertExists()
        rule.runOnIdle { assertEquals("a code is on the screen", true, view.keepScreenOn) }
        open = false
        rule.runOnIdle { assertEquals("the code is closed", false, view.keepScreenOn) }
    }

    @Test
    fun a_card_loop_holds_the_screen_and_lets_it_go() =
        heldWhileShown { AnimatedQr(listOf("min:one"), Modifier.size(200.dp)) }

    @Test
    fun a_still_code_holds_the_screen_and_lets_it_go() =
        heldWhileShown { QrImage("min://node", Modifier.size(200.dp)) }

    /** The camera does not open on the JVM, so the scanner is read as source. */
    @Test
    fun the_scanner_holds_the_screen() {
        val text = MainSourceTree.masked(MainSourceTree.file("ui/contacts/CardScanner.kt").readText())
        assertEquals(1, MainSourceTree.countOf(text, "modifier = modifier.keepScreenOn()"))
    }
}
