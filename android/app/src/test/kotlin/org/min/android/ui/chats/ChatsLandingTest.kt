// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chats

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
import org.min.android.MinApp
import org.min.android.R
import org.min.android.service.NodeUiState
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.GraphicsMode

/**
 * TASK-570 AC#2: a new account finds a Wi-Fi neighbour in one tap from the
 * first screen. The first screen after onboarding is the empty Chats; Wi-Fi
 * is on from the first start (TASK-579), so a neighbour on the same Wi-Fi
 * is a link with no tap at all; the empty Chats say "a Min device nearby"
 * and point at "Add contact", whose one tap opens the card sheet on "Show"
 * (`ChatListScreen`, `CardSheetState.ADD_CONTACT`).
 *
 * Not covered here: the AutoInterface itself finding the neighbour (no
 * native library on the JVM) — the e2e scripts and the emulator do.
 */
@RunWith(RobolectricTestRunner::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ChatsLandingTest {

    @get:Rule
    val compose = createComposeRule()

    private val app get() = RuntimeEnvironment.getApplication() as MinApp

    private fun shown(text: String) = compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()

    @Test
    fun new_account_finds_wifi_neighbour_in_one_tap() {
        // A fresh install: nothing in the prefs, and Wi-Fi is on by default.
        assertTrue("Wi-Fi on from the first start", app.wifiOn)
        assertTrue("Bluetooth always on", app.bleOn)

        // A Wi-Fi neighbour as the node reports it: an AutoInterface link, no contacts yet.
        val ui = NodeUiState(peers = setOf(WIFI_LINK))
        val line = landingLine(nearbyDevices(ui))
        assertEquals(LandingLine.Near(1), line)

        var adds = 0
        compose.setContent { MinTheme { ChatsEmptyLanding(line = line, onAddContact = { adds++ }) } }
        val near = app.resources.getQuantityString(R.plurals.chats_empty_near, 1, 1)
        assertTrue("the empty Chats say a Min device is nearby", shown(near))
        compose.onNode(hasText(app.getString(R.string.nearby_add_contact)) and hasClickAction()).performClick()
        compose.waitForIdle()
        assertEquals("one tap opens the card exchange", 1, adds)
    }

    @Test
    fun a_server_link_is_not_a_neighbour() {
        // Control for the count above: a TCP link is a node somewhere, not a device in the room.
        assertEquals(LandingLine.Nobody, landingLine(nearbyDevices(NodeUiState(peers = setOf(TCP_LINK)))))
        assertEquals(LandingLine.Nobody, landingLine(nearbyDevices(NodeUiState())))
        compose.setContent { MinTheme { ChatsEmptyLanding(line = LandingLine.Nobody, onAddContact = {}) } }
        assertTrue(shown(app.getString(R.string.chats_empty_nobody)))
    }

    private companion object {
        const val WIFI_LINK = "udp://[fe80::1%3]"
        const val TCP_LINK = "tcp://203.0.113.5:4242"
    }
}
