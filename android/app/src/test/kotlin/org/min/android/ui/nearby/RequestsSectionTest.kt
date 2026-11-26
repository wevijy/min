// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.nearby

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.service.RequestRow
import org.min.android.ui.components.BottomTabBar
import org.min.android.ui.components.MinTab
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/**
 * TASK-581 AC: a request for a conversation shows under "Want to add you"
 * with what it wrote, and each of Accept, Decline and Block acts on that
 * request; the Contacts tab carries the count, read out in words.
 */
@RunWith(RobolectricTestRunner::class)
class RequestsSectionTest {

    @get:Rule
    val compose = createComposeRule()

    private val res get() = RuntimeEnvironment.getApplication().resources

    private val misha = "b0b0".repeat(12)

    private fun checkSection() {
        val acted = mutableListOf<String>()
        compose.setContent {
            MinTheme {
                RequestsSection(
                    rows = listOf(RequestRow(misha, "b0b0b0b0", "hello, I have your link")),
                    onAccept = { acted += "accept:$it" },
                    onDecline = { acted += "decline:$it" },
                    onBlock = { acted += "block:$it" },
                )
            }
        }
        compose.onNodeWithText(res.getString(R.string.requests_title, 1)).assertIsDisplayed()
        compose.onNodeWithText("hello, I have your link").assertIsDisplayed()
        compose.onNodeWithText(res.getString(R.string.request_accept)).performClick()
        compose.onNodeWithText(res.getString(R.string.request_decline)).performClick()
        compose.onNodeWithText(res.getString(R.string.request_block)).performClick()
        assertEquals(listOf("accept:$misha", "decline:$misha", "block:$misha"), acted)
    }

    @Test
    fun requests_section_offers_accept_decline_block() = checkSection()

    @Test
    @Config(qualifiers = "ru")
    fun requests_section_offers_accept_decline_block_ru() = checkSection()

    @Test
    fun the_contacts_tab_counts_requests() {
        compose.setContent {
            MinTheme { BottomTabBar(current = MinTab.Chats.route, onTab = {}, contactsBadge = 2) }
        }
        val words = res.getQuantityString(R.plurals.tab_requests_cd, 2, 2)
        compose.onNodeWithContentDescription(words, substring = true, useUnmergedTree = true).assertIsDisplayed()
    }
}
