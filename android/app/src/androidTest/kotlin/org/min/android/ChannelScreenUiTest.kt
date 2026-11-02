// SPDX-License-Identifier: Apache-2.0
package org.min.android

import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.channel.ChannelPostView
import org.min.android.ui.channels.ChannelContent
import org.min.android.ui.channels.ChannelTags
import org.min.android.ui.channels.CreateChannelDialog

/** The create dialog and the channel screen hand over what was typed. */
@RunWith(AndroidJUnit4::class)
class ChannelScreenUiTest {

    @get:Rule
    val compose = createComposeRule()

    @Test
    fun the_create_dialog_hands_over_name_description_and_kind() {
        var created: Triple<String, String, Boolean>? = null
        compose.setContent {
            CreateChannelDialog(onDismiss = {}, onCreate = { n, d, p -> created = Triple(n, d, p) })
        }
        // TASK-558: the button stays live; with no name it creates nothing.
        compose.onNodeWithTag(ChannelTags.CREATE_CONFIRM).performClick()
        assertEquals(null, created)
        compose.onNodeWithTag(ChannelTags.CREATE_NAME).performTextInput(" news ")
        compose.onNodeWithTag(ChannelTags.CREATE_DESCRIPTION).performTextInput("daily")
        compose.onNodeWithTag(ChannelTags.CREATE_PRIVATE).performClick()
        compose.onNodeWithTag(ChannelTags.CREATE_CONFIRM).performClick()
        assertEquals(Triple("news", "daily", true), created)
    }

    @Test
    fun the_composer_publishes_and_the_feed_shows_posts() {
        val published = mutableListOf<String>()
        compose.setContent {
            ChannelContent(
                title = "news",
                posts = listOf(ChannelPostView("0a".repeat(24), 1, 10, "first post")),
                canPublish = true,
                error = null,
                onPublish = { published += it; true },
                onPull = {},
                onBack = {},
            )
        }
        compose.onNodeWithText("first post").assertExists()
        compose.onNodeWithTag(ChannelTags.PUBLISH).assertIsNotEnabled()
        compose.onNodeWithTag(ChannelTags.COMPOSER).performTextInput("hello")
        compose.onNodeWithTag(ChannelTags.PUBLISH).performClick()
        assertEquals(listOf("hello"), published)
    }

    @Test
    fun a_reader_gets_no_composer() {
        compose.setContent {
            ChannelContent(
                title = "news",
                posts = emptyList(),
                canPublish = false,
                error = null,
                onPublish = { false },
                onPull = {},
                onBack = {},
            )
        }
        compose.onNodeWithTag(ChannelTags.COMPOSER).assertDoesNotExist()
    }
}
