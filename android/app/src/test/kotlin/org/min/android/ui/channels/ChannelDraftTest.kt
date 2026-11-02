// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.channels

import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.min.android.ui.theme.MinTheme
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-553: a post that did not go out stays in the field; the field was
 * cleared before the result came back, and a refusal took the text with it.
 */
@RunWith(RobolectricTestRunner::class)
class ChannelDraftTest {

    @get:Rule
    val compose = createComposeRule()

    private val sent = mutableListOf<String>()

    private fun publish(outcome: Boolean) {
        compose.setContent {
            MinTheme(useDarkTheme = false) {
                ChannelContent(
                    title = "Garden club",
                    posts = emptyList(),
                    canPublish = true,
                    error = null,
                    onPublish = { sent += it; outcome },
                    onPull = {},
                    onBack = {},
                )
            }
        }
        compose.onNodeWithTag(ChannelTags.COMPOSER).performTextInput(POST)
        compose.onNodeWithTag(ChannelTags.PUBLISH).performClick()
        compose.waitForIdle()
        assertEquals("premise: the post was offered", listOf(POST), sent)
    }

    @Test
    fun failedChannelPublishKeepsDraft() {
        publish(outcome = false)
        compose.onNodeWithTag(ChannelTags.COMPOSER).assertTextContains(POST)
    }

    @Test
    fun a_published_post_leaves_the_field() {
        publish(outcome = true)
        val label = RuntimeEnvironment.getApplication().getString(R.string.channel_composer)
        compose.onNodeWithTag(ChannelTags.COMPOSER).assertTextEquals(label, "")
    }

    private companion object {
        const val POST = "Seedlings on Saturday"
    }
}
