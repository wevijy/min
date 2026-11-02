// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.channels

import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.min.android.R
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment

/**
 * TASK-190: a channel said "no posts yet" while its first pull was still
 * running. While a pull runs the empty feed says it is loading, and
 * Refresh waits for the answer.
 */
@RunWith(RobolectricTestRunner::class)
class ChannelLoadingTest {

    @get:Rule
    val compose = createComposeRule()

    private val ctx = RuntimeEnvironment.getApplication()
    private fun s(id: Int) = ctx.getString(id)

    private fun show(loading: Boolean) {
        compose.setContent {
            ChannelContent(
                title = "Garden club",
                posts = emptyList(),
                canPublish = false,
                error = null,
                loading = loading,
                onPublish = { true },
                onPull = {},
                onBack = {},
            )
        }
    }

    @Test
    fun empty_feed_during_a_pull_says_loading() {
        show(loading = true)
        compose.onAllNodesWithText(s(R.string.channel_no_posts)).assertCountEquals(0)
        compose.onNodeWithText(s(R.string.channel_loading_posts)).assertExists()
        compose.onNodeWithText(s(R.string.channel_pull)).assertIsNotEnabled()
    }

    @Test
    fun empty_feed_after_the_pull_says_no_posts() {
        show(loading = false)
        compose.onNodeWithText(s(R.string.channel_no_posts)).assertExists()
        compose.onAllNodesWithText(s(R.string.channel_loading_posts)).assertCountEquals(0)
    }
}
