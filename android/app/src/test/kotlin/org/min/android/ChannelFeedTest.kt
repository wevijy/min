// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertEquals
import org.junit.Test

/** TASK-164: pulled channel posts merge into the feed and move the cursor. */
class ChannelFeedTest {

    private val owner = "0a".repeat(24)
    private val admin = "0b".repeat(24)

    private fun post(publisher: String, seq: Long, at: Long) =
        ChannelPostView(publisher, seq, at, "$publisher/$seq")

    @Test
    fun a_repeated_pull_adds_no_duplicates() {
        val first = listOf(post(owner, 1, 10), post(owner, 2, 20))
        val again = listOf(post(owner, 2, 20), post(owner, 3, 30))
        val feed = ChannelFeed.merge(ChannelFeed.merge(emptyList(), first), again)
        assertEquals(listOf(1L, 2L, 3L), feed.map { it.seq })
    }

    @Test
    fun posts_of_two_publishers_are_ordered_by_time() {
        val feed = ChannelFeed.merge(
            listOf(post(owner, 1, 10), post(owner, 2, 30)),
            listOf(post(admin, 1, 20)),
        )
        assertEquals(listOf("$owner/1", "$admin/1", "$owner/2"), feed.map { it.body })
    }

    @Test
    fun the_cursor_is_the_last_seq_of_each_publisher() {
        val feed = listOf(post(owner, 1, 10), post(owner, 4, 40), post(admin, 2, 20))
        assertEquals(mapOf(owner to 4L, admin to 2L), ChannelFeed.cursor(feed))
    }
}
