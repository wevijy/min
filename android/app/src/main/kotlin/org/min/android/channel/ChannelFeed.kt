// SPDX-License-Identifier: Apache-2.0
package org.min.android.channel

/** A post of a `min.channel` channel as the screen shows it. */
data class ChannelPostView(
    val publisherHex: String,
    val seq: Long,
    val createdAtS: Long,
    val body: String,
)

/** A channel this node hosts. */
data class HostedChannel(
    val channelHex: String,
    val name: String,
    val description: String,
    val isPrivate: Boolean,
    val cardHashHex: String,
    val posts: Int,
)

/** TASK-246: where a join by invite to a private channel stands. */
enum class ChannelJoinState { JOINING, JOINED, FAILED }

/**
 * The feed of one channel, kept across pulls. A pull returns only
 * what follows the cursor, so a pulled bundle is merged into what the screen
 * already holds; a post is one per publisher and seq.
 */
object ChannelFeed {
    /** [pulled] merged into [held], oldest first, one post per publisher and seq. */
    fun merge(held: List<ChannelPostView>, pulled: List<ChannelPostView>): List<ChannelPostView> =
        (held + pulled)
            .distinctBy { it.publisherHex to it.seq }
            .sortedWith(compareBy({ it.createdAtS }, { it.publisherHex }, { it.seq }))

    /** The last seq seen of each publisher: where the next pull starts. */
    fun cursor(held: List<ChannelPostView>): Map<String, Long> =
        held.groupBy { it.publisherHex }.mapValues { (_, posts) -> posts.maxOf { it.seq } }
}
