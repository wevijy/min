// SPDX-License-Identifier: Apache-2.0
package org.min.android

/** CHANNEL-S4 (TASK-159): one found channel, as the discovery screen shows it. */
data class FoundChannel(
    val channelHex: String,
    val isPrivate: Boolean,
    val cardHashHex: String,
    val name: String,
    val introduced: Boolean,
    val heardAtMs: Long,
    val hasCard: Boolean,
    /** `lxmf.delivery` address of the owner the card binds, if any. */
    val ownerLxmfHex: String?,
)

/**
 * Channels to show. A stranger's channel stays hidden unless [showStrangers]:
 * a channel is not a stranger's when a person handed it over (a link) or its
 * card binds an owner who is a contact. A channel in [hidden] (TASK-154) is
 * left out whatever the toggle. Order is kept.
 */
fun visibleChannels(
    found: List<FoundChannel>,
    isContact: (String) -> Boolean,
    showStrangers: Boolean,
    hidden: Set<String> = emptySet(),
): List<FoundChannel> = found.filter { channel ->
    channel.channelHex !in hidden &&
        (showStrangers || channel.introduced || channel.ownerLxmfHex?.let(isContact) == true)
}
