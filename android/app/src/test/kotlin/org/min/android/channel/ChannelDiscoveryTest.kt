// SPDX-License-Identifier: Apache-2.0
package org.min.android.channel

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.addrHex

/**
 * CHANNEL-S4, arm 3: a channel from a stranger stays hidden until
 * the user asks for strangers. A channel is not a stranger's when a person
 * handed it over (a link) or its card binds an owner who is a contact.
 */
class ChannelDiscoveryTest {

    private val contact = addrHex("c0")
    private val stranger = addrHex("5e")

    private fun found(name: String, introduced: Boolean = false, owner: String? = null) =
        FoundChannel(
            channelHex = addrHex(name.length.toString()),
            isPrivate = false,
            cardHashHex = "00".repeat(32),
            name = name,
            introduced = introduced,
            heardAtMs = 0,
            hasCard = owner != null,
            ownerLxmfHex = owner,
        )

    private val all = listOf(
        found("heard"),
        found("stranger", owner = stranger),
        found("contact", owner = contact),
        found("link", introduced = true),
    )

    private fun names(showStrangers: Boolean) =
        visibleChannels(all, { it == contact }, showStrangers).map { it.name }

    @Test
    fun strangers_are_hidden_by_default() {
        assertEquals(listOf("contact", "link"), names(showStrangers = false))
    }

    @Test
    fun a_hidden_channel_stays_hidden_even_with_strangers_shown() {
        val hidden = setOf(addrHex("stranger".length.toString()))
        val shown = visibleChannels(all, { it == contact }, showStrangers = true, hidden = hidden)
        assertEquals(listOf("heard", "contact", "link"), shown.map { it.name })
    }

    @Test
    fun the_toggle_shows_everything_in_order() {
        assertEquals(listOf("heard", "stranger", "contact", "link"), names(showStrangers = true))
    }
}
