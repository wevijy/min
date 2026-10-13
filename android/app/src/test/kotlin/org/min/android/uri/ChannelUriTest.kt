// SPDX-License-Identifier: Apache-2.0
package org.min.android.uri

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.min.android.addrHex

/** CHANNEL-S4: `min://channel?a=<address>&c=<card hash>`. */
class ChannelUriTest {

    private val a = addrHex()
    private val c = "ab".repeat(ChannelUri.CARD_HASH_HEX_CHARS / 2)

    @Test
    fun format_and_parse_round_trip() {
        val link = ChannelUri(a, c).format()
        assertEquals("min://channel?a=$a&c=$c", link)
        assertEquals(ChannelUri(a, c), ChannelUri.parse(link))
    }

    @Test
    fun upper_case_and_padding_are_normalized() {
        val r = ChannelUri.parse("  min://channel?a=${a.uppercase()}&c=${c.uppercase()} ")
        assertEquals(ChannelUri(a, c), r)
    }

    @Test
    fun a_wrong_scheme_or_host_is_not_a_channel() {
        assertNull(ChannelUri.parse("min://intro?a=$a&c=$c"))
        assertNull(ChannelUri.parse("https://channel?a=$a&c=$c"))
    }

    @Test
    fun a_short_or_missing_part_is_rejected() {
        assertNull(ChannelUri.parse("min://channel?a=$a"))
        assertNull(ChannelUri.parse("min://channel?c=$c"))
        assertNull(ChannelUri.parse("min://channel?a=${a.drop(2)}&c=$c"))
        assertNull(ChannelUri.parse("min://channel?a=$a&c=${c.drop(2)}"))
        assertNull(ChannelUri.parse("min://channel?a=$a&c=${c.dropLast(1)}z"))
        assertNull(ChannelUri.parse("not a uri at all"))
    }

    /** TASK-246: an invite to a private channel rides the same link. */
    @Test
    fun an_invite_round_trips_and_a_plain_link_has_none() {
        val invite = "0f".repeat(40)
        val link = ChannelUri(a, c, invite).format()
        assertEquals("min://channel?a=$a&c=$c&i=$invite", link)
        assertEquals(ChannelUri(a, c, invite), ChannelUri.parse(link))
        assertNull(ChannelUri.parse("min://channel?a=$a&c=$c")!!.inviteHex)
    }

    @Test
    fun an_invite_that_is_not_hex_is_rejected() {
        assertNull(ChannelUri.parse("min://channel?a=$a&c=$c&i=zz"))
        assertNull(ChannelUri.parse("min://channel?a=$a&c=$c&i=abc"))
        assertNull(ChannelUri.parse("min://channel?a=$a&c=$c&i="))
    }
}
