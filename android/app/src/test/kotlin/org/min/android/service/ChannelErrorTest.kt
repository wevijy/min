// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.min.android.R

/**
 * TASK-190: one shared `channelError` showed a failure of one channel on
 * every channel screen and on the discovery screen, as raw core text. The
 * error now names the channel it concerns and carries a string resource.
 */
class ChannelErrorTest {

    private val a = "aa".repeat(16)
    private val b = "bb".repeat(16)

    @Test
    fun a_channel_error_shows_on_its_own_channel_only() {
        val err = ChannelError(a, R.string.channel_err_publish)
        assertEquals(R.string.channel_err_publish, err.messageFor(a))
        assertNull("leaked to another channel", err.messageFor(b))
        assertNull("leaked to the discovery screen", err.messageFor(null))
    }

    @Test
    fun an_error_of_no_channel_shows_on_the_discovery_screen_only() {
        val err = ChannelError(null, R.string.channel_err_create)
        assertEquals(R.string.channel_err_create, err.messageFor(null))
        assertNull(err.messageFor(a))
    }

    @Test
    fun no_error_shows_nothing() {
        assertNull((null as ChannelError?).messageFor(a))
    }
}
