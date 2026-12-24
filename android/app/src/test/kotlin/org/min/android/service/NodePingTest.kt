// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.net.InetAddress
import java.net.ServerSocket
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** TASK-878: the ping of a saved node's address. */
class NodePingTest {

    @Test
    fun an_address_answers_or_keeps_silent() = runBlocking {
        val server = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val entry = "127.0.0.1:${server.localPort}"
        val answered = server.use { pingNode(entry) }
        assertTrue("$answered", answered is NodePing.Answered && answered.ms >= 1)
        assertEquals("the port is closed now", NodePing.Silent, pingNode(entry))
        assertEquals("not an address", NodePing.Silent, pingNode("no port"))
    }
}
