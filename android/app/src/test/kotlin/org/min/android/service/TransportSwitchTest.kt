// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** TASK-477: which transport changes the running node takes without a restart. */
class TransportSwitchTest {
    private val nodes = listOf("min://node?a=10.0.0.1:4242")
    private val running = AppliedTransport("alice", TransportSet(wifi = true, ble = true, tcpNodes = nodes))

    @Test
    fun wifi_and_ble_switch_on_the_running_node() {
        var checked = 0
        for (wifi in listOf(true, false)) {
            for (ble in listOf(true, false)) {
                assertTrue(
                    "wifi=$wifi ble=$ble",
                    switchesHot(running, "alice", TransportSet(wifi, ble, nodes)),
                )
                checked++
            }
        }
        // Execution proof: every Wi-Fi/BLE pair was asked; TCP keeps each non-empty.
        assertEquals(4, checked)
    }

    /** TASK-479: the last transport off keeps the node, with no interface, so it can come back without a start. */
    @Test
    fun the_last_transport_off_keeps_the_node_running() {
        val bleOnly = AppliedTransport("alice", TransportSet(wifi = false, ble = true, tcpNodes = emptyList()))
        assertTrue("scene", switchesHot(bleOnly, "alice", TransportSet(true, true, emptyList())))
        assertTrue("off", switchesHot(bleOnly, "alice", TransportSet(false, false, emptyList())))
        val deaf = AppliedTransport("alice", TransportSet(wifi = false, ble = false, tcpNodes = emptyList()))
        assertTrue("on again", switchesHot(deaf, "alice", TransportSet(false, true, emptyList())))
        assertFalse("nothing runs: nothing to switch", switchesHot(null, "alice", TransportSet(false, false, emptyList())))
    }

    @Test
    fun a_node_not_running_another_identity_or_tcp_set_needs_a_start() {
        val target = TransportSet(wifi = true, ble = false, tcpNodes = nodes)
        assertTrue("scene", switchesHot(running, "alice", target))
        assertFalse("not running", switchesHot(null, "alice", target))
        assertFalse("another identity", switchesHot(running, "bob", target))
        assertFalse("TCP node added", switchesHot(running, "alice", target.copy(tcpNodes = nodes + "10.0.0.2:4242")))
        assertFalse("TCP off", switchesHot(running, "alice", target.copy(tcpNodes = emptyList())))
    }
}
