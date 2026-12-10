// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.min.android.R
import uniffi.min_ffi.FfiException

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
    fun a_node_not_running_or_another_identity_needs_a_start() {
        val target = TransportSet(wifi = true, ble = false, tcpNodes = nodes)
        assertTrue("scene", switchesHot(running, "alice", target))
        assertFalse("not running", switchesHot(null, "alice", target))
        assertFalse("another identity", switchesHot(running, "bob", target))
        // TASK-613, TASK-616: a TCP node joins the running node and leaves it.
        val more = target.copy(tcpNodes = nodes + "10.0.0.2:4242")
        assertTrue("TCP node added", switchesHot(running, "alice", more))
        assertEquals(listOf("10.0.0.2:4242"), addedTcpNodes(running.set, more))
        assertEquals(emptyList<String>(), addedTcpNodes(running.set, target))
        assertEquals(emptyList<String>(), removedTcpNodes(running.set, more))
        val other = target.copy(tcpNodes = listOf("10.0.0.2:4242"))
        assertTrue("TCP node replaced", switchesHot(running, "alice", other))
        assertEquals(nodes, removedTcpNodes(running.set, other))
        assertEquals(listOf("10.0.0.2:4242"), addedTcpNodes(running.set, other))
        val none = target.copy(tcpNodes = emptyList())
        assertTrue("TCP off", switchesHot(running, "alice", none))
        assertEquals(nodes, removedTcpNodes(running.set, none))
    }

    /**
     * TASK-517: after an apply the persisted set and the toggles read what runs.
     * A refused TCP node leaves the set alone; a failed start leaves nothing
     * (its stop came first); a failed switch leaves the old set; a locked key
     * refuses the start, not the set, so nothing is rewritten.
     */
    @Test
    fun aFailedApplySettlesOnWhatRuns() {
        val impostor = "min://node?a=10.0.0.9:4242&id=42"
        val asked = TransportSet(wifi = true, ble = true, tcpNodes = nodes + impostor)
        val refusedAlone = settledTransport(asked, null, null, listOf(impostor))
        assertEquals("refused node alone", TransportSet(true, true, nodes), refusedAlone)
        assertEquals("nothing refused: the set stays", asked, settledTransport(asked, null, null, emptyList()))
        assertEquals(
            "failed start: nothing runs",
            TransportSet(false, false, emptyList()),
            settledTransport(asked, null, FfiException.Transport("link-local on wlan0"), emptyList()),
        )
        assertEquals(
            "failed switch: the old set runs",
            running.set,
            settledTransport(asked, running.set, FfiException.Transport("link-local on wlan0"), emptyList()),
        )
        assertNull(
            "locked key: the set stays for the next opening",
            settledTransport(asked, null, FfiException.DekLocked("device DEK is locked"), emptyList()),
        )
    }

    /** TASK-517: an unconfirmed node is named as such; any other refusal keeps the general text. */
    @Test
    fun anUnconfirmedNodeHasItsOwnReason() {
        assertEquals(R.string.err_node_not_confirmed, transportErrorText(NODE_NOT_CONFIRMED))
        assertEquals(
            R.string.err_node_not_confirmed,
            transportErrorText("node not confirmed: dest_hash 42 from link did not reply within 5s"),
        )
        assertEquals(R.string.err_node_connect, transportErrorText("link-local on wlan0"))
    }

    /**
     * TASK-683: data a newer Min wrote has one text, wherever it is met — the
     * core's kind, the address book's snapshot, and the start's marker line.
     * A store error or a truncated backup keeps its own text.
     */
    @Test
    fun data_of_a_newer_min_has_one_text() {
        assertEquals(R.string.err_needs_newer_app, transportErrorText(NEEDS_NEWER_APP))
        val newer = listOf(
            FfiException.NeedsNewerApp("schema version 77 is newer than this build (76)"),
            org.min.android.store.NewerContactSnapshotException(2),
        )
        for (e in newer) {
            assertEquals("$e", R.string.err_needs_newer_app, newerAppNotice(e, R.string.backup_bad))
        }
        val other = listOf(FfiException.Store("sqlite: busy"), FfiException.InvalidArgument("not a backup"), null)
        for (e in other) {
            assertEquals("$e", R.string.backup_bad, newerAppNotice(e, R.string.backup_bad))
        }
    }

    /**
     * TASK-579: a switch to the same set still brings up a BLE radio that gave
     * up (no permission or Bluetooth off at its start). The permission granted
     * from the system settings comes back to Min as exactly this switch, and
     * it left the radio down: the gate went away over a dead Bluetooth.
     */
    @Test
    fun a_switch_brings_up_a_ble_radio_that_gave_up() {
        assertEquals(BleSwitchMove.SPAWN, bleSwitchMove(wasBle = true, wantBle = true, radioRunning = false))
        assertEquals(BleSwitchMove.KEEP, bleSwitchMove(wasBle = true, wantBle = true, radioRunning = true))
        assertEquals(BleSwitchMove.SPAWN, bleSwitchMove(wasBle = false, wantBle = true, radioRunning = false))
        assertEquals(BleSwitchMove.STOP, bleSwitchMove(wasBle = true, wantBle = false, radioRunning = true))
        assertEquals(BleSwitchMove.KEEP, bleSwitchMove(wasBle = false, wantBle = false, radioRunning = false))
    }
}
