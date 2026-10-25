// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import android.bluetooth.BluetoothGatt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-461 review: the decisions around the handshake that live in the GATT
 * callbacks, extracted so a JVM test reaches them. Each hand was run red
 * against the pre-fix body (recorded in the task file):
 * - [answerThenAct] acted before answering (the notify of AUTH_RESPONSE went out
 *   ahead of the write response);
 * - [handshakeWriteStatus] answered success to a refused step;
 * - [centralIngressPeer] took `Authed` alone;
 * - [peripheralAnnounceDue] announced at the proof, TX subscription or not.
 */
class BleHandshakeLifecycleTest {

    @Test
    fun the_write_is_answered_before_its_notify_goes_out() {
        val seen = mutableListOf<String>()
        answerThenAct(
            WriteReply(BluetoothGatt.GATT_SUCCESS) { seen += "notify" },
            responseNeeded = true,
        ) { status -> seen += "response=$status" }
        assertEquals(listOf("response=${BluetoothGatt.GATT_SUCCESS}", "notify"), seen)
    }

    @Test
    fun a_write_without_response_still_acts() {
        val seen = mutableListOf<String>()
        answerThenAct(WriteReply(BluetoothGatt.GATT_SUCCESS) { seen += "act" }, responseNeeded = false) {
            seen += "response"
        }
        assertEquals(listOf("act"), seen)
    }

    @Test
    fun a_refused_handshake_step_is_answered_with_an_error() {
        assertEquals(BluetoothGatt.GATT_SUCCESS, handshakeWriteStatus(accepted = true))
        assertEquals(BluetoothGatt.GATT_WRITE_NOT_PERMITTED, handshakeWriteStatus(accepted = false))
    }

    @Test
    fun central_data_waits_for_the_slot_not_only_for_authed() {
        val live = "gatt-live"
        val replay = "gatt-replay"
        val label = "aa".repeat(24)
        val slots = mutableMapOf<String, String>()

        assertNull("not authed: nothing", centralIngressPeer(null, slots, replay))
        assertNull(
            "authed, proof write still in flight, slot not claimed: dropped",
            centralIngressPeer(label, slots, replay),
        )
        slots[label] = live
        assertNull(
            "authed under a label another link holds: dropped",
            centralIngressPeer(label, slots, replay),
        )
        assertEquals("the holder of the slot gets its data", label, centralIngressPeer(label, slots, live))
    }

    @Test
    fun the_peripheral_announces_once_authed_and_subscribed() {
        assertFalse("authed, no TX CCCD (a 0.0.17 central)", peripheralAnnounceDue(true, false, false))
        assertFalse("TX CCCD, not authed", peripheralAnnounceDue(false, true, false))
        assertTrue(peripheralAnnounceDue(true, true, false))
        assertFalse("only once", peripheralAnnounceDue(true, true, true))
    }
}
