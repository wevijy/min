// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.UUID
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-461: [GattOpQueue] keeps one GATT operation in flight. The scene is
 * the central's tail of the handshake that the desktop saw lost, 0 of 6:
 * the proof write, then the TX CCCD, then the RX label, issued in a row.
 *
 * Counterfactual arm (run by hand, recorded in the task file): with the
 * wait for the callback removed from `pump`, every test that checks what is
 * issued before a callback goes red.
 */
class GattOpQueueTest {

    private class FakeTimer : GattOpQueue.Timer {
        val armed = mutableListOf<Pair<() -> Unit, BooleanArray>>()

        override fun schedule(delayMs: Long, action: () -> Unit): GattOpQueue.Cancel {
            val cancelled = BooleanArray(1)
            armed += action to cancelled
            return GattOpQueue.Cancel { cancelled[0] = true }
        }

        fun live(): Int = armed.count { !it.second[0] }

        fun fireLive() = armed.filter { !it.second[0] }.forEach { it.first() }
    }

    private val proofCh: UUID = BleRadioManager.AUTH_PEER_RESPONSE_CHAR_UUID
    private val rxCh: UUID = BleRadioManager.RX_CHAR_UUID
    private val txCh: UUID = BleRadioManager.TX_CHAR_UUID

    private val timer = FakeTimer()
    private val queue = GattOpQueue(timeoutMs = 1_000, timer = timer)

    /** What the fake stack was handed, in order. */
    private val issued = mutableListOf<String>()

    /** What each operation ended with, in order. */
    private val ended = mutableListOf<Pair<String, Int>>()

    private fun op(
        name: String,
        kind: GattOpKind,
        target: UUID?,
        code: Int = GattOpQueue.ISSUED,
        onIssue: () -> Unit = {},
    ) = GattOpQueue.Op(
        kind = kind,
        target = target,
        issue = {
            issued += name
            onIssue()
            code
        },
        done = { ended += name to it },
    )

    private fun handshakeTail() {
        queue.enqueue(op("proof", GattOpKind.WRITE_CHARACTERISTIC, proofCh))
        queue.enqueue(op("tx-cccd", GattOpKind.WRITE_DESCRIPTOR, txCh))
        queue.enqueue(op("label", GattOpKind.WRITE_CHARACTERISTIC, rxCh))
    }

    @Test
    fun the_next_operation_waits_for_the_callback_of_the_previous() {
        handshakeTail()
        assertEquals("only the proof before its callback", listOf("proof"), issued)

        assertTrue(queue.complete(GattOpKind.WRITE_CHARACTERISTIC, proofCh, 0))
        assertEquals(listOf("proof", "tx-cccd"), issued)
        assertTrue(queue.complete(GattOpKind.WRITE_DESCRIPTOR, txCh, 0))
        assertEquals(listOf("proof", "tx-cccd", "label"), issued)
        assertTrue(queue.complete(GattOpKind.WRITE_CHARACTERISTIC, rxCh, 0))

        assertEquals(listOf("proof" to 0, "tx-cccd" to 0, "label" to 0), ended)
        assertEquals(0, queue.size())
        assertEquals("every timeout cancelled", 0, timer.live())
    }

    @Test
    fun a_failed_status_reaches_its_operation_and_the_queue_moves_on() {
        handshakeTail()
        assertTrue(queue.complete(GattOpKind.WRITE_CHARACTERISTIC, proofCh, 133))
        assertEquals(listOf("proof" to 133), ended)
        assertEquals(listOf("proof", "tx-cccd"), issued)
    }

    @Test
    fun a_refused_issue_ends_with_its_code_and_the_next_one_is_issued() {
        queue.enqueue(op("busy", GattOpKind.WRITE_CHARACTERISTIC, proofCh, code = 201))
        queue.enqueue(op("legacy", GattOpKind.WRITE_DESCRIPTOR, txCh, code = GattOpQueue.REFUSED))
        queue.enqueue(op("label", GattOpKind.WRITE_CHARACTERISTIC, rxCh))
        assertEquals(listOf("busy", "legacy", "label"), issued)
        assertEquals(listOf("busy" to 201, "legacy" to GattOpQueue.REFUSED), ended)
        assertEquals("only the issued one waits", 1, timer.live())
    }

    @Test
    fun an_issue_that_throws_ends_as_threw() {
        queue.enqueue(
            GattOpQueue.Op(
                kind = GattOpKind.NOTIFY,
                target = null,
                issue = { throw SecurityException("permission revoked") },
                done = { ended += "notify" to it },
            ),
        )
        queue.enqueue(op("next", GattOpKind.NOTIFY, null))
        assertEquals(listOf("notify" to GattOpQueue.THREW), ended)
        assertEquals(listOf("next"), issued)
    }

    @Test
    fun a_callback_that_does_not_match_moves_nothing() {
        handshakeTail()
        assertFalse("another kind", queue.complete(GattOpKind.WRITE_DESCRIPTOR, txCh, 0))
        assertFalse("another characteristic", queue.complete(GattOpKind.WRITE_CHARACTERISTIC, rxCh, 0))
        assertEquals(listOf("proof"), issued)
        assertTrue(ended.isEmpty())

        val idle = GattOpQueue(1_000, FakeTimer())
        assertFalse("nothing in flight", idle.complete(GattOpKind.NOTIFY, null, 0))
    }

    @Test
    fun a_hung_callback_times_out_and_closes_the_queue() {
        handshakeTail()
        assertEquals(1, timer.live())
        timer.fireLive()
        assertEquals(
            listOf("proof" to GattOpQueue.TIMEOUT, "tx-cccd" to GattOpQueue.CLOSED, "label" to GattOpQueue.CLOSED),
            ended,
        )
        assertEquals("nothing issued after the timeout", listOf("proof"), issued)

        // A late callback of the proof cannot be taken for another operation.
        assertFalse(queue.complete(GattOpKind.WRITE_CHARACTERISTIC, proofCh, 0))
        queue.enqueue(op("after", GattOpKind.NOTIFY, null))
        assertEquals("after" to GattOpQueue.CLOSED, ended.last())
        assertEquals(listOf("proof"), issued)
    }

    @Test
    fun a_callback_during_issue_is_taken_and_leaves_no_timeout() {
        lateinit var fast: GattOpQueue.Op
        fast = op("fast", GattOpKind.WRITE_CHARACTERISTIC, rxCh) {
            queue.complete(GattOpKind.WRITE_CHARACTERISTIC, rxCh, 0)
        }
        queue.enqueue(fast)
        queue.enqueue(op("next", GattOpKind.NOTIFY, null))
        assertEquals(listOf("fast", "next"), issued)
        assertEquals(listOf("fast" to 0), ended)
        assertEquals("only the next one's timeout is live", 1, timer.live())
    }

    @Test
    fun an_operation_queued_from_done_runs_after() {
        queue.enqueue(
            GattOpQueue.Op(
                kind = GattOpKind.WRITE_CHARACTERISTIC,
                target = proofCh,
                issue = {
                    issued += "proof"
                    GattOpQueue.ISSUED
                },
                done = { queue.enqueue(op("then", GattOpKind.WRITE_DESCRIPTOR, txCh)) },
            ),
        )
        queue.complete(GattOpKind.WRITE_CHARACTERISTIC, proofCh, 0)
        assertEquals(listOf("proof", "then"), issued)
    }

    @Test
    fun close_ends_what_is_left_and_refuses_new_operations() {
        handshakeTail()
        queue.close()
        assertEquals(
            listOf("proof" to GattOpQueue.CLOSED, "tx-cccd" to GattOpQueue.CLOSED, "label" to GattOpQueue.CLOSED),
            ended,
        )
        assertEquals(0, timer.live())
        queue.enqueue(op("late", GattOpKind.NOTIFY, null))
        assertEquals(listOf("proof"), issued)
        assertEquals("late" to GattOpQueue.CLOSED, ended.last())
    }
}
