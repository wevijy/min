// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.UUID
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-461: [GattOpQueue] keeps one GATT operation in flight. Most hands use
 * the scene the desktop saw lost, 0 of 6, in the 0.0.17 central's order: the
 * proof write, then the TX CCCD, then the RX label, issued in a row. The
 * order this build's central queues is its own hand
 * ([the_central_order_of_this_build_goes_one_by_one]).
 *
 * Counterfactual arm (run by hand, recorded in the task file): with the
 * wait for the callback removed from `pump`, every test that checks what is
 * issued before a callback goes red.
 */
@OptIn(ExperimentalCoroutinesApi::class)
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
    private val challengeCh: UUID = BleRadioManager.AUTH_CHALLENGE_CHAR_UUID
    private val authRespCh: UUID = BleRadioManager.AUTH_RESPONSE_CHAR_UUID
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

    /**
     * `BleRadioManager.beginCentralAuth`: label, both CCCDs, challenge. The peripheral's
     * AUTH_RESPONSE may land before the challenge write's own callback; the proof queued
     * then waits for that callback instead of meeting a busy stack.
     */
    @Test
    fun the_central_order_of_this_build_goes_one_by_one() {
        queue.enqueue(op("label", GattOpKind.WRITE_CHARACTERISTIC, rxCh))
        queue.enqueue(op("auth-cccd", GattOpKind.WRITE_DESCRIPTOR, authRespCh))
        queue.enqueue(op("tx-cccd", GattOpKind.WRITE_DESCRIPTOR, txCh))
        queue.enqueue(op("challenge", GattOpKind.WRITE_CHARACTERISTIC, challengeCh))
        assertEquals(listOf("label"), issued)
        assertTrue(queue.complete(GattOpKind.WRITE_CHARACTERISTIC, rxCh, 0))
        assertTrue(queue.complete(GattOpKind.WRITE_DESCRIPTOR, authRespCh, 0))
        assertTrue(queue.complete(GattOpKind.WRITE_DESCRIPTOR, txCh, 0))
        assertEquals(listOf("label", "auth-cccd", "tx-cccd", "challenge"), issued)

        // AUTH_RESPONSE notify arrives first: the proof is queued, not issued.
        queue.enqueue(op("proof", GattOpKind.WRITE_CHARACTERISTIC, proofCh))
        assertEquals("the proof waits for the challenge's callback", 4, issued.size)
        assertTrue(queue.complete(GattOpKind.WRITE_CHARACTERISTIC, challengeCh, 0))
        assertEquals(listOf("label", "auth-cccd", "tx-cccd", "challenge", "proof"), issued)
        assertTrue(queue.complete(GattOpKind.WRITE_CHARACTERISTIC, proofCh, 0))
        assertEquals(5, ended.count { it.second == 0 })
    }

    /**
     * TASK-461 review: the outbound pump serves every link from one loop. A link whose
     * callbacks lag holds the pump only once its backlog is full, and a second link is
     * served meanwhile.
     */
    @Test
    fun a_full_link_holds_its_sender_and_no_other_link() = runTest {
        val slow = GattOpQueue(timeoutMs = 1_000, timer = FakeTimer(), backlog = 2)
        val other = GattOpQueue(timeoutMs = 1_000, timer = FakeTimer(), backlog = 2)
        val handed = mutableListOf<String>()
        launch {
            for (name in listOf("s1", "s2", "s3")) {
                slow.enqueueWithRoom(op(name, GattOpKind.WRITE_CHARACTERISTIC, rxCh))
                handed += name
            }
        }
        runCurrent()
        assertEquals("two fit, the third waits for room", listOf("s1", "s2"), handed)

        other.enqueueWithRoom(op("o1", GattOpKind.NOTIFY, null))
        assertEquals("the other link is issued meanwhile", listOf("s1", "o1"), issued)

        assertTrue(slow.complete(GattOpKind.WRITE_CHARACTERISTIC, rxCh, 0))
        runCurrent()
        assertEquals(listOf("s1", "s2", "s3"), handed)
        assertEquals(listOf("s1", "o1", "s2"), issued)
    }

    @Test
    fun a_closed_link_gives_its_room_back() = runTest {
        val link = GattOpQueue(timeoutMs = 1_000, timer = FakeTimer(), backlog = 1)
        link.enqueueWithRoom(op("a", GattOpKind.NOTIFY, null))
        link.close()
        // Room came back with CLOSED; a closed queue ends the next one at once.
        link.enqueueWithRoom(op("b", GattOpKind.NOTIFY, null))
        assertEquals(listOf("a" to GattOpQueue.CLOSED, "b" to GattOpQueue.CLOSED), ended)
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

    /** TASK-894: the question to a peer that may be gone does not wait as long as a data write. */
    @Test
    fun an_operation_may_bring_a_shorter_wait_of_its_own() {
        val waits = mutableListOf<Long>()
        val link = GattOpQueue(1_000, { delayMs, _ -> waits += delayMs; GattOpQueue.Cancel {} })
        link.enqueue(GattOpQueue.Op(GattOpKind.WRITE_DESCRIPTOR, txCh, { GattOpQueue.ISSUED }, timeoutMs = 300) {})
        assertTrue(link.complete(GattOpKind.WRITE_DESCRIPTOR, txCh, 0))
        link.enqueue(GattOpQueue.Op(GattOpKind.NOTIFY, null, { GattOpQueue.ISSUED }) {})
        assertEquals(listOf(300L, 1_000L), waits)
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

    /**
     * TASK-867: a handshake again on the held connection starts a new session. Data that
     * waited for the old one is never issued, the operation the stack already has ends as
     * usual, and the queue goes on.
     */
    @Test
    fun data_queued_for_an_ended_session_is_never_issued() = runTest {
        val old = queue.session
        queue.enqueueWithRoom(op("old1", GattOpKind.NOTIFY, null), old)
        queue.enqueueWithRoom(op("old2", GattOpKind.NOTIFY, null), old)
        queue.newSession()
        // Passed the gate before the session ended, reached the queue after.
        queue.enqueueWithRoom(op("late", GattOpKind.NOTIFY, null), old)
        queue.enqueue(op("answer", GattOpKind.NOTIFY, null))
        queue.enqueueWithRoom(op("new", GattOpKind.NOTIFY, null))
        assertEquals(listOf("old1"), issued)
        assertTrue(queue.complete(GattOpKind.NOTIFY, null, 0))
        assertTrue(queue.complete(GattOpKind.NOTIFY, null, 0))
        assertTrue(queue.complete(GattOpKind.NOTIFY, null, 0))
        assertEquals(listOf("old1", "answer", "new"), issued)
        assertEquals(
            listOf("old1" to 0, "old2" to GattOpQueue.STALE, "late" to GattOpQueue.STALE, "answer" to 0, "new" to 0),
            ended,
        )
    }

    /** TASK-886: 49 chunks in a row were refused, and the core waited a minute on the link. */
    @Test
    fun a_link_the_stack_takes_no_data_on_carries_nothing() {
        for (code in listOf(GattOpQueue.REFUSED, GattOpQueue.THREW, 201)) {
            val q = GattOpQueue(timeoutMs = 1_000, timer = timer)
            assertFalse(q.carriesNothing(code, 0))
            assertFalse("a busy moment refuses a whole packet", (1..40).any { q.carriesNothing(code, 999) })
            assertTrue(q.carriesNothing(code, 1_000))
        }
    }

    @Test
    fun a_refusal_now_and_then_does_not_end_a_link() {
        for (at in 0L..60_000L step 5_000L) {
            assertFalse(queue.carriesNothing(GattOpQueue.REFUSED, at))
            assertFalse(queue.carriesNothing(GattOpQueue.ISSUED, at + 1))
        }
        assertFalse("one", queue.carriesNothing(GattOpQueue.REFUSED, 100_000))
        assertFalse("a chunk of an ended session says nothing", queue.carriesNothing(GattOpQueue.STALE, 105_000))
        assertFalse("two, however far apart", queue.carriesNothing(GattOpQueue.REFUSED, 110_000))
        assertTrue("control: the third", queue.carriesNothing(GattOpQueue.REFUSED, 110_001))
    }

    @Test
    fun the_class_of_what_was_thrown_is_kept() {
        queue.enqueue(GattOpQueue.Op(GattOpKind.NOTIFY, null, { throw IllegalArgumentException("too long") }) {})
        assertEquals("IllegalArgumentException", queue.thrown)
    }

    /** Both ways out ask, and the answer ends the link. */
    @Test
    fun the_radio_drops_a_link_that_carries_nothing() {
        val src = java.io.File("src/main/kotlin/org/min/android/service/BleRadioManager.kt").readText()
        val body = src.substring(src.indexOf("private fun dataEnded(")).substringBefore("\n    }\n")
        assertTrue(body.contains("queue.carriesNothing(status"))
        assertTrue(body.substringAfter("if (carriesNothing) {").substringBefore("}").contains("drop()"))
        assertTrue(body.contains("queue.thrown"))
    }
}
