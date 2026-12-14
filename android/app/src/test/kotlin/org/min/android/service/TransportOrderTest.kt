// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * TASK-641 14c, the service side: two transport requests back to back.
 * `MinService.onStartCommand` sees them in order and launches a coroutine
 * for each on `Dispatchers.IO`, as here; each takes the transport lock.
 * Measured on this scene before the fix (20 000 pairs each, no work before
 * the lock / some): the later request took the lock first 1045 / 3003
 * times, and the earlier one then undid it. The last request must win.
 */
class TransportOrderTest {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @After
    fun stop() = scope.cancel()

    @Test
    fun the_last_transport_request_wins() = runBlocking {
        // A scene the threads decide, repeated: what the service does.
        val runs = 2_000
        var lost = 0
        var reversed = 0
        repeat(runs) {
            val order = TransportOrder()
            val lock = Mutex()
            val applied = mutableListOf<Long>()
            val tickets = listOf(order.take(), order.take())
            tickets.map { ticket ->
                scope.launch { order.applyLatest(lock, ticket) { applied += ticket } }
            }.joinAll()
            if (applied.lastOrNull() != tickets.last()) lost++
            if (applied.size == 2 && applied.first() == tickets.last()) reversed++
        }
        // The same, with the order forced: the first request is slower to the lock.
        val order = TransportOrder()
        val lock = Mutex()
        val applied = mutableListOf<Long>()
        val first = order.take()
        val second = order.take()
        val secondDone = CompletableDeferred<Unit>()
        val slow = scope.launch {
            secondDone.await()
            order.applyLatest(lock, first) { applied += first }
        }
        scope.launch {
            order.applyLatest(lock, second) { applied += second }
            secondDone.complete(Unit)
        }.join()
        slow.join()

        assertEquals("$lost of $runs pairs ended on the earlier request (reversed $reversed)", 0, lost)
        assertEquals("the forced scene: the last request is the one in place", second, applied.lastOrNull())
        assertTrue("control: the later request is applied", applied.contains(second))
    }
}
