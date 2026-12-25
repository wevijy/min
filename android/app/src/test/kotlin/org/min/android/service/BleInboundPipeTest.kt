// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.Collections
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Test

/** TASK-893: the core gets the chunks in the order the radio received them. */
class BleInboundPipeTest {
    private val peer = byteArrayOf(1)

    @Test
    fun chunks_reach_the_core_in_the_order_they_came() = runBlocking {
        val job = Job()
        val got = Collections.synchronizedList(mutableListOf<Int>())
        // The first chunk of every frame of three takes the longest, on a real pool.
        val pipe = BleInboundPipe(CoroutineScope(job + Dispatchers.IO)) { _, chunk ->
            if (chunk[0] % 3 == 0) delay(5)
            got += chunk[0].toInt()
        }
        repeat(60) { pipe.put(peer, byteArrayOf(it.toByte())) }
        pipe.close()
        job.complete()
        withTimeout(10_000) { job.join() }
        assertEquals((0 until 60).toList(), got.toList())
    }

    @Test
    fun a_failed_chunk_does_not_stop_the_ones_after_it() = runBlocking {
        val job = Job()
        val got = Collections.synchronizedList(mutableListOf<Int>())
        val pipe = BleInboundPipe(CoroutineScope(job + Dispatchers.IO)) { _, chunk ->
            check(chunk[0].toInt() != 1) { "the node is not up yet" }
            got += chunk[0].toInt()
        }
        repeat(3) { pipe.put(peer, byteArrayOf(it.toByte())) }
        pipe.close()
        job.complete()
        withTimeout(10_000) { job.join() }
        assertEquals(listOf(0, 2), got.toList())
    }
}
