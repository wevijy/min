// SPDX-License-Identifier: Apache-2.0
package org.min.android.diag

import uniffi.min_ffi.NodeMetrics

/** The node counters "About" shows, in the order of its rows. */
data class Counters(
    val rx: Long = 0,
    val tx: Long = 0,
    val spooled: Long = 0,
    val dropped: Long = 0,
    val bleDropped: Long = 0,
) {
    private fun list() = listOf(rx, tx, spooled, dropped, bleDropped)

    fun plus(o: Counters) = of(list().zip(o.list(), Long::plus))

    fun minus(o: Counters) = of(list().zip(o.list(), Long::minus))

    /** Some counter stands lower than in [o]: the node started counting anew. */
    fun isBehind(o: Counters) = list().zip(o.list()).any { (a, b) -> a < b }

    fun encode() = list().joinToString(" ")

    companion object {
        private const val FIELDS = 5

        fun of(m: NodeMetrics) = Counters(
            m.rxMessages.toLong(),
            m.txMessages.toLong(),
            m.spooledMessages.toLong(),
            m.droppedEvents.toLong(),
            m.bleChunksDropped.toLong(),
        )

        /** What [encode] wrote; anything else counts from zero. */
        fun decode(text: String?): Counters =
            text?.split(' ')?.mapNotNull(String::toLongOrNull)?.takeIf { it.size == FIELDS }?.let(::of) ?: Counters()

        private fun of(v: List<Long>) = Counters(v[0], v[1], v[2], v[3], v[4])
    }
}

/**
 * TASK-875: the node counts in memory from its process start, so "About"
 * read zeros after every restart of Min. This keeps the running total: each
 * [take] adds what the node counted since the last one and saves it. What
 * was counted after the last [take] before the process died is lost, at most
 * the period of the service's loop.
 */
class CounterTotals(private val load: () -> String?, private val save: (String?) -> Unit) {
    private var total: Counters? = null
    private var seen = Counters()

    /** The total with [now], the node's own counters, taken in. */
    @Synchronized
    fun take(now: Counters): Counters {
        val before = total ?: Counters.decode(load())
        val after = before.plus(now.minus(if (now.isBehind(seen)) Counters() else seen))
        seen = now
        total = after
        if (after != before) save(after.encode())
        return after
    }

    /** The account is gone, and its counts with it. */
    @Synchronized
    fun clear() {
        total = Counters()
        seen = Counters()
        save(null)
    }
}
