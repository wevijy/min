// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.concurrent.ConcurrentHashMap

/**
 * TASK-887: connections this side gave up that the stack has not ended yet.
 *
 * Giving a connection up only lets go of it: Android ends it some 2-4 s later. A dial
 * made meanwhile joins that same old connection ("connected" within 40 ms) and keeps it
 * alive, while the neighbour still counts it as the one of a process that is gone: the
 * first read stays unanswered for 4 s, and the next dial meets the same connection. Ten
 * restarts on a Pixel 6a, 2026-12-29: 4 had no link within 15 s; where the old
 * connection ended first, the link was up about a second and a half after the dial.
 *
 * So the dial waits for the end, [capMs] at most: it may never be told.
 *
 * Thread-safe: GATT callbacks come on binder threads.
 */
internal class LingeringLinks(private val capMs: Long) {
    private val up: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val givenUpAt = ConcurrentHashMap<String, Long>()

    /** The stack says [addr] is connected, whoever opened the connection. */
    fun connected(addr: String) {
        up.add(addr)
    }

    /** The stack says the connection of [addr] is over. */
    fun ended(addr: String) {
        up.remove(addr)
        givenUpAt.remove(addr)
    }

    /** This side let go of [addr] at [nowMs]; nothing to wait for if it is not connected. */
    fun gaveUp(addr: String, nowMs: Long) {
        if (addr in up) givenUpAt[addr] = nowMs
    }

    /** Whether a dial to [addr] at [nowMs] would open a connection of its own. */
    fun mayDial(addr: String, nowMs: Long): Boolean =
        givenUpAt[addr]?.let { nowMs - it >= capMs } ?: true

    fun clear() {
        up.clear()
        givenUpAt.clear()
    }
}
