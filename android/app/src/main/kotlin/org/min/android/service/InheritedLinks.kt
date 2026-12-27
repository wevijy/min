// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.concurrent.ConcurrentHashMap

/**
 * TASK-887: connections the GATT server got from the stack at its start.
 *
 * Android keeps the connection of a process that is gone and reports it to the
 * next one within milliseconds of the server's opening. No neighbour is behind it
 * most of the time, but it counts as a link ([linkedInEitherRole]), so the
 * neighbour was not dialled until the proof timeout, 15 s after every restart. A
 * live central does speak on such a connection, most often at once (the journals
 * of the stand and the phones: 231 of 282 within 2 s), so only a silent one is
 * given up early.
 *
 * Thread-safe: GATT callbacks come on binder threads, the timer on a coroutine.
 */
internal class InheritedLinks(private val windowMs: Long) {
    private val silent: MutableSet<String> = ConcurrentHashMap.newKeySet()

    @Volatile
    private var openedAtMs: Long? = null

    fun serverOpened(nowMs: Long) {
        silent.clear()
        openedAtMs = nowMs
    }

    /**
     * `true` if the connection of [addr] was there before the server. TASK-894: also
     * when the stack reports it again, as a Redmi Note 8 Pro does: the report replaces
     * the link's queue and with it the wait the first one started.
     */
    fun onConnected(addr: String, nowMs: Long): Boolean {
        val opened = openedAtMs ?: return false
        if (nowMs - opened > windowMs) return false
        silent.add(addr)
        return true
    }

    /** The central on [addr] asked for something: a neighbour is there. */
    fun onRequest(addr: String) {
        silent.remove(addr)
    }

    fun gone(addr: String) {
        silent.remove(addr)
    }

    /** [addr] is inherited and has said nothing yet. */
    fun isSilent(addr: String): Boolean = addr in silent

    /** `true`, once, if [addr] is inherited and has said nothing. */
    fun takeSilent(addr: String): Boolean = silent.remove(addr)

    /**
     * TASK-894: data came on [addr] that no proof allows yet. With no label before
     * it ([labelSeen]) on an inherited connection that asked for nothing, it is meant
     * for the process that is gone: the peer still holds its link to that one and will
     * never prove itself here. `true`, once: the connection is to be dropped.
     */
    fun takeStaleOnData(addr: String, labelSeen: Boolean): Boolean = !labelSeen && silent.remove(addr)

    fun clear() {
        silent.clear()
        openedAtMs = null
    }
}
