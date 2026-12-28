// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

import java.util.UUID
import kotlinx.coroutines.sync.Semaphore

/** What a queued GATT operation is, and so which callback ends it. */
internal enum class GattOpKind {
    /** `writeCharacteristic`, ended by `onCharacteristicWrite`. */
    WRITE_CHARACTERISTIC,

    /** `writeDescriptor`, ended by `onDescriptorWrite`. */
    WRITE_DESCRIPTOR,

    /** `notifyCharacteristicChanged`, ended by `onNotificationSent`. */
    NOTIFY,
}

/**
 * TASK-461: one GATT operation in flight per connection, the next one only
 * after the callback of the previous.
 *
 * Android GATT holds one operation per connection: a write issued while
 * another is in flight is refused (`writeCharacteristic` and friends return
 * `false` or an error code), and the radio used to issue several in a row
 * without reading the code. Measured from the desktop side: after the proof
 * the phone's TX CCCD and RX label never arrived, 0 of 6.
 *
 * Pure Kotlin, so a JVM test drives it without the BLE stack: the caller
 * hands in what to issue and what to do with the status, and reports each
 * callback through [complete].
 *
 * A callback that never comes ends the queue: after [timeoutMs] the
 * operation is done with [TIMEOUT] and every other one with [CLOSED]. A
 * late callback could not be told from the next operation's, and a stack
 * that lost one callback on a link is not trusted with the next; the caller
 * drops the link.
 *
 * Thread-safe: GATT callbacks come on binder threads, the outbound pump on a
 * coroutine. [Op.issue] and [Op.done] run outside the lock, so either may
 * enqueue again.
 *
 * [backlog] bounds what [enqueueWithRoom] lets wait on this link: the outbound
 * pump serves every link from one loop, so it hands a chunk over and goes on,
 * and only a link with [backlog] operations not yet ended holds it.
 */
internal class GattOpQueue(
    private val timeoutMs: Long,
    private val timer: Timer,
    backlog: Int = DEFAULT_BACKLOG,
) {
    /** Runs `action` after `delayMs`, unless the returned handle is cancelled. */
    fun interface Timer {
        fun schedule(delayMs: Long, action: () -> Unit): Cancel
    }

    fun interface Cancel {
        fun cancel()
    }

    /**
     * One operation. [issue] hands it to the stack and returns the stack's
     * code: [ISSUED] means a callback follows, anything else is a refusal.
     * [done] gets the callback's status, the refusal code, or one of the
     * codes below when there is no callback. [target] is the characteristic
     * the callback names; `null` for a notification, whose callback names
     * none. [timeoutMs]: a wait of its own in place of the queue's.
     */
    class Op(
        val kind: GattOpKind,
        val target: UUID?,
        val issue: () -> Int,
        val timeoutMs: Long? = null,
        val done: (status: Int) -> Unit,
    )

    private val lock = Any()
    private val room = Semaphore(backlog)
    private val pending = ArrayDeque<Op>()
    private var inFlight: Op? = null
    private var timeout: Cancel? = null
    private var closed = false
    private var refusedInRow = 0
    private var refusedSinceMs = 0L

    /** TASK-886: the class of what the last [Op.issue] that ended with [THREW] threw. */
    @Volatile
    var thrown: String? = null
        private set

    /** TASK-867: the authenticated session this connection carries now; see [newSession]. */
    @Volatile
    var session: Int = 0
        private set

    /**
     * TASK-867: the session on this connection ended and the connection goes on. What
     * [enqueueWithRoom] took for the old one and the stack has not is never issued: it
     * ends with [STALE]. Call it once the old session is no longer authenticated, so
     * that who reads [session] and then passes the gate holds the right one.
     */
    fun newSession() {
        synchronized(lock) { session++ }
    }

    /** Queue [op]; it is issued at once when nothing is in flight. */
    fun enqueue(op: Op) {
        val refused = synchronized(lock) {
            if (closed) {
                true
            } else {
                pending.addLast(op)
                false
            }
        }
        if (refused) {
            op.done(CLOSED)
            return
        }
        pump()
    }

    /**
     * [enqueue] once fewer than `backlog` operations queued this way are not yet
     * ended; suspends until one ends otherwise. Order on the link is kept.
     * [forSession]: the [session] the data was let out for.
     */
    suspend fun enqueueWithRoom(op: Op, forSession: Int = session) {
        room.acquire()
        enqueue(
            Op(op.kind, op.target, { if (session == forSession) op.issue() else STALE }, op.timeoutMs) { status ->
                room.release()
                op.done(status)
            },
        )
    }

    /**
     * A callback of [kind] on [target] came with [status]. `false` when it
     * does not end the operation in flight (nothing is, or another kind):
     * the caller logs it, the queue does not move.
     */
    fun complete(kind: GattOpKind, target: UUID?, status: Int): Boolean {
        val op = synchronized(lock) {
            val current = inFlight ?: return false
            if (current.kind != kind) return false
            if (current.target != null && target != null && current.target != target) return false
            inFlight = null
            timeout?.cancel()
            timeout = null
            current
        }
        op.done(status)
        pump()
        return true
    }

    /** Drop everything: the operation in flight and the pending ones end with [CLOSED]. */
    fun close() {
        val dropped = synchronized(lock) {
            closed = true
            timeout?.cancel()
            timeout = null
            val all = listOfNotNull(inFlight) + pending
            inFlight = null
            pending.clear()
            all
        }
        dropped.forEach { it.done(CLOSED) }
    }

    /**
     * TASK-886: a data chunk ended with [status] at [nowMs]. `true` when the stack has
     * taken none for [REFUSED_FOR_MS], [REFUSED_IN_ROW] of them at least: the link is up
     * and carries nothing, and only its end tells the core to look for another way. Both
     * marks are needed: a refusal has no callback to wait for, so a stack busy for a
     * moment refuses a whole packet of chunks at once.
     */
    fun carriesNothing(status: Int, nowMs: Long): Boolean = synchronized(lock) {
        when (status) {
            ISSUED -> refusedInRow = 0
            STALE -> Unit
            else -> if (refusedInRow++ == 0) refusedSinceMs = nowMs
        }
        refusedInRow >= REFUSED_IN_ROW && nowMs - refusedSinceMs >= REFUSED_FOR_MS
    }

    /** Operations not yet ended, the one in flight included. */
    fun size(): Int = synchronized(lock) { pending.size + if (inFlight != null) 1 else 0 }

    private fun pump() {
        while (true) {
            val op = synchronized(lock) {
                if (closed || inFlight != null) return
                val next = pending.removeFirstOrNull() ?: return
                inFlight = next
                next
            }
            val code = try {
                op.issue()
            } catch (e: RuntimeException) {
                thrown = e.javaClass.simpleName
                THREW
            }
            if (code == ISSUED) {
                arm(op)
                return
            }
            val refused = synchronized(lock) {
                if (inFlight === op) {
                    inFlight = null
                    true
                } else {
                    false
                }
            }
            if (refused) op.done(code)
        }
    }

    /** The timeout of [op], unless its callback already came during [Op.issue]. */
    private fun arm(op: Op) {
        synchronized(lock) {
            if (inFlight !== op) return
            timeout = timer.schedule(op.timeoutMs ?: timeoutMs) { onTimeout(op) }
        }
    }

    private fun onTimeout(op: Op) {
        val dropped = synchronized(lock) {
            if (inFlight !== op) return
            inFlight = null
            timeout = null
            closed = true
            val rest = pending.toList()
            pending.clear()
            rest
        }
        op.done(TIMEOUT)
        dropped.forEach { it.done(CLOSED) }
    }

    companion object {
        /** The stack took the operation (`BluetoothStatusCodes.SUCCESS`, legacy `true`). */
        const val ISSUED = 0

        /** The legacy API (before 33) refused the operation and names no reason. */
        const val REFUSED = -1

        /** [Op.issue] threw (a permission revoked under the call). */
        const val THREW = -2

        /** TASK-886: how long and how many chunks in a row the stack may refuse; see [carriesNothing]. */
        const val REFUSED_FOR_MS = 1_000L
        const val REFUSED_IN_ROW = 3

        /** The callback did not come in time. */
        const val TIMEOUT = -3

        /** The queue was closed before the operation ended. */
        const val CLOSED = -4

        /** The session the operation was queued for ended first ([newSession]). */
        const val STALE = -5

        /**
         * Operations [enqueueWithRoom] lets wait on one link: no less than one worst-case
         * packet, the core's per-peer share (`PER_PEER_RESERVE` = `RNS_MTU` 500 over 18 B
         * of a fragment at MTU 23 = 28 chunks), so a slow link holds the pump only once
         * it is a whole packet behind.
         */
        const val DEFAULT_BACKLOG = 32
    }
}
