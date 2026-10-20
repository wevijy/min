// SPDX-License-Identifier: Apache-2.0
package org.min.android.service

/**
 * TASK-428: the user's "Stop" and the start that undoes it, on one
 * instance of [MinService]. Main thread only (`onStartCommand` and the
 * stop's tail run there).
 *
 * While Min is on screen the activity holds a binding, so `stopSelf()`
 * leaves the instance alive, its node stopped and its event loop gone.
 * Opening Min starts the service again; that start lands on the same
 * instance and has to bring it back ([start] answers `true`). The stop
 * itself is asynchronous: a start that arrives before its tail runs
 * cancels the tail ([finishStop] answers `false`), otherwise the tail
 * would remove the notification of the node just revived.
 */
internal class StopGate {
    private var stopping = false

    /** "Stop" was asked; its tail runs once the node has stopped. */
    fun stop() {
        stopping = true
    }

    /**
     * Any start but "Stop". `true` = a stop came before it, so the instance
     * has shut its node down (or is doing so): revive it before using it.
     */
    fun start(): Boolean {
        val revive = stopping
        stopping = false
        return revive
    }

    /** The stop's tail: `true` = remove the notification and stop the service. */
    fun finishStop(): Boolean = stopping
}
